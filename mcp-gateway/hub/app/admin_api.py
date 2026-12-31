# -*- coding: utf-8 -*-
"""
admin_api.py — 管理页 REST API（127.0.0.1:8766，session cookie）

端点（design Interfaces 2）：
  POST /api/login                       管理员登录（5 次失败锁 60s）
  POST /api/me/password                 当前登录用户自助改密（验旧口令，新口令≥8）
  GET/POST /api/accounts                列表（无哈希，含 role/覆盖计数/锁定态）/ 创建
  PATCH/DELETE /api/accounts/{id}       改 role/overrides/enabled/口令 / 删除
  POST /api/accounts/{id}/unlock        解锁
  GET  /api/accounts/{id}?expand=effective   三段：template/overrides/effective
  GET/POST /api/role-templates          模板列表（含引用计数）/ 新建（必须 copy_from）
  PATCH/DELETE /api/role-templates/{id} 改模板（响应含影响账户数）/ 删（自建，引用中 409）
  GET/POST /api/interceptor-rules       规则列表 / 新增（正则编译校验，即时生效）
  PATCH/DELETE /api/interceptor-rules/{id}
  GET /api/audit                        双维度过滤查询
  POST /api/audit/purge                 清理（确认词）
  GET /api/agents                       目标机列表（含 ops 配置与待同步态；接入=adopt）
  POST /api/agents/{id}/disable|enable  禁用/启用目标机
  POST /api/agents/{id}/ping            测试连接（调 agent /ping）
  GET/POST /api/agents/{id}/ops-config  运维层配置读取/保存（D-v3-12，正整数校验）
  GET /api/tunnels                      活动隧道全量快照（管理员视角，纯读）
  GET /api/tunnels/summary              活动隧道聚合（total/by_route/by_account）

安全：session cookie（httponly，内存 session 表）；所有写操作落 admin 审计；
口令/哈希/token 永不出现在响应。
"""

import asyncio
import json
import re
import secrets
import uuid

from . import db
from . import tunnels
from .auth import admin_login_check, hash_password
from .permissions import (OVERRIDE_KEYS, TOOL_KEYS, merge_permissions,
                         summarize_permissions, validate_permission_input,
                         normalize_path)
from .interceptor import invalidate_rule_cache
from . import scheduler


# ---- session（内存态；8766 仅回环，重启失效可接受）----
# D-v4-3-SEC 批次三（P2-4）：session 30 分钟 TTL + 访问滑动续期——此前登录一次
# 终身有效直至壳重启/登出；TTL 后空闲会话自动失效（需重新登录）。

_SESSIONS = {}  # {sid: {username, ts}}
_SESSION_TTL_S = 30 * 60


def _session_user(request):
    import time as _t
    sid = request.cookies.get("wb_admin_session")
    if sid and sid in _SESSIONS:
        sess = _SESSIONS[sid]
        if _t.time() - sess["ts"] > _SESSION_TTL_S:
            _SESSIONS.pop(sid, None)   # 过期即回收
            return None
        sess["ts"] = _t.time()         # 滑动续期（活跃会话不中断）
        return sess["username"]
    return None


def _new_session(username):
    sid = uuid.uuid4().hex
    _SESSIONS[sid] = {"username": username, "ts": __import__("time").time()}
    return sid


def _json(status, payload, set_cookie=None):
    from fastapi import Response
    headers = {}
    if set_cookie:
        headers["Set-Cookie"] = (f"wb_admin_session={set_cookie}; Path=/; HttpOnly;"
                                 " SameSite=Strict")
    return Response(content=json.dumps(payload, ensure_ascii=False),
                    media_type="application/json", status_code=status, headers=headers)


def _err(status, message, code=None):
    p = {"error": message}
    if code:
        p["code"] = code
    return _json(status, p)


def _require_auth(request):
    """管理页会话校验（P1 链4：默认口令待改时强制改密）。

    返回 (user, None) 或 (None, error_response)。
    default_pwd_pending=1（admin 仍持首启默认口令）时，除登录/自助改密外的
    全部管理端点返回 423 Locked——首启窗口期 LAN 攻击者拿到 admin/Admin@123
    只能改密，不能建账户/adopt/改配置。
    """
    user = _session_user(request)
    if not user:
        return None, _err(403, "session 过期，请重新登录")
    if db.default_pwd_pending():
        # 当前正被处理的路径（若调用方为 /api/me/password 则放行）
        try:
            path = request.url.path
        except Exception:
            path = ""
        if path not in ("/api/me/password", "/api/login", "/api/logout"):
            return None, _json(423, {
                "error": "默认口令未修改：请先修改 admin 默认口令后再执行管理操作",
                "code": "DEFAULT_PWD_PENDING"})
    return user, None


def _admin_audit(username, action, summary):
    """管理操作审计（target_host=hub，tool_name 前缀 admin_）。"""
    db.audit(username, "127.0.0.1", f"admin_{action}", summary, "hub", None, "ok")


async def safe_json(request):
    """解析请求体 JSON；非法 JSON 返回 None（调用方统一回 400，防未捕获 500）。"""
    try:
        return await request.json()
    except (ValueError, json.JSONDecodeError):
        return None


def _bad_json():
    return _err(400, "请求体非法 JSON")


# ---- 注册所有路由到 FastAPI app ----

def register_routes(app, agent_client):
    from fastapi import Request

    # ===== DNS rebinding 防护（D-v4-3-SEC 批次四 P2）：Host 校验 =====
    # 管理页实例绑定 127.0.0.1，但浏览器发起的 rebinding 攻击可把恶意域
    # 解析到 127.0.0.1 后以该域为 Host 访问——SameSite=Strict 挡不住
    # same-origin 请求。仅放行 Host 为 localhost/127.0.0.1（含端口形态）。
    _ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}

    @app.middleware("http")
    async def _host_allowlist(request: Request, call_next):
        host_hdr = (request.headers.get("host") or "").split(":")[0].strip().lower()
        if host_hdr not in _ALLOWED_HOSTS:
            from fastapi.responses import JSONResponse
            return JSONResponse({"error": "Host 不在白名单（仅 localhost/127.0.0.1）"},
                                status_code=421)
        return await call_next(request)

    # ===== 登录 =====

    @app.post("/api/login")
    async def login(request: Request):
        body = await safe_json(request)
        if body is None:
            return _bad_json()
        username = (body.get("username") or "").strip()
        password = body.get("password") or ""
        source = request.client.host if request.client else "127.0.0.1"
        okc, account, errmsg, remaining = admin_login_check(username, password, source)
        if not okc:
            status = 429 if remaining else 401
            return _json(status, {"error": errmsg,
                                  **({"remaining_s": remaining} if remaining else {})})
        sid = _new_session(account["username"])
        db.audit(account["username"], "127.0.0.1", "admin_login", "管理员登录", "hub",
                 None, "ok")
        return _json(200, {"ok": True, "username": account["username"]},
                     set_cookie=sid)

    @app.post("/api/logout")
    async def logout(request: Request):
        sid = request.cookies.get("wb_admin_session")
        _SESSIONS.pop(sid, None)
        return _json(200, {"ok": True})

    # ===== 自助改密（当前 session 用户改自己，无需管理员语义——管理页仅 admin 一种角色）=====

    @app.post("/api/me/password")
    async def me_password(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        body = await safe_json(request)
        if body is None:
            return _bad_json()
        old_password = body.get("old_password") or ""
        new_password = body.get("new_password") or ""
        if not new_password or len(new_password) < 8:
            return _err(400, "新口令必填且长度≥8")
        r = db.q1("SELECT * FROM accounts WHERE username=?", (user,))
        if r is None:
            return _err(404, "账户不存在")
        import bcrypt
        try:
            match = bcrypt.checkpw(old_password.encode("utf-8"),
                                   r["password_hash"].encode("ascii"))
        except (ValueError, UnicodeEncodeError):
            match = False
        if not match:
            return _err(400, "旧口令不正确")
        db.ex("UPDATE accounts SET password_hash=? WHERE username=?",
              (hash_password(new_password), user))
        # P1 链4：admin 修改自身口令 = 默认口令威胁解除，清除强制改密标记
        if user == "admin" and db.default_pwd_pending():
            db.clear_default_pwd_pending()
        _admin_audit(user, "account_password_change",
                     f"{user} 自助修改自身口令" + ("（默认口令已解除）"
                     if user == "admin" else ""))
        return _json(200, {"ok": True,
                           "message": "口令已修改，下次登录生效（当前会话仍有效）"})

    # ===== 账户 =====

    @app.get("/api/accounts")
    async def accounts_list(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        rows = db.q("SELECT id, username, enabled, failed_attempts, locked_until,"
                    " created_at, last_used_at, permissions_json FROM accounts"
                    " ORDER BY id")
        import time as _t
        now = _t.time()
        out = []
        for r in rows:
            perms = json.loads(r["permissions_json"] or "{}")
            eff = effective_for_account(perms)
            locked_left_min = 0
            if r["locked_until"]:
                from datetime import datetime, timezone
                try:
                    until = datetime.fromisoformat(r["locked_until"].replace("Z", "+00:00"))
                    locked_left_min = max(0, int((until - datetime.now(timezone.utc)
                                                  ).total_seconds() // 60))
                except ValueError:
                    pass
            out.append({
                "id": r["id"], "username": r["username"],
                "enabled": bool(r["enabled"]),
                "role": perms.get("role"),
                "override_count": sum(1 for k in perms if k in OVERRIDE_KEYS),
                "locked": locked_left_min > 0,
                "locked_minutes_left": locked_left_min,
                "failed_attempts": r["failed_attempts"],
                "created_at": r["created_at"], "last_used_at": r["last_used_at"],
                "summary": summarize_permissions(eff),
                "tools_on": sum(1 for v in (eff.get("tools") or {}).values() if v),
            })
        return _json(200, {"accounts": out})

    @app.post("/api/accounts")
    async def accounts_create(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        body = await safe_json(request)
        if body is None:
            return _bad_json()
        username = (body.get("username") or "").strip()
        password = body.get("password") or ""
        role = body.get("role")
        allowed_hosts = body.get("allowed_hosts") or []
        # v3.1.1:allowed_ips 统一从 overrides 取(与 PATCH 语义一致),
        # 顶层 allowed_ips 为兼容别名(保留但 overrides 优先)
        allowed_ips_raw = ((body.get("overrides") or {}).get("allowed_ips")
                           or body.get("allowed_ips") or [])
        if not username or not password:
            return _err(400, "username 与 password 必填")
        if db.q1("SELECT id FROM accounts WHERE username=?", (username,)):
            return _err(400, "用户名已存在")
        overrides = {}
        tpl = None
        if role:
            tpl_row = db.q1("SELECT * FROM role_templates WHERE name=?", (role,))
            if tpl_row is None:
                return _err(400, f"角色模板不存在: {role}")
            tpl = json.loads(tpl_row["permissions_json"])
            overrides["allowed_hosts"] = allowed_hosts if allowed_hosts else None
            if allowed_ips_raw:
                overrides["allowed_ips"] = allowed_ips_raw
            overrides = {k: v for k, v in overrides.items() if v is not None}
        else:
            # 无模板 = 自定义：按 body 里的 permissions 全量
            overrides = body.get("permissions") or {}
        verr = validate_permission_input(_validate_view_of_template(
            merge_permissions(tpl, overrides) if tpl else overrides))
        if verr:
            return _err(400, verr)
        perms_json = {"role": role, **overrides}
        db.ins("INSERT INTO accounts(username, password_hash, enabled, failed_attempts,"
               " locked_until, created_at, last_used_at, permissions_json)"
               " VALUES(?,?,1,0,NULL,?,NULL,?)",
               (username, hash_password(password), db.now_iso(),
                json.dumps(perms_json, ensure_ascii=False)))
        _admin_audit(user, "account_create", f"创建账户 {username}（role={role or '自定义'}）")
        return _json(200, {"ok": True})

    @app.get("/api/accounts/{account_id}")
    async def account_detail(account_id: int, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT * FROM accounts WHERE id=?", (account_id,))
        if r is None:
            return _err(404, "账户不存在")
        perms = json.loads(r["permissions_json"] or "{}")
        role = perms.get("role")
        # D-v4-3-SEC 批次四（P2-8）：role 指向已删除模板时 tpl_row 为 None——
        # 此前直接下标访问抛 TypeError → 500；降级为 template=None 不阻断详情。
        tpl_row = db.q1("SELECT * FROM role_templates WHERE name=?", (role,)) if role else None
        tpl_perms = json.loads(tpl_row["permissions_json"]) if tpl_row else None
        overrides = {k: v for k, v in perms.items() if k in OVERRIDE_KEYS}
        eff = effective_for_account(perms)
        return _json(200, {"id": r["id"], "username": r["username"],
                           "enabled": bool(r["enabled"]), "role": role,
                           "template": {"name": role, "permissions": tpl_perms} if tpl_row else None,
                           "overrides": overrides,
                           "effective": eff})

    @app.patch("/api/accounts/{account_id}")
    async def account_patch(account_id: int, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT * FROM accounts WHERE id=?", (account_id,))
        if r is None:
            return _err(404, "账户不存在")
        body = await safe_json(request)
        if body is None:
            return _bad_json()
        old_perms = json.loads(r["permissions_json"] or "{}")
        new_perms = dict(old_perms)
        changes = []

        if "role" in body:
            role = body["role"]
            if role is not None:
                tpl_row = db.q1("SELECT * FROM role_templates WHERE name=?", (role,))
                if tpl_row is None:
                    return _err(400, f"角色模板不存在: {role}")
            # 切角色：覆盖项重置（spec：切换角色将重置自定义覆盖项）
            new_perms = {"role": role}
            changes.append(f"role {old_perms.get('role')}→{role}（覆盖重置）")
            # 显式传入的 overrides 在切角色后追加
            for k, v in (body.get("overrides") or {}).items():
                if k in OVERRIDE_KEYS:
                    new_perms[k] = v
        else:
            for k, v in (body.get("overrides") or {}).items():
                if k not in OVERRIDE_KEYS:
                    return _err(400, f"未知覆盖维度: {k}")
                new_perms[k] = v
                changes.append(f"override {k}")
            for k in (body.get("remove_overrides") or []):
                new_perms.pop(k, None)
                changes.append(f"override {k} 移除")
        if "enabled" in body:
            enabled = 1 if body["enabled"] else 0
            if bool(r["enabled"]) != bool(enabled):
                changes.append(f"enabled {r['enabled']}→{enabled}")
            db.ex("UPDATE accounts SET enabled=? WHERE id=?", (enabled, account_id))
        if body.get("password"):
            db.ex("UPDATE accounts SET password_hash=? WHERE id=?",
                  (hash_password(body["password"]), account_id))
            changes.append("password 重置")
        verr = validate_permission_input(_validate_view_of_template(merge_permissions(
            json.loads(db.q1("SELECT permissions_json FROM role_templates WHERE name=?",
                             (new_perms.get("role"),))["permissions_json"])
            if new_perms.get("role") else None,
            {k: v for k, v in new_perms.items() if k in OVERRIDE_KEYS})))
        if verr:
            return _err(400, verr)
        db.ex("UPDATE accounts SET permissions_json=? WHERE id=?",
              (json.dumps(new_perms, ensure_ascii=False), account_id))
        if changes:
            _admin_audit(user, "account_update",
                         f"账户 {r['username']}: {'; '.join(changes)}")
        return _json(200, {"ok": True})

    @app.delete("/api/accounts/{account_id}")
    async def account_delete(account_id: int, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT username FROM accounts WHERE id=?", (account_id,))
        if r is None:
            return _err(404, "账户不存在")
        if r["username"] == user:
            return _err(400, "不能删除当前登录的管理员账户")
        db.ex("DELETE FROM accounts WHERE id=?", (account_id,))
        _admin_audit(user, "account_delete", f"删除账户 {r['username']}")
        return _json(200, {"ok": True})

    @app.post("/api/accounts/{account_id}/unlock")
    async def account_unlock(account_id: int, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT username FROM accounts WHERE id=?", (account_id,))
        if r is None:
            return _err(404, "账户不存在")
        db.ex("UPDATE accounts SET failed_attempts=0, locked_until=NULL WHERE id=?",
              (account_id,))
        _admin_audit(user, "account_unlock", f"解锁账户 {r['username']}")
        return _json(200, {"ok": True})

    # ===== 角色模板 =====

    @app.get("/api/role-templates")
    async def templates_list(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        rows = db.q("SELECT * FROM role_templates ORDER BY is_builtin DESC, id")
        out = []
        for r in rows:
            perms = json.loads(r["permissions_json"])
            ref_count = db.q1("SELECT COUNT(*) AS n FROM accounts WHERE"
                              " permissions_json LIKE ?", ('%"role": "' + r["name"] + '"%',))["n"]
            out.append({"id": r["id"], "name": r["name"],
                        "description": r["description"],
                        "is_builtin": bool(r["is_builtin"]),
                        "permissions": perms,
                        "summary": summarize_permissions(perms),
                        "ref_count": ref_count})
        return _json(200, {"templates": out})

    @app.post("/api/role-templates")
    async def templates_create(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        body = await safe_json(request)
        if body is None:
            return _bad_json()
        name = (body.get("name") or "").strip()
        copy_from = (body.get("copy_from") or "").strip()
        if not name:
            return _err(400, "模板名必填")
        if db.q1("SELECT id FROM role_templates WHERE name=?", (name,)):
            return _err(400, "模板名已存在")
        if not copy_from:
            return _err(400, "新建模板必须从现有模板复制起步（copy_from 必填，防全空白新建）")
        src = db.q1("SELECT * FROM role_templates WHERE name=?", (copy_from,))
        if src is None:
            return _err(400, f"来源模板不存在: {copy_from}")
        description = body.get("description") or f"复制自 {copy_from}"
        perms = json.loads(src["permissions_json"])
        for k, v in (body.get("permissions") or {}).items():
            if k in OVERRIDE_KEYS:
                if k == "tools" and isinstance(v, dict):
                    perms.setdefault("tools", {}).update(v)
                else:
                    perms[k] = v
        verr = validate_permission_input(_validate_view_of_template(perms))
        if verr:
            return _err(400, verr)
        db.ins("INSERT INTO role_templates(name, description, is_builtin, permissions_json)"
               " VALUES(?,?,0,?)", (name, description, json.dumps(perms, ensure_ascii=False)))
        _admin_audit(user, "template_create", f"新建模板 {name}（复制自 {copy_from}）")
        return _json(200, {"ok": True})

    @app.patch("/api/role-templates/{template_id}")
    async def templates_patch(template_id: int, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT * FROM role_templates WHERE id=?", (template_id,))
        if r is None:
            return _err(404, "模板不存在")
        body = await safe_json(request)
        if body is None:
            return _bad_json()
        perms = json.loads(r["permissions_json"])
        for k, v in (body.get("permissions") or {}).items():
            if k not in OVERRIDE_KEYS:
                return _err(400, f"未知权限维度: {k}")
            if k == "tools" and isinstance(v, dict):
                # tools 按键合并（部分开关修改），其余维度整体替换
                perms.setdefault("tools", {}).update(v)
            else:
                perms[k] = v
        for k in (body.get("remove") or []):
            perms.pop(k, None)
        verr = validate_permission_input(_validate_view_of_template(perms))
        if verr:
            return _err(400, verr)
        affected = db.q1("SELECT COUNT(*) AS n FROM accounts WHERE permissions_json"
                         " LIKE ?", ('%"role": "' + r["name"] + '"%',))["n"]
        description = body.get("description") or r["description"]
        db.ex("UPDATE role_templates SET permissions_json=?, description=? WHERE id=?",
              (json.dumps(perms, ensure_ascii=False), description, template_id))
        _admin_audit(user, "template_update",
                     f"模板 {r['name']} 修改（影响 {affected} 个继承账户）")
        # 即时生效：账户权限每次调用从库读取（无缓存），模板改后下一次调用即生效
        return _json(200, {"ok": True, "affected_accounts": affected})

    @app.delete("/api/role-templates/{template_id}")
    async def templates_delete(template_id: int, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT * FROM role_templates WHERE id=?", (template_id,))
        if r is None:
            return _err(404, "模板不存在")
        if r["is_builtin"]:
            return _err(409, "内置模板不可删除（可复制为新模板后修改）")
        ref_count = db.q1("SELECT COUNT(*) AS n FROM accounts WHERE permissions_json"
                          " LIKE ?", ('%"role": "' + r["name"] + '"%',))["n"]
        if ref_count > 0:
            refs = db.q("SELECT username FROM accounts WHERE permissions_json LIKE ?"
                        " LIMIT 10", ('%"role": "' + r["name"] + '"%',))
            return _json(409, {"error": f"模板被 {ref_count} 个账户引用，请先切换这些账户的角色",
                               "referenced_by": [x["username"] for x in refs]})
        db.ex("DELETE FROM role_templates WHERE id=?", (template_id,))
        _admin_audit(user, "template_delete", f"删除自建模板 {r['name']}")
        return _json(200, {"ok": True})

    # ===== 拦截规则 =====

    @app.get("/api/interceptor-rules")
    async def rules_list(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        rows = db.q("SELECT * FROM interceptor_rules ORDER BY"
                    " CASE level WHEN 'CRITICAL' THEN 0 ELSE 1 END, id")
        hits = {r["rule_hit"]: 0 for r in []}
        for ar in db.q("SELECT rule_hit, COUNT(*) AS n FROM audit_log WHERE"
                       " result_status='blocked' AND rule_hit IS NOT NULL"
                       " GROUP BY rule_hit"):
            # rule_hit 形如 "#3 CRITICAL 毁灭性删除" → 提取规则 id
            m = re.match(r"#(\d+) ", ar["rule_hit"] or "")
            if m:
                hits[int(m.group(1))] = ar["n"]
        out = [{"id": r["id"], "pattern": r["pattern"], "level": r["level"],
                "action": r["action"], "description": r["description"],
                "enabled": bool(r["enabled"]), "created_at": r["created_at"],
                "hit_count": hits.get(r["id"], 0)} for r in rows]
        return _json(200, {"rules": out})

    @app.post("/api/interceptor-rules")
    async def rules_create(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        body = await safe_json(request)
        if body is None:
            return _bad_json()
        pattern = (body.get("pattern") or "").strip()
        level = body.get("level")
        description = (body.get("description") or "").strip()
        if not pattern or level not in ("CRITICAL", "HIGH"):
            return _err(400, "pattern 与 level(CRITICAL|HIGH) 必填")
        try:
            re.compile(pattern)
        except re.error as e:
            return _err(400, f"正则编译失败: {e}")
        rid = db.ins("INSERT INTO interceptor_rules(pattern, level, action, description,"
                     " enabled, created_at) VALUES(?,?,?,?,1,?)",
                     (pattern, level, "deny", description, db.now_iso()))
        invalidate_rule_cache()
        _admin_audit(user, "rule_create", f"新增拦截规则 #{rid} {level}: {pattern}")
        return _json(200, {"ok": True, "id": rid})

    @app.patch("/api/interceptor-rules/{rule_id}")
    async def rules_patch(rule_id: int, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT * FROM interceptor_rules WHERE id=?", (rule_id,))
        if r is None:
            return _err(404, "规则不存在")
        body = await safe_json(request)
        if body is None:
            return _bad_json()
        pattern = body.get("pattern", r["pattern"])
        level = body.get("level", r["level"])
        if level not in ("CRITICAL", "HIGH"):
            return _err(400, "level 非法")
        try:
            re.compile(pattern)
        except re.error as e:
            return _err(400, f"正则编译失败: {e}")
        enabled = 1 if body.get("enabled", bool(r["enabled"])) else 0
        description = body.get("description", r["description"])
        db.ex("UPDATE interceptor_rules SET pattern=?, level=?, enabled=?, description=?"
              " WHERE id=?", (pattern, level, enabled, description, rule_id))
        invalidate_rule_cache()
        _admin_audit(user, "rule_update",
                     f"拦截规则 #{rule_id} 更新: {pattern} {level} enabled={enabled}")
        return _json(200, {"ok": True})

    @app.delete("/api/interceptor-rules/{rule_id}")
    async def rules_delete(rule_id: int, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT * FROM interceptor_rules WHERE id=?", (rule_id,))
        if r is None:
            return _err(404, "规则不存在")
        db.ex("DELETE FROM interceptor_rules WHERE id=?", (rule_id,))
        invalidate_rule_cache()
        _admin_audit(user, "rule_delete", f"删除拦截规则 #{rule_id}: {r['pattern']}")
        return _json(200, {"ok": True})

    # ===== 审计 =====

    @app.get("/api/audit")
    async def audit_query(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        params = dict(request.query_params)
        sql = "SELECT * FROM audit_log WHERE 1=1"
        args = []
        if params.get("username"):
            sql += " AND username=?"; args.append(params["username"])
        if params.get("client_ip"):
            sql += " AND client_ip=?"; args.append(params["client_ip"])
        if params.get("tool"):
            sql += " AND tool_name=?"; args.append(params["tool"])
        if params.get("status"):
            statuses = [s for s in params["status"].split(",") if s in
                        ("ok", "denied", "blocked", "error")]
            if statuses:
                sql += f" AND result_status IN ({','.join('?' * len(statuses))})"
                args.extend(statuses)
        if params.get("host"):
            sql += " AND target_host=?"; args.append(params["host"])
        if params.get("job_id"):
            sql += " AND job_id=?"; args.append(params["job_id"])
        if params.get("from"):
            sql += " AND ts>=?"; args.append(params["from"])
        if params.get("to"):
            sql += " AND ts<=?"; args.append(params["to"])
        total = db.q1(f"SELECT COUNT(*) AS n FROM ({sql})", args)["n"]
        limit = min(int(params.get("limit") or 50), 500)
        offset = max(int(params.get("offset") or 0), 0)
        sql += " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"
        args.extend([limit, offset])
        rows = db.q(sql, args)
        items = [{"id": r["id"], "ts": r["ts"], "username": r["username"],
                  "client_ip": r["client_ip"], "tool_name": r["tool_name"],
                  "command_line": r["command_line"], "target_host": r["target_host"],
                  "job_id": r["job_id"], "result_status": r["result_status"],
                  "rule_hit": r["rule_hit"], "error_message": r["error_message"],
                  "duration_ms": r["duration_ms"]} for r in rows]
        return _json(200, {"total": total, "limit": limit, "offset": offset,
                           "items": items})

    @app.post("/api/audit/purge")
    async def audit_purge(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        body = await safe_json(request)
        if body is None:
            return _bad_json()
        before = (body.get("before") or "").strip()
        confirm = (body.get("confirm") or "").strip()
        if confirm != "DELETE":
            return _err(400, "确认词不正确（需输入 DELETE）")
        if not before:
            return _err(400, "before（截止时间）必填")
        n = db.ex("DELETE FROM audit_log WHERE ts < ?", (before,))
        _admin_audit(user, "audit_purge", f"清理早于 {before} 的审计 {n} 条")
        return _json(200, {"ok": True, "deleted": n})

    # ===== 目标机 =====

    @app.get("/api/agents")
    async def agents_list(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        rows = db.q("SELECT * FROM agents ORDER BY hostname")
        out = []
        for r in rows:
            try:
                caps = json.loads(r["capabilities_json"] or "{}")
            except (ValueError, TypeError):
                caps = {}
            try:
                ops = json.loads(r["ops_config_json"] or "null")
            except (ValueError, TypeError):
                ops = None
            out.append({"id": r["id"], "hostname": r["hostname"], "os": r["os"],
                        "status": r["status"], "capabilities": caps,
                        "registered_at": r["registered_at"],
                        "last_heartbeat": r["last_heartbeat"],
                        "agent_url": r["agent_url"],
                        # v4 D-v4-1：凭据来源（hub-issued 壳签发 / agent-local 机器主人签发）
                        "auth_mode": r["auth_mode"] or "hub-issued",
                        # D-v4-4：用户组名（users/ 文件名）——一机多组时行可区分
                        "manager_name": r["manager_name"] or "default",
                        # D-v3-12：运维配置（null=未配置协商）与待同步态展示
                        "ops_config_json": ops,
                        "ops_dirty": bool(r["ops_config_json"])})
        return _json(200, {"agents": out})

    @app.post("/api/agents/{agent_id}/disable")
    async def agents_disable(agent_id: int, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT hostname FROM agents WHERE id=?", (agent_id,))
        if r is None:
            return _err(404, "目标机不存在")
        db.ex("UPDATE agents SET status='disabled' WHERE id=?", (agent_id,))
        _admin_audit(user, "agent_disable", f"禁用目标机 {r['hostname']}")
        return _json(200, {"ok": True})

    @app.post("/api/agents/{agent_id}/enable")
    async def agents_enable(agent_id: int, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT hostname FROM agents WHERE id=?", (agent_id,))
        if r is None:
            return _err(404, "目标机不存在")
        # 启用后回 offline（等下一次心跳转 online）
        db.ex("UPDATE agents SET status='offline' WHERE id=?", (agent_id,))
        _admin_audit(user, "agent_enable", f"启用目标机 {r['hostname']}")
        return _json(200, {"ok": True})

    @app.post("/api/agents/{agent_id}/ping")
    async def agents_ping(agent_id: int, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT * FROM agents WHERE id=?", (agent_id,))
        if r is None:
            return _err(404, "目标机不存在")
        okc, data, errmsg, _ = await agent_client.ping(r)
        return _json(200, {"ok": okc, "data": data, "error": errmsg})

    # ===== 接入已有 agent（v4 D-v4-1 R5：auth_mode='agent-local'）=====

    @app.post("/api/agents/adopt")
    async def agents_adopt(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        body = await safe_json(request)
        if body is None or not isinstance(body, dict):
            return _bad_json()
        client_ip = request.client.host if request.client else "127.0.0.1"
        # D-v4-4 接线修复：manager_name（users/ 文件名含后缀）必须传入
        # adopt_agent 的 manager_name 形参（此前只落 name=审计显示位，
        # 双校验按 default 跳过）。k 无独立字段——单值口径 cred 即模板 k。
        status, resp = scheduler.adopt_agent(
            body.get("agent_url"), body.get("manager_name") or body.get("name"),
            body.get("cred"), body.get("hostname"), client_ip,
            manager_name=body.get("manager_name") or body.get("name") or "default")
        return _json(status, resp)

    @app.post("/api/agents/credential")
    async def agents_credential(request: Request):
        """接入凭据更新（spec R5：机器主人 rotate 后把新凭据更新进壳）。"""
        user, err = _require_auth(request)
        if err:
            return err
        body = await safe_json(request)
        if body is None or not isinstance(body, dict):
            return _bad_json()
        client_ip = request.client.host if request.client else "127.0.0.1"
        status, resp = scheduler.update_agent_credential(
            body.get("hostname"), body.get("new_cred"), client_ip,
            manager_name=body.get("manager_name") or "")
        return _json(status, resp)

    @app.delete("/api/agents/{agent_id}")
    async def agents_delete(agent_id: int, request: Request):
        """删除接入记录（U2 功能缺口：此前接错的行只能裸 SQL 清理）。

        一机多组语义：删除指定 id 的那一行（组名进审计）；派活凭据缓存键
        同步清除，防删行后旧凭据残留内存被后续同键行误用。
        """
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT hostname, manager_name, auth_mode, status FROM agents"
                  " WHERE id=?", (agent_id,))
        if r is None:
            return _err(404, "目标机不存在")
        client_ip = request.client.host if request.client else "127.0.0.1"
        eff_name = r["manager_name"] or "default"
        db.ex("DELETE FROM agents WHERE id=?", (agent_id,))
        scheduler.forget_agent_token(r["hostname"], eff_name)
        db.audit(user["username"], client_ip, "agent_delete",
                 f"删除接入记录: {r['hostname']}（manager={eff_name}, "
                 f"auth_mode={r['auth_mode']}, 删除前状态={r['status']}）",
                 r["hostname"], None, "ok")
        return _json(200, {"ok": True, "id": agent_id,
                           "hostname": r["hostname"], "manager_name": eff_name})

    # ===== 运维层配置（D-v3-12 R2/R4 壳侧）=====
    # D-v4-3：audit_retention_days 并入运维层（与 scheduler.OPS_KEYS / agent conf 同源）

    _OPS_FIELDS = ("job_timeout_minutes", "max_concurrent_jobs",
                   "heartbeat_interval_s", "audit_retention_days")

    @app.get("/api/agents/{agent_id}/ops-config")
    async def ops_config_get(agent_id: int, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT hostname, ops_config_json FROM agents WHERE id=?", (agent_id,))
        if r is None:
            return _err(404, "目标机不存在")
        try:
            stored = json.loads(r["ops_config_json"] or "null")
        except (ValueError, TypeError):
            stored = None
        return _json(200, {"hostname": r["hostname"], "ops_config_json": stored,
                           "dirty": bool(r["ops_config_json"])})

    @app.post("/api/agents/{agent_id}/ops-config")
    async def ops_config_set(agent_id: int, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        r = db.q1("SELECT hostname, ops_config_json FROM agents WHERE id=?", (agent_id,))
        if r is None:
            return _err(404, "目标机不存在")
        body = await safe_json(request)
        if body is None or not isinstance(body, dict):
            return _bad_json()
        # 请求中出现的核心安全层字段名一律 400（壳侧不提供核心安全层远程修改面）
        for k in body:
            if k in ("agent_token", "path_boundary",
                     "command_blacklist", "listen_port"):
                return _err(400, f"核心安全层字段不可远程修改: {k}")
        if not body:
            return _err(400, "请求体必须为含运维层字段的 JSON 对象")
        # 部分更新：以已存子集为底合并；全部字段须为正整数（非法 400 不落库）
        try:
            stored = json.loads(r["ops_config_json"] or "{}")
        except (ValueError, TypeError):
            stored = {}
        merged = dict(stored)
        for k, v in body.items():
            if k not in _OPS_FIELDS:
                return _err(400, f"未知运维层字段: {k}")
            if isinstance(v, bool) or not isinstance(v, int) or v <= 0:
                return _err(400, f"{k} 必须为正整数")
            merged[k] = v
        db.ex("UPDATE agents SET ops_config_json=? WHERE id=?",
              (json.dumps(merged, ensure_ascii=False, sort_keys=True), agent_id))
        _admin_audit(user, "ops_config_update",
                     f"目标机 {r['hostname']} 运维配置更新: "
                     f"{json.dumps(body, ensure_ascii=False, sort_keys=True)}")
        return _json(200, {"ok": True, "ops_config_json": merged})

    # ===== [D-v4-3 已删] /api/hub-config allowed_hostnames —— 注册协议已废，
    # 准入收敛到纳管方凭据（机器主人签发）；端点移除，存量配置字段被忽略 =====

    # ===== 活动隧道可视化（纯读可观测性增量；管理员全量视角）=====

    @app.get("/api/tunnels")
    async def tunnels_list(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        return _json(200, {"tunnels": tunnels.snapshot()})

    @app.get("/api/tunnels/summary")
    async def tunnels_summary(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        snap = tunnels.snapshot()
        return _json(200, {
            "total": len(snap),
            "by_route": {
                "direct": sum(1 for t in snap if t["route"] == "direct"),
                "via_hub": sum(1 for t in snap if t["route"] == "via_hub")},
            "by_account": {a: sum(1 for t in snap if t["owner_account"] == a)
                           for a in {t["owner_account"] for t in snap}}})

    # ===== [D-v4-3 已删] /api/registration-token —— 注册协议已废（纯被动
    # 收养），端点移除；agent 接入唯一方式 = /api/agents/adopt =====

    # ===== help 文档（D-v3-8：与 tools.py 共用 HELP_DOCS 单一数据源）=====

    @app.get("/api/help")
    async def help_index(request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        from app.tools import get_help
        return _json(200, get_help(None, {"account": user}))

    @app.get("/api/help/{topic}")
    async def help_detail(topic: str, request: Request):
        user, err = _require_auth(request)
        if err:
            return err
        from app.tools import get_help
        return _json(200, get_help(topic))

    # ===== 前端静态页 =====

    from fastapi.responses import FileResponse

    @app.get("/")
    async def index():
        html = WEB_DIR / "index.html"
        if html.exists():
            return FileResponse(html, media_type="text/html")
        return _err(404, "前端文件缺失")


WEB_DIR = None


def set_web_dir(path):
    global WEB_DIR
    from pathlib import Path
    WEB_DIR = Path(path)


def _validate_view_of_template(perms):
    """内置模板的校验视图：admin-cli 的 ["*"] 命令白名单是内部语义，
    校验时替换为具体条目形态（管理页提交的裸 * 仍被 validate 拒绝）。"""
    view = dict(perms)
    if view.get("allowed_commands") == ["*"]:
        view["allowed_commands"] = ["__internal_wildcard__"]
    return view


def effective_for_account(perms):
    """账户 permissions_json → 有效权限（模板∪覆盖）。"""
    role = perms.get("role")
    overrides = {k: v for k, v in perms.items() if k in OVERRIDE_KEYS}
    if role:
        tpl_row = db.q1("SELECT permissions_json FROM role_templates WHERE name=?", (role,))
        template = json.loads(tpl_row["permissions_json"]) if tpl_row else None
    else:
        template = None
    return merge_permissions(template, overrides)
