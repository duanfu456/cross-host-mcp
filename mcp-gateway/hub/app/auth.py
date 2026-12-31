# -*- coding: utf-8 -*-
"""
auth.py — HTTP Basic 鉴权 + bcrypt + IP 前置检查 + 失败锁定（cross-host-mcp 壳）

访问控制三要素链（design v3.1 / account-permission-management spec）：
  ① IP 前置检查（先于口令，快速失败）：账户 allowed_ips 非空且来源 RemoteAddr
     不在白名单 → IP_DENIED（不计口令失败锁定，防伪造来源者锁死合法账户）。
  ② 口令校验：bcrypt 匹配 + enabled + 未锁定；失败计数落库（跨重启有效），
     连续 N=5 次锁 M=60 分钟；成功清零。
  ③ 二者皆过 → 权限校验链（permissions.py）。

来源 IP 一律取直连 RemoteAddr（由 server 层传入），不信任 X-Forwarded-For。
凭据双形式：Authorization: Basic 头 或 ?auth=<base64(u:p)> query。
"""

import base64
import json
from datetime import datetime, timedelta, timezone

import bcrypt

from . import db

LOCK_THRESHOLD = 5    # 连续失败 N 次
LOCK_MINUTES = 60     # 锁定 M 分钟


# ---- 凭据解析 ----

def parse_basic_from_header(header_value):
    """解析 'Basic <base64(u:p)>' 头。返回 (username, password) 或 None。"""
    if not header_value or not header_value.lower().startswith("basic "):
        return None
    try:
        raw = base64.b64decode(header_value[6:].strip(), validate=True)
        text = raw.decode("utf-8")
    except Exception:
        return None
    if ":" not in text:
        return None
    username, _, password = text.partition(":")
    return (username, password)


def parse_basic_from_query(auth_query_value):
    """解析 ?auth=<base64(u:p)> query 值。返回 (username, password) 或 None。"""
    if not auth_query_value:
        return None
    try:
        raw = base64.b64decode(auth_query_value.strip(), validate=True)
        text = raw.decode("utf-8")
    except Exception:
        return None
    if ":" not in text:
        return None
    username, _, password = text.partition(":")
    return (username, password)


# ---- 口令 ----

def hash_password(plain):
    """bcrypt 哈希（cost=10，自带盐）。"""
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt(rounds=10)).decode("ascii")


def _locked_now(row):
    """账户当前是否处于锁定期（比较 UTC locked_until）。"""
    lu = row["locked_until"]
    if not lu:
        return False
    try:
        until = datetime.fromisoformat(lu.replace("Z", "+00:00"))
    except ValueError:
        return False
    return datetime.now(timezone.utc) < until


def _lock_remaining_s(row):
    lu = row["locked_until"]
    if not lu:
        return 0
    try:
        until = datetime.fromisoformat(lu.replace("Z", "+00:00"))
    except ValueError:
        return 0
    delta = (until - datetime.now(timezone.utc)).total_seconds()
    return max(0, int(delta))


# ---- IP 前置检查（不计锁定）----

def check_ip_preflight(client_ip, effective_perms):
    """来源 IP 前置检查。返回 None=通过；dict=拒绝（code=IP_DENIED）。

    effective_perms 为合并后的有效权限（含 allowed_ips）。
    """
    from app.permissions import check_ip_allowed
    if check_ip_allowed(client_ip, (effective_perms or {}).get("allowed_ips")):
        return None
    return {"ok": False, "code": "IP_DENIED",
            "message": "来源 IP 不在白名单",
            "rule": "IP 不在白名单"}


# ---- 完整鉴权（IP → 存在 → bcrypt → enabled/锁定）----

def verify_basic_credentials(username, password, client_ip):
    """MCP 端点每条消息/连接的完整鉴权。

    返回 {"ok": True, "account": Row} 或 {"ok": False, "code": ..., "message": ...}。
    code ∈ IP_DENIED / AUTH_FAILED / ACCOUNT_LOCKED / ACCOUNT_DISABLED。
    注意：IP 检查由调用方先用 check_ip_preflight 完成（需先读有效权限），
    本函数负责存在性→bcrypt→enabled→锁定链与失败计数。
    """
    row = db.q1("SELECT * FROM accounts WHERE username=?", (username,))
    if row is None:
        # 用户不存在：不计数（无账户可计），统一 AUTH_FAILED 语义
        return {"ok": False, "code": "AUTH_FAILED", "message": "用户名或口令错误"}
    if _locked_now(row):
        return {"ok": False, "code": "ACCOUNT_LOCKED",
                "message": f"账户已锁定（剩余 {_lock_remaining_s(row)} 秒）",
                "remaining_s": _lock_remaining_s(row)}
    if row["enabled"] != 1:
        return {"ok": False, "code": "ACCOUNT_DISABLED", "message": "账户已禁用"}
    try:
        match = bcrypt.checkpw(password.encode("utf-8"),
                               row["password_hash"].encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        match = False
    if not match:
        failed = (row["failed_attempts"] or 0) + 1
        if failed >= LOCK_THRESHOLD:
            until = (datetime.now(timezone.utc) +
                     timedelta(minutes=LOCK_MINUTES)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            db.ex("UPDATE accounts SET failed_attempts=?, locked_until=? WHERE id=?",
                  (failed, until, row["id"]))
            return {"ok": False, "code": "ACCOUNT_LOCKED",
                    "message": f"口令错误：连续失败 {LOCK_THRESHOLD} 次，锁定 {LOCK_MINUTES} 分钟",
                    "remaining_s": LOCK_MINUTES * 60}
        db.ex("UPDATE accounts SET failed_attempts=? WHERE id=?", (failed, row["id"]))
        return {"ok": False, "code": "AUTH_FAILED", "message": "用户名或口令错误"}
    # 成功：清零计数 + 刷新 last_used_at
    db.ex("UPDATE accounts SET failed_attempts=0, locked_until=NULL, last_used_at=?"
          " WHERE id=?", (db.now_iso(), row["id"]))
    return {"ok": True, "account": row}


# ---- 管理页登录（session 语义：5 次锁 60 秒，独立于 MCP 账户锁定）----

_ADMIN_LOGIN_FAILS = {}  # {key: [count, locked_until_ts]}（内存态：管理页仅本地，重启清零可接受）
ADMIN_LOCK_THRESHOLD = 5
ADMIN_LOCK_SECONDS = 60


def admin_login_check(username, password, source_key):
    """管理页 /api/login 校验。返回 (ok, account_row|None, err_msg|None, remaining_s|0)。

    D-v4-3-SEC P0-1 修复：仅 admin-cli 角色账户可登录管理页。此前只验「存在+口令
    正确」→ 任意 MCP 账户（含 readonly）登录即获壳管理员全权（建账户/adopt/改配置
    全放行），单请求击穿只读防线。MCP 账户与管理页身份从本函数起隔离：
    readonly/ops/builder/deployer 模板账户登录管理页 → 401（审计 denied）。
    """
    import time
    now = time.time()
    st = _ADMIN_LOGIN_FAILS.get(source_key, [0, 0.0])
    if st[1] > now:
        return (False, None, "失败次数过多，已锁定", int(st[1] - now) + 1)
    row = db.q1("SELECT * FROM accounts WHERE username=?", (username,))
    okc = False
    if row is not None and row["enabled"] == 1:
        try:
            okc = bcrypt.checkpw(password.encode("utf-8"),
                                 row["password_hash"].encode("ascii"))
        except (ValueError, UnicodeEncodeError):
            okc = False
        # P0-1 角色门：口令正确但非 admin-cli 角色 → 拒绝（与口令错误同报错，
        # 不泄露「该账户存在且口令正确」信息；审计单独标 denied non-admin）
        if okc:
            try:
                perms = json.loads(row["permissions_json"] or "{}")
            except ValueError:
                perms = {}
            if perms.get("role") != "admin-cli":
                db.audit(username, source_key, "admin_login",
                         "非 admin-cli 角色尝试登录管理页", "hub", None,
                         "denied", rule_hit="ADMIN_ROLE_DENIED")
                _ADMIN_LOGIN_FAILS[source_key] = [st[0] + 1, st[1]]
                return (False, None, "用户名或口令错误", 0)
    if okc:
        _ADMIN_LOGIN_FAILS.pop(source_key, None)
        db.ex("UPDATE accounts SET last_used_at=? WHERE id=?", (db.now_iso(), row["id"]))
        return (True, row, None, 0)
    st[0] += 1
    if st[0] >= ADMIN_LOCK_THRESHOLD:
        st[0] = 0
        st[1] = now + ADMIN_LOCK_SECONDS
        _ADMIN_LOGIN_FAILS[source_key] = st
        return (False, None, "失败次数过多，已锁定 60 秒", ADMIN_LOCK_SECONDS)
    _ADMIN_LOGIN_FAILS[source_key] = st
    return (False, None, "用户名或口令错误", 0)
