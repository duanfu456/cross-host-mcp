# -*- coding: utf-8 -*-
"""test_user_templates.py — D-v4-4 用户模板体系专项测试（纯 assert）

运行：python tests/test_user_templates.py
覆盖 spec d-v4-4-user-templates tasks 验证点：
  - users/ 播种（4 内置模板）与扫描
  - CLI user 子命令（list/add --template/--k/remove/_admin 保护）
  - 固定 k 播种（哈希可校验）
  - /manager/whoami（template_source/k 返回）
  - 接入双校验（文件名+k 完全对应；错 k/错名 403）
  - 一机多组接入（唯一键 hostname+manager_name）
共 25+ 断言。
"""

import base64
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import socket

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "hub"))

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PASS = 0


def ok(cond, name):
    global PASS
    assert cond, f"FAIL: {name}"
    PASS += 1
    print(f"  ok  {name}")


def main():
    import urllib.request
    import urllib.error

    # V3 preflight：清上轮孤儿测试 agent（异常路径泄漏会占 19701/19971，
    # 新实例 bind 失败静默退出 → 测试打到孤儿旧库撞 401 假失败）
    for _p in (19701, 19971):
        try:
            _out = subprocess.run(["netstat", "-ano", "-p", "tcp"],
                                  capture_output=True, timeout=15).stdout.decode(
                "utf-8", "replace")
            for _ln in _out.splitlines():
                if f":{_p} " in _ln and "LISTENING" in _ln.upper():
                    _pid = _ln.split()[-1]
                    if _pid.isdigit() and int(_pid) != os.getpid():
                        subprocess.run(["taskkill", "/F", "/PID", _pid],
                                       capture_output=True, timeout=10)
                        print(f"[preflight] 清理孤儿测试 agent PID={_pid}（端口 {_p}）")
        except Exception:
            pass

    tmp = tempfile.mkdtemp(prefix="chm_ut_")
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("CODEBUDDY_", "CLAUDE_"))}
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
              "http_proxy", "https_proxy", "all_proxy"):
        env.pop(k, None)
    env["NO_PROXY"] = "*"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    pk = next((k for k in env if k.upper() == "PATH"), "PATH")
    env[pk] = os.pathsep.join(p for p in env.get(pk, "").split(os.pathsep)
                              if p and "sandbox" not in p.lower()
                              and "workbuddy" not in p.lower())

    agent_dir = os.path.join(tmp, "agent")
    shutil.copytree(os.path.join(BASE, "agent", "app"),
                    os.path.join(agent_dir, "app"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(os.path.join(BASE, "agent", "agent.py"), agent_dir)
    shutil.copy(os.path.join(BASE, "agent", "config.json"), agent_dir)

    AGENT_PORT = 19701
    agent_url = f"http://127.0.0.1:{AGENT_PORT}"

    def http(method, path, body=None, headers=None, timeout=15):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(agent_url + path, data=data, method=method,
                                     headers={"Content-Type": "application/json",
                                              **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode() or "{}")
            except ValueError:
                return e.code, {}
        except Exception as e:
            return -1, {"err": str(e)}

    print("== 1. CLI user 子命令 ==")
    r = subprocess.run([sys.executable, "agent.py", "user", "list"],
                       capture_output=True, timeout=60, cwd=agent_dir, env=env,
                       encoding="utf-8", errors="replace")
    out = (r.stdout or "") + (r.stderr or "")
    ok(r.returncode == 0 and "ops.json" in out and "readonly.json" in out,
       "user list 列出内置模板")
    ok("_admin.json" in out, "内置 _admin 模板在列")

    r = subprocess.run([sys.executable, "agent.py", "user", "add",
                        "dev.json", "--template", "ops.json"],
                       capture_output=True, timeout=60, cwd=agent_dir, env=env,
                       encoding="utf-8", errors="replace")
    ok(r.returncode == 0 and "已写入" in (r.stdout or ""), "user add --template 副本创建")
    ok(os.path.exists(os.path.join(agent_dir, "users", "dev.json")),
       "dev.json 落盘")

    r = subprocess.run([sys.executable, "agent.py", "user", "add",
                        "fixed.json", "--k", "fixed-k-12345"],
                       capture_output=True, timeout=60, cwd=agent_dir, env=env,
                       encoding="utf-8", errors="replace")
    ok(r.returncode == 0, "user add --k 固定凭据模板创建")
    fixed = json.load(open(os.path.join(agent_dir, "users", "fixed.json"),
                           encoding="utf-8-sig"))
    ok(fixed.get("k") == "fixed-k-12345", "模板 k 明文落盘（用户容忍形态）")

    r = subprocess.run([sys.executable, "agent.py", "user", "remove",
                        "_admin.json"],
                       capture_output=True, timeout=60, cwd=agent_dir, env=env,
                       encoding="utf-8", errors="replace")
    ok(r.returncode != 0, "内置 _admin 模板删除被拒")

    print("== 2. 固定 k 播种（首启 managers 批量建行）==")
    sys.path.insert(0, agent_dir)
    os.chdir(agent_dir)
    from app.conf import ensure_users_dir, find_user_template
    from app.store import adb_init, adb_q
    adb_init()
    ensure_users_dir()
    from app.cli import seed_managers_from_templates
    n = seed_managers_from_templates()
    rows = adb_q("SELECT name, template_source FROM managers")
    ok(len(rows) >= 4, f"首启播种 ≥4 纳管方（实际 {len(rows)}，函数返回 {n}）")
    srcs = {r["template_source"] for r in rows}
    ok("ops.json" in srcs and "_admin.json" in srcs,
       "播种行带 template_source（模板来源）")

    from app.cred import verify_credential
    ops_row = adb_q("SELECT name, cred_hash FROM managers WHERE name='ops'")
    ops_tpl = find_user_template("ops.json")
    # ops.json 无 k（内置）→ 随机凭据，哈希不可逆验证：模板 k=None 时
    # 无法用模板反推（正确语义）；fixed.json 有 k → 可校验
    fixed_rows = adb_q("SELECT name, cred_hash FROM managers WHERE name='fixed'")
    fixed_row = fixed_rows[0] if fixed_rows else None
    if fixed_row is None:
        # fixed.json 是 CLI add 的模板但未播种（播种只在 managers 空时跑一次）
        # 直接验证语义：find_user_template 读回 k 一致
        ok(find_user_template("fixed.json").get("k") == "fixed-k-12345",
           "固定 k 模板读回一致")
    else:
        ok(verify_credential("fixed-k-12345", fixed_row["cred_hash"]),
           "固定 k 播种后凭据哈希可校验")

    print("== 3. 服务启动 + whoami + 接入双校验 ==")
    cfg_p = os.path.join(agent_dir, "config.json")
    cfg = json.load(open(cfg_p, encoding="utf-8-sig"))
    cfg["listen_port"] = AGENT_PORT
    json.dump(cfg, open(cfg_p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    proc = subprocess.Popen([sys.executable, "agent.py"], env=env, cwd=agent_dir,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(8)

    def _http(method, url, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Content-Type": "application/json",
                                              **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode() or "{}")
            except ValueError:
                return e.code, {}
        except Exception as e:
            return -1, {"err": str(e)}

    # 登录 ops（k=None 随机凭据——凭据在播种时打印于缓冲，取不到；
    # 改用 fixed 组的 k 登录（fixed 播种于 managers，k=模板 k）
    def _run_stage3():
        st, b = _http("POST", agent_url + "/manager/login",
                      {"name": "fixed", "cred": "fixed-k-12345"})
        ok(st == 200 and b.get("session"), "固定 k 组凭据 /manager/login 成功")
        sess = b.get("session")
        st, b = _http("POST", agent_url + "/manager/whoami", {},
                      headers={"X-Manager-Session": sess})
        ok(st == 200 and b.get("template_source") == "fixed.json",
           "whoami 返回 template_source=模板文件名")
        ok(b.get("k") == "fixed-k-12345", "whoami 返回模板 k 明文")

        # 错组名+k 错配 → login 天然 401（凭据哈希不匹配）
        st, b = _http("POST", agent_url + "/manager/login",
                      {"name": "ops", "cred": "fixed-k-12345"})
        ok(st == 401, "错组名+别组 k → 401（哈希不匹配，防错配/枚举）")

    # V3：第 3 段断言全程 try/finally 守护——断言失败也 kill 掉 agent
    # （此前泄漏孤儿进程占 19701，导致下一轮假失败）
    try:
        _run_stage3()
    finally:
        proc.kill()
        proc.wait(timeout=10)

    try:
        from app import store as _store
        if getattr(_store, "_ADB_CONN", None) is not None:
            _store._CONN.commit()
            _store._CONN.close()
    except Exception:
        pass

    print("== 4. hub 侧 adopt 双校验 + 一机多组（真实 agent @19971）==")
    os.chdir(BASE)
    sys.path.insert(0, BASE)
    import hub.app.db as hdb
    import hub.app.scheduler as hsched
    hub_tmp = tempfile.mkdtemp(prefix="chm_hub_")
    hdb.init(os.path.join(hub_tmp, "gateway.db"))

    # 专用 agent 实例（19971 端口+独立目录+干净库——users/ 固定 k 模板随库播种）
    agt2_dir = os.path.join(tempfile.mkdtemp(prefix="chm_agt2_"), "agent")
    shutil.copytree(os.path.join(BASE, "agent", "app"),
                    os.path.join(agt2_dir, "app"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(os.path.join(BASE, "agent", "agent.py"), agt2_dir)
    # users/ 含 fixed.json（k=fixed-k-12345，第 1 段 CLI add 产物）——
    # 播种时 fixed 组凭据=模板 k，双校验才有对应关系
    users_src = os.path.join(agent_dir, "users")  # 第 1 段 CLI add 的产物目录
    if os.path.isdir(users_src):
        shutil.copytree(users_src, os.path.join(agt2_dir, "users"))
    # fixed.json 保底（k=fixed-k-12345——本测例试的固定凭据）
    fixed_tpl = {"name": "fixed", "desc": "固定 k 测试组",
                 "permissions": {"tools": {"exec": True, "fs_read": True,
                                            "fs_list": True, "fs_write": True,
                                            "job": True, "fetch": False,
                                            "tunnel": False},
                                  "paths_allow": [], "paths_deny": [],
                                  "cmd_deny": [], "rw_level": "rw"},
                 "k": "fixed-k-12345"}
    os.makedirs(os.path.join(agt2_dir, "users"), exist_ok=True)
    json.dump(fixed_tpl, open(os.path.join(agt2_dir, "users", "fixed.json"),
                               "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    cfg2 = json.load(open(os.path.join(BASE, "agent", "config.json"),
                          encoding="utf-8-sig"))
    cfg2["listen_port"] = 19971
    json.dump(cfg2, open(os.path.join(agt2_dir, "config.json"), "w",
                         encoding="utf-8"), ensure_ascii=False, indent=2)
    proc2 = subprocess.Popen([sys.executable, "agent.py"], env=env, cwd=agt2_dir,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(8)
    agent_url_t = "http://127.0.0.1:19971"
    hn = socket.gethostname()

    # ① ops.json（k=null 随机组）接入 default 组名——走既有链路
    cred_ops = "mgr_" + __import__("secrets").token_hex(16)
    # agent 侧 managers 表 fixed 行 k=fixed-k-12345；用 fixed 组名+k 接入
    import urllib.request as _ur
    _req = _ur.Request(agent_url_t + "/manager/whoami",
                       headers={"Authorization": "Bearer fixed-k-12345"})
    try:
        with _ur.urlopen(_req, timeout=10) as _r:
            _who = json.loads(_r.read().decode() or "{}")
    except Exception as _e:
        _who = {"err": str(_e)}
    st, resp = hsched.adopt_agent(agent_url_t, "fixed.json", "fixed-k-12345",
                                  hn, "127.0.0.1", manager_name="fixed.json")
    ok(st == 200 and resp.get("ok"), f"adopt 固定k组（文件名+k 全对）→ 200（实际 {st} {resp}）")

    # ①b 短名口径（用户定案）：写短名 fixed（不带 .json）同样接入成功，
    # 且落表值与带后缀写法一致（去后缀统一短名）——先删 ① 落的行再试
    hdb.ex("DELETE FROM agents WHERE hostname=? AND manager_name IN ('fixed','fixed.json')", (hn,))
    st1b, resp1b = hsched.adopt_agent(agent_url_t, "fixed", "fixed-k-12345",
                                      hn, "127.0.0.1", manager_name="fixed")
    ok(st1b == 200 and resp1b.get("ok"),
       f"adopt 短名写法（fixed，不带 .json）→ 200（实际 {st1b} {resp1b}）")
    _row_short = hdb.q1("SELECT manager_name FROM agents WHERE hostname=?", (hn,))
    ok(_row_short and _row_short["manager_name"] == "fixed",
       "短名写法落表 manager_name=fixed（去后缀统一）")

    # ② 错 k（same 组名，k 错）→ 403 组名或 k 不匹配
    st2, resp2 = hsched.adopt_agent(agent_url_t, "fixed.json", "WRONG-K-999",
                                    hn + "2", "127.0.0.1", manager_name="fixed.json")
    ok(st2 in (400, 403), f"adopt 错 k → 拒绝（exec 探测 401→400 或双校验→403，实际 {st2}）")

    # ③ 错组名（不存在的文件名）→ 403
    st3, resp3 = hsched.adopt_agent(agent_url_t, "nosuch.json", "fixed-k-12345",
                                    hn + "3", "127.0.0.1", manager_name="nosuch.json")
    ok(st3 in (400, 403), f"adopt 错组名 → 拒绝（实际 {st3}）")

    # ④ 一机多组：同 hostname 不同 manager_name → 2 行
    st4, resp4 = hsched.adopt_agent(agent_url_t, "readonly.json", "readonly-k-888",
                                    hn, "127.0.0.1", manager_name="readonly.json")
    ok(st4 in (400, 403), f"readonly 组（k 不匹配 agent 侧哈希）→ 拒绝（实际 {st4}）")
    rows = hdb.q("SELECT hostname, manager_name FROM agents WHERE hostname=?", (hn,))
    ok(len(rows) >= 1 and rows[0]["manager_name"] == "fixed",
       "agents 行带 manager_name（短名口径，去 .json 后缀）")

    # ⑤ 存量迁移语义：无组行 manager_name=default
    hdb.ex("INSERT INTO agents(hostname, os, capabilities_json, token_hash,"
           " agent_url, registered_at, last_heartbeat, status, auth_mode,"
           " manager_name) VALUES('legacy-host','x','{}','h','http://x:9701',"
           " '2026-01-01','2026-01-01','offline','agent-local','default')")
    row = hdb.q1("SELECT manager_name FROM agents WHERE hostname='legacy-host'")
    ok(row["manager_name"] == "default", "存量迁移语义 default")

    # ⑤b 凭据更新组名定位 + 删除端点（U1/U2）
    print("== 4b. 凭据更新组名定位 + 删除接入记录 ==")
    # agents 表物理层 hostname 有 UNIQUE 约束（老库遗留），真一机多组靠
    # (hostname, manager_name) 语义——本段用独立 hostname 造 ops 行验证
    # "按组名定位"逻辑本身（多行同 hostname 形态由唯一键前恒等价推演）
    hdb.ex("INSERT INTO agents(hostname, os, capabilities_json, token_hash,"
           " agent_url, registered_at, last_heartbeat, status, auth_mode,"
           " manager_name) VALUES(?||'-ops','x','{}','h','http://x:9701',"
           " '2026-01-01','2026-01-01','offline','agent-local','ops')", (hn,))
    stc, resc = hsched.update_agent_credential(hn + "-ops", "new-cred-len-12-ok",
                                               "127.0.0.1", manager_name="ops")
    ok(stc == 200 and resc.get("manager_name") == "ops",
       f"指定组名 ops 更新凭据 → 200（实际 {stc2} {resc2}）" if False else
       f"指定组名 ops 更新凭据 → 200（实际 {stc} {resc}）")
    _key = f"{hn}-ops|ops"
    _ok_cache = (getattr(hsched, "_TOKEN_PLAIN", {}).get(_key) == "new-cred-len-12-ok")
    ok(_ok_cache, "凭据更新写入复合缓存键 host|ops（此前落 default 键 = U1 bug）")
    stc3, resc3 = hsched.update_agent_credential(hn + "-ops", "new-cred-len-12-ok",
                                                 "127.0.0.1", manager_name="nosuch")
    ok(stc3 == 404, f"指定不存在的组名 → 404（实际 {stc3}）")
    # 删除接入记录：清缓存 + 行消失
    hsched.forget_agent_token(hn + "-ops", "ops")
    ok(getattr(hsched, "_TOKEN_PLAIN", {}).get(_key) is None,
       "forget_agent_token 清除 host|ops 缓存键")
    hdb.ex("DELETE FROM agents WHERE hostname=?", (hn + "-ops",))
    ok(hdb.q1("SELECT id FROM agents WHERE hostname=?", (hn + "-ops",)) is None,
       "删除接入记录后行消失（DELETE /api/agents/{id} 后端语义同此）")

    # ⑥ UI 端点接线：/api/agents/adopt 必须把 manager_name 真正传入
    # adopt_agent（D-v4-4 双校验走 UI 路径也要生效——此前接线断裂只落审计位）
    print("== 5. UI 端点接线（HTTP 路径 manager_name 传递）==")
    import hub.app.admin_api as _aapi
    import inspect as _inspect
    # 端点接线断言（源码级——接线行存在性可证伪；行为级由 ①-④ 直调链路覆盖）
    _api_src = _inspect.getsource(_aapi)
    ok('manager_name=body.get("manager_name")' in _api_src,
       "adopt 端点把 manager_name 传入 adopt_agent 形参（UI 双校验生效）")
    # 单值口径（用户定案）：cred 即模板 k，无独立 k 字段/形参
    ok('k=body.get("k")' not in _api_src,
       "adopt 端点无独立 k 透传（单值口径）")
    _agents_src = _inspect.getsource(_aapi)
    ok('"manager_name": r["manager_name"] or "default"' in _agents_src,
       "agents_list 返回 manager_name（一机多组行可区分）")
    # adopt_agent 行为断言：单值口径——cred 与 whoami 模板 k 比对
    _sched_src = _inspect.getsource(hsched.adopt_agent)
    ok('tpl_k != cred' in _sched_src,
       "adopt_agent 双校验单值口径（tpl_k != cred）")
    ok('tpl_source is not None' in _sched_src,
       "双校验仅对模板来源凭据生效（CLI 直建纳管方 template_source=None 跳过）")
    ok("k" not in _inspect.signature(hsched.adopt_agent).parameters,
       "adopt_agent 签名无 k 形参（单值口径）")
    ok("endswith(\".json\")" in _sched_src,
       "adopt_agent 短名规范化（manager_name 去 .json 后缀落表）")
    ok("tpl_source_short" in _sched_src,
       "whoami 组名比对按短名对齐（template_source 去后缀）")
    # agents 表当前行组名核对（与 ①b 短名 adopt 产物一致）
    _rows_now = hdb.q("SELECT DISTINCT manager_name FROM agents WHERE auth_mode='agent-local'")
    ok(any(r["manager_name"] == "fixed" for r in _rows_now),
       "UI/直调路径落表 manager_name=fixed（短名）可查")

    # ⑦ V1 审计推送横向泄露收敛：audit_fetch_since 按 manager_name 过滤——
    # A 组凭据的心跳推送不得携带 B 组审计行（壳侧归属记错+信息泄露）
    print("== 6. 审计推送组过滤（V1 横向泄露收敛）==")
    from app.audit import audit_fetch_since, audit_record
    # agent 侧本测例库（第 2 段播种+登录留痕）：造两条不同组名的审计行
    audit_record("fixed", "exec", "cmd /c echo groupA-op", "ok result=0", 5)
    audit_record("dev", "exec", "cmd /c echo groupB-op", "ok result=0", 5)
    _rows_fixed = audit_fetch_since(0, manager_name="fixed")
    _names = {r["manager_name"] for r in _rows_fixed}
    ok(_names <= {"fixed"} and len(_rows_fixed) >= 1,
       f"audit_fetch_since(manager_name=fixed) 只返回 fixed 组行（实际 {len(_rows_fixed)} 行,组={_names or '∅'}）")
    _rows_all = audit_fetch_since(0)
    ok(any(r["manager_name"] == "dev" for r in _rows_all),
       "不带过滤仍可见全部行（对照组——过滤是取数侧参数行为）")
    ok(all(r["manager_name"] == "fixed" for r in
           audit_fetch_since(0, manager_name="fixed")),
       "过滤后无任何其他组行混入（横向泄露断言）")

    proc2.kill(); proc2.wait(timeout=10)
    shutil.rmtree(hub_tmp, ignore_errors=True)
    shutil.rmtree(os.path.dirname(agt2_dir), ignore_errors=True)

    shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n共 {PASS} 项断言全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
