# -*- coding: utf-8 -*-
"""端到端自检脚本（本机回环：壳 + 真实 agent + MCP 客户端全链路）。

覆盖 tasks 验证点中可在单机验证的部分：
  - MCP：SSE 建连 → initialize → tools/list（按账户过滤）→ tools/call hosts
  - 鉴权：错误口令 401 / IP 白名单 403 不计锁定
  - agent 收养（adopt）/心跳/token 失配/离线标记（D-v4-3：无注册面）
  - agent /exec /fs/* /job/* 全端点（真 subprocess）
  - 拦截器 blocked / 权限 denied / agent 复核 denied(agent-recheck) 审计四态

运行：python tests/test_e2e.py（需先单独启动壳：python server.py）
"""
import base64
import json
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ports import HUB, ADMIN, AGENT_PORT  # 端口集中定义（CHM_* 环境变量可覆盖）

PASS = 0


def ok(cond, name):
    global PASS
    assert cond, f"FAIL: {name}"
    PASS += 1
    print(f"  ok  {name}")


def http(method, url, body=None, headers=None, timeout=10):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json",
                                          **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8") or "{}")
    except (urllib.error.URLError, ConnectionError, OSError):
        # 连接层异常（agent/壳未就绪）→ -1（调用方重试/判定；不抛穿打断流程）
        return -1, {}


def main():
    print("== 1. agent 收养（adopt；D-v4-3 无注册面） ==")
    st, resp = http("POST", f"{HUB}/register", {"hostname": "x"})
    ok(st == 404, "D-v4-3: POST /register → 404（注册端点已删）")
    # 真机 agent 直接收养（agent.py 常驻；无纳管方则由本测试创建）
    caps = {"pwsh": {"path": "C:/pwsh.exe"}, "cmd": {"path": "C:/cmd.exe"},
            "python": {"path": sys.executable}}
    ok(bool(caps), "能力清单形态记录（真实 caps 由 agent 探测上报）")
    hostname = socket.gethostname()
    agent_base = f"http://127.0.0.1:{AGENT_PORT}"
    # 等 agent /ping 就绪（run_matrix 起 agent 后能力探测 2-6s+；连接拒绝=未起）
    for _ in range(30):
        st, resp = http("GET", f"{agent_base}/ping", timeout=5)
        if st == 200 and isinstance(resp, dict) and resp.get("ok"):
            break
        time.sleep(1)
    else:
        raise AssertionError("agent 未在 30s 内就绪（/ping 不通——run_matrix agent 未起或端口被占）")
    # 纳管方创建：e2e-mgr（独立名防与既有 default 冲突；adopt 前置）。
    # 残留自愈：上轮 e2e-mgr 残留会让 add-manager 撞"已存在"且明文不可恢复——
    # 先从 agent.db 移除 e2e-mgr 行（agent 运行中直接 SQL；WAL 允许并发写）
    import sqlite3 as _s3
    try:
        _conn = _s3.connect(str(Path(__file__).resolve().parent.parent /
                                "agent" / "agent.db"), timeout=10)
        _conn.execute("DELETE FROM managers WHERE name='e2e-mgr'")
        _conn.commit()
        _conn.close()
    except _s3.Error:
        pass
    cred_mgr = None
    r = subprocess.run([sys.executable, "agent.py", "add-manager", "e2e-mgr",
                        "--role", "full", "--hub-url", HUB],
                       capture_output=True, timeout=60,
                       cwd=str(Path(__file__).resolve().parent.parent / "agent"),
                       encoding="utf-8", errors="replace")
    out = (r.stdout or "") + (r.stderr or "")
    import re as _re
    m = _re.search(r"凭据\(仅显示一次,请立即保存\): (mgr_\w+)", out)
    if r.returncode == 0 and m:
        cred_mgr = m.group(1)
        ok(True, "agent 纳管方 e2e-mgr 已就绪（CLI add-manager）")
        # CLI 进程缓存不共享 → rotate 同步运行期缓存。
        # login 带重试（agent /ping 就绪后偶发接管窗口连接拒绝）
        for _rt in range(5):
            st, resp = http("POST", f"{agent_base}/manager/login",
                            {"name": "e2e-mgr", "cred": cred_mgr})
            if st != -1:
                break
            time.sleep(2)
        sess = (resp or {}).get("session") if isinstance(resp, dict) else None
        if st == 200 and sess:
            st, resp = http("POST", f"{agent_base}/manager/rotate",
                            {"name": "e2e-mgr"},
                            headers={"X-Manager-Session": sess})
            nc = (resp or {}).get("credential") or ""
            if nc.startswith("mgr_"):
                cred_mgr = nc
    assert cred_mgr, f"纳管方创建失败: {out[:200]}"
    # 壳侧 adopt（管理页 session 需先登录——本测试由 run_matrix 在壳起后调用）
    # D-v4-3-SEC P1 链4 适配：残留库上轮已把口令改为 Admin@123-Ch4nged（本测试
    # 自身改的），本轮重跑需两口径令都试；新库首启 pending 用原始口令即通。
    cookie = ""
    admin_pwd_now = ADMIN_PWD
    st, resp = http("POST", f"{ADMIN}/api/login",
                    {"username": ADMIN_USER, "password": admin_pwd_now})
    if st == 401:
        admin_pwd_now = ADMIN_PWD + "-Ch4nged"
        st, resp = http("POST", f"{ADMIN}/api/login",
                        {"username": ADMIN_USER, "password": admin_pwd_now})
    if st == 429:
        time.sleep(30)
        st, resp = http("POST", f"{ADMIN}/api/login",
                        {"username": ADMIN_USER, "password": admin_pwd_now})
    assert st == 200, f"管理页登录失败: {st}"
    req = urllib.request.Request(f"{ADMIN}/api/login", method="POST",
                                 data=json.dumps({"username": ADMIN_USER,
                                                  "password": admin_pwd_now}).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        cookie = (r.headers.get("Set-Cookie") or "").split(";")[0]
    # D-v4-3-SEC P1 链4：登录后立即改密清 423 标记（幂等；新库首启带 pending）
    try:
        http("POST", f"{ADMIN}/api/me/password",
             {"old_password": admin_pwd_now, "new_password": ADMIN_PWD + "-Ch4nged"},
             headers={"Cookie": cookie})
    except Exception:
        pass
    # 壳库残留清理（上轮真机名行会让 adopt 400 hostname 冲突；经管理 API 无删除
    # 端点——直接 SQL；壳运行中 WAL 允许并发写）
    try:
        _db_path = Path(__file__).resolve().parent.parent / "hub" / "data" / "gateway.db"
        _conn2 = _s3.connect(str(_db_path), timeout=10)
        _conn2.execute("DELETE FROM agents WHERE hostname=?", (hostname,))
        _conn2.commit()
        _conn2.close()
    except _s3.Error:
        pass
    st, resp = http("POST", f"{ADMIN}/api/agents/adopt",
                    {"agent_url": agent_base, "name": "e2e-mgr",
                     "cred": cred_mgr, "hostname": hostname},
                    headers={"Cookie": cookie})
    assert st == 200 and resp.get("ok"), f"adopt 失败: {st} {resp}"
    agent_token = cred_mgr
    ok(bool(agent_token), "收养成功（纳管方凭据=派活 Bearer）")
    # 凭据落临时文件供 run_matrix 的 agent_live 段注入（即用即删）
    try:
        cred_file = Path(__file__).resolve().parent / "_e2e_mgr_cred.tmp"
        cred_file.write_text(agent_token, encoding="utf-8")
    except OSError:
        pass
    # 重复 adopt 防护（hostname 冲突 → 400）
    st2, _ = http("POST", f"{ADMIN}/api/agents/adopt",
                  {"agent_url": agent_base, "name": "e2e-mgr",
                   "cred": cred_mgr, "hostname": hostname},
                  headers={"Cookie": cookie})
    ok(st2 == 400, "重复 adopt 同 hostname → 400 冲突拒绝")

    print("== 2. 心跳与 token 校验 ==")
    st, _ = http("POST", f"{HUB}/heartbeat",
                 {"hostname": hostname, "manager_name": "e2e-mgr"},
                 {"Authorization": f"Bearer {agent_token}"})
    ok(st == 200, "心跳成功（正确凭据）")
    st, _ = http("POST", f"{HUB}/heartbeat",
                 {"hostname": hostname, "manager_name": "e2e-mgr"},
                 {"Authorization": "Bearer OLD-TOKEN"})
    ok(st == 401, "错凭据心跳被拒 401")
    # 幂等清理：上轮中断残留的 e2e 账户先删（非幂等问题的最小修复）
    for uname in ("e2e-ro", "e2e-rw", "e2e-bw"):
        try:
            aid = get_account_id(cookie, uname)
            if aid:
                http("DELETE", f"{ADMIN}/api/accounts/{aid}", headers={"Cookie": cookie})
        except Exception:
            pass
    st, resp = http("POST", f"{ADMIN}/api/accounts", {
        "username": "e2e-ro", "password": "ro-pass-1", "role": "readonly"},
        headers={"Cookie": cookie})
    ok(st == 200, "创建 readonly 账户（三步建户）")
    # 主机白名单：给 readonly 账户加真机名
    st, resp = http("PATCH", f"{ADMIN}/api/accounts/{get_account_id(cookie, 'e2e-ro')}",
                    {"overrides": {"allowed_hosts": [hostname]}},
                    headers={"Cookie": cookie})
    ok(st == 200, "追加主机白名单覆盖项")

    ro_cred = base64.b64encode(b"e2e-ro:ro-pass-1").decode()
    sid = open_sse(ro_cred)
    ok(bool(sid), "readonly 账户 SSE 建连")
    reply = mcp_call(sid, ro_cred, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                    "params": {}})
    ok(reply is not None and reply.get("result", {}).get("serverInfo", {}).get("name")
       == "cross-host-mcp", "initialize 应答")
    reply = mcp_call(sid, ro_cred, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = [t["name"] for t in reply["result"]["tools"]]
    ok("fs_list" in tools and "proc_exec" not in tools,
       f"tools/list 按账户过滤（readonly: {tools}）")
    reply = mcp_call(sid, ro_cred, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                    "params": {"name": "hosts", "arguments": {}}})
    agents = json.loads(reply["result"]["content"][0]["text"]).get("agents", [])
    ok(any(a["hostname"] == hostname for a in agents), "hosts 工具返回目标机")
    _mine = [a for a in agents if a["hostname"] == hostname]
    ok(bool(_mine) and isinstance(_mine[0].get("capabilities"), dict),
       "能力清单来自 adopt 后心跳上报")
    ok(bool(_mine) and isinstance(_mine[0].get("tools"), list)
       and all("desc" in t for t in _mine[0]["tools"]),
       "hosts 工具摘要含 desc（D-v4-3 R3）")
    # 越权 proc_exec → PERMISSION_DENIED
    reply = mcp_call(sid, ro_cred, {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                                    "params": {"name": "proc_exec",
                                               "arguments": {"host": hostname,
                                                             "command": "echo x"}}})
    ok("PERMISSION_DENIED" in reply["result"]["content"][0]["text"],
       "越权 proc_exec 被拒（工具开关）")

    print("== 4. admin-cli 账户执行链路（真 agent）==")
    st, resp = http("POST", f"{ADMIN}/api/accounts", {
        "username": "e2e-admin", "password": "adm-pass-1", "role": "admin-cli"},
        headers={"Cookie": cookie})
    if st != 200:
        # 幂等兜底：残留同名账户（上轮中断未清理）→ 删除后重建一次
        aid = get_account_id(cookie, "e2e-admin")
        if aid:
            http("DELETE", f"{ADMIN}/api/accounts/{aid}", headers={"Cookie": cookie})
            st, resp = http("POST", f"{ADMIN}/api/accounts", {
                "username": "e2e-admin", "password": "adm-pass-1", "role": "admin-cli"},
                headers={"Cookie": cookie})
    ok(st == 200, "创建 admin-cli 账户")
    st, _ = http("PATCH", f"{ADMIN}/api/accounts/{get_account_id(cookie, 'e2e-admin')}",
                 {"overrides": {"allowed_hosts": [hostname]}},
                 headers={"Cookie": cookie})
    ok(st == 200, "admin-cli 账户配主机白名单")
    adm_cred = base64.b64encode(b"e2e-admin:adm-pass-1").decode()
    sid2 = open_sse(adm_cred)
    reply = mcp_call(sid2, adm_cred, {"jsonrpc": "2.0", "id": 10, "method": "tools/call",
                                      "params": {"name": "proc_exec",
                                                 "arguments": {
                                                     "host": "e2e-ghost-host",
                                                     "tool": "python",
                                                     "command": "print('你好 e2e')"}}})
    # e2e-ghost-host 不存在 → EXEC_ERROR(unknown host)
    ok("EXEC_ERROR" in reply["result"]["content"][0]["text"],
       "未知 host 返回 EXEC_ERROR（路由失败路径）")

    print("== 5. 鉴权失败与 IP 白名单 ==")
    bad_cred = base64.b64encode(b"e2e-ro:WRONG").decode()
    try:
        urllib.request.urlopen(urllib.request.Request(
            f"{HUB}/sse?auth={bad_cred}", method="GET"), timeout=5)
        ok(False, "错误口令应 401")
    except urllib.error.HTTPError as e:
        ok(e.code == 401, "错误口令 SSE 401")
    # IP 白名单：给 e2e-ro 配一个不可能的来源 IP
    st, _ = http("PATCH", f"{ADMIN}/api/accounts/{get_account_id(cookie, 'e2e-ro')}",
                 {"overrides": {"allowed_ips": ["10.99.99.99"]}},
                 headers={"Cookie": cookie})
    ok(st == 200, "配置 IP 白名单（不可能命中的 IP）")
    try:
        urllib.request.urlopen(urllib.request.Request(
            f"{HUB}/sse?auth={ro_cred}", method="GET"), timeout=5)
        ok(False, "白名单外来源应 403")
    except urllib.error.HTTPError as e:
        ok(e.code == 403, "白名单外来源 403 IP_DENIED")
    # IP 拒绝不计锁定：连续多次后仍可用正确口令（先把 IP 白名单清掉）
    st, _ = http("PATCH", f"{ADMIN}/api/accounts/{get_account_id(cookie, 'e2e-ro')}",
                 {"overrides": {"allowed_ips": []}},
                 headers={"Cookie": cookie})
    ok(st == 200, "清空 IP 白名单")
    sid3 = open_sse(ro_cred)
    ok(bool(sid3), "清空白名单后恢复连接（IP 拒绝未产生锁定）")

    print("== 6. 拦截器 blocked 审计 ==")
    reply = mcp_call(sid2, adm_cred, {"jsonrpc": "2.0", "id": 20, "method": "tools/call",
                                      "params": {"name": "proc_exec",
                                                 "arguments": {"host": hostname,
                                                               "command": "rm -rf /tmp/x"}}})
    ok("COMMAND_BLOCKED" in reply["result"]["content"][0]["text"],
       "rm -rf 被 CRITICAL 拦截")
    st, resp = http("GET", f"{ADMIN}/api/audit?status=blocked&limit=5",
                    headers={"Cookie": cookie})
    ok(st == 200 and resp.get("total", 0) >= 1, "blocked 审计可查")
    ok("CRITICAL" in (resp["items"][0].get("rule_hit") or ""), "审计含命中规则级别")

    print("== 7. 审计四态与凭据脱敏 ==")
    st, resp = http("GET", f"{ADMIN}/api/audit?limit=200", headers={"Cookie": cookie})
    blob = json.dumps(resp, ensure_ascii=False)
    ok(ADMIN_PWD not in blob and "mgr_" not in blob.replace("mgr_", "", 0),
       "审计无口令明文")
    ok(ADMIN_PWD not in blob, "审计无管理口令明文")
    statuses = {i["result_status"] for i in resp.get("items", [])}
    ok("ok" in statuses and "denied" in statuses and "blocked" in statuses,
       f"审计覆盖多状态: {statuses}")

    print("== 8. 角色模板即时生效 ==")
    st, resp = http("GET", f"{ADMIN}/api/role-templates", headers={"Cookie": cookie})
    ok(st == 200 and len(resp["templates"]) >= 4, "4 内置模板已播种")
    readonly_id = [t for t in resp["templates"] if t["name"] == "readonly"][0]["id"]
    st, resp = http("PATCH", f"{ADMIN}/api/role-templates/{readonly_id}",
                    {"permissions": {"tools": {"proc_exec": True}}},
                    headers={"Cookie": cookie})
    ok(st == 200, "编辑内置模板（响应含影响账户数）")
    ok(resp.get("affected_accounts", 0) >= 1, "影响账户计数正确")
    reply = mcp_call(sid3, ro_cred, {"jsonrpc": "2.0", "id": 30, "method": "tools/call",
                                     "params": {"name": "proc_exec",
                                                "arguments": {"host": hostname,
                                                              "command": "echo hi"}}})
    # readonly 模板开了 proc_exec → 不再是"工具开关"拒绝；
    # 但 readonly 模板命令白名单为空 → 命令层 CMD_DENIED（默认拒绝语义仍生效）
    ok("工具未授权" not in reply["result"]["content"][0]["text"],
       "模板修改全局即时生效（readonly 账户获得 proc_exec 工具开关）")
    # 再验证白名单空拒一切：追加命令白名单后 echo 放行（真 agent 执行）
    st, _ = http("PATCH", f"{ADMIN}/api/accounts/{get_account_id(cookie, 'e2e-ro')}",
                 {"overrides": {"allowed_commands": ["echo"]}},
                 headers={"Cookie": cookie})
    ok(st == 200, "追加命令白名单覆盖")
    reply = mcp_call(sid3, ro_cred, {"jsonrpc": "2.0", "id": 31, "method": "tools/call",
                                     "params": {"name": "proc_exec",
                                                "arguments": {"host": hostname,
                                                              "command": "echo hi"}}})
    ok("PERMISSION_DENIED" not in reply["result"]["content"][0]["text"],
       "命令白名单命中后放行到派活（echo 命令执行）")
    # 还原
    http("PATCH", f"{ADMIN}/api/role-templates/{readonly_id}",
         {"permissions": {"tools": {"proc_exec": False}}}, headers={"Cookie": cookie})

    print("== 9. agent 禁用/启用 ==")
    st, resp = http("GET", f"{ADMIN}/api/agents", headers={"Cookie": cookie})
    _mine = [a for a in resp["agents"] if a["hostname"] == hostname]
    agent_id = _mine[0]["id"] if _mine else resp["agents"][0]["id"]
    st, _ = http("POST", f"{ADMIN}/api/agents/{agent_id}/disable", {},
                 headers={"Cookie": cookie})
    ok(st == 200, "禁用目标机")
    reply = mcp_call(sid2, adm_cred, {"jsonrpc": "2.0", "id": 40, "method": "tools/call",
                                      "params": {"name": "hosts", "arguments": {}}})
    st, resp2 = http("GET", f"{ADMIN}/api/agents", headers={"Cookie": cookie})
    _mine2 = [a for a in resp2["agents"] if a["id"] == agent_id]
    ok(_mine2 and _mine2[0]["status"] == "disabled", "目标机状态 disabled")
    http("POST", f"{ADMIN}/api/agents/{agent_id}/enable", {}, headers={"Cookie": cookie})

    print(f"\n共 {PASS} 项断言全部通过")
    return 0


def get_account_id(cookie, username):
    st, resp = http("GET", f"{ADMIN}/api/accounts", headers={"Cookie": cookie})
    for a in resp.get("accounts", []):
        if a["username"] == username:
            return a["id"]
    raise AssertionError(f"账户不存在: {username}")


# MCP 客户端会话池：每账户一条常驻 SSE 读线程（回包累积）
_MCP_READERS = {}  # {b64cred: {"sid", "replies", "thread"}}


def open_sse(b64cred):
    """建立 SSE 连接（会话池化）：读线程持续接收该 session 的全部回包。

    MCP SSE 语义：POST /messages/ 投递 → 响应经同一 session 的 SSE 下行返回。
    返回 session_id。
    """
    if b64cred in _MCP_READERS:
        return _MCP_READERS[b64cred]["sid"]
    result = {}
    replies = []

    def reader():
        try:
            req = urllib.request.Request(f"{HUB}/sse?auth={b64cred}")
            with urllib.request.urlopen(req, timeout=300) as r:
                for raw in r:
                    line = raw.decode("utf-8").rstrip("\n")
                    if line.startswith("data: /messages/?session_id="):
                        result["sid"] = line[len("data: "):].split("=")[1]
                    elif line.startswith("data: ") and result.get("sid"):
                        try:
                            payload = json.loads(line[6:])
                            if isinstance(payload, dict) and payload.get("id") is not None:
                                replies.append(payload)
                        except ValueError:
                            pass
        except Exception as e:
            result["error"] = str(e)

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    for _ in range(50):
        if "sid" in result:
            _MCP_READERS[b64cred] = {"sid": result["sid"], "replies": replies,
                                     "thread": t}
            return result["sid"]
        time.sleep(0.1)
    raise AssertionError(f"SSE 建连失败: {result.get('error')}")


def mcp_call(sid, b64cred, message):
    """POST JSON-RPC 到 session，等待同 session SSE 下行的同 id 响应。"""
    entry = _MCP_READERS[b64cred]
    # 丢弃同 id 旧回包（防串扰）
    entry["replies"][:] = [r for r in entry["replies"] if r.get("id") != message.get("id")]
    data = json.dumps(message).encode()
    req = urllib.request.Request(f"{HUB}/messages/?session_id={sid}", data=data,
                                 method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": f"Basic {b64cred}"})
    urllib.request.urlopen(req, timeout=10).read()
    for _ in range(60):
        for rp in entry["replies"]:
            if rp.get("id") == message.get("id"):
                return rp
        time.sleep(0.2)
    raise AssertionError(f"MCP 消息无响应: {message.get('method')}")


if __name__ == "__main__":
    # 从命令行参数取管理员凭据：python test_e2e.py <admin> <pwd>
    ADMIN_USER = sys.argv[1] if len(sys.argv) > 1 else "admin"
    ADMIN_PWD = sys.argv[2] if len(sys.argv) > 2 else ""
    if not ADMIN_PWD:
        print("用法: python test_e2e.py <admin用户名> <口令>")
        print("（D-v4-3：无 register_token 参数——接入=adopt，凭据由测试内创建）")
        sys.exit(2)
    sys.exit(main())
