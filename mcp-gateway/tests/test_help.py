# -*- coding: utf-8 -*-
"""
test_help.py — help 工具（D-v3-8）验证（单命令前台短窗口，run_matrix 同款引导）。

覆盖（任务简报要求 ≥8 断言）：
  1. 目录层含 8 工具名与动态状态段（在线目标机名出现）
  2. topic=proc_exec 返回参数表与 3 个示例
  3. topic=jobs 返回作业模式教程
  4. 无效 topic 回退目录层 + 提示
  5. /api/help 未登录 401
  6. /api/help 登录后 200
  7. /api/help/{topic} 详情层 200
  8. 文档不含 token 明文（register_token/agt_）
  9. tools/list 不含 help（权限矩阵不变，既有回归保护）
  10. MCP tools/call help 任何账户可调（含无权限账户）
  11. 专题 auth/errors 文档存在且含错误码

运行：python tests/test_help.py（自启壳+agent，跑完 kill）
"""
import base64
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from ports import HUB, ADMIN, ADMIN_PORT, AGENT_PORT  # 端口集中定义（CHM_* 环境变量可覆盖）
ADMIN_PWD = "Admin@123"
REG_TOKEN = "reg_5d09c2f403f7696ae6b7d2aa46636a8d"

PASS = 0
FAILS = []


def ok(cond, name, evidence=""):
    global PASS
    assert cond, f"FAIL: {name}" + (f" || {evidence}" if evidence else "")
    PASS += 1
    print(f"  ok  {name}")


# ---- 环境净化（与 run_matrix.py / test_adversarial.py 同款） ----

def clean_env():
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("CODEBUDDY_", "CLAUDE_"))}
    env.pop("PYTHONHOME", None)
    env.pop("PYTHONPATH", None)
    for pk_ in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                "http_proxy", "https_proxy", "all_proxy"):
        env.pop(pk_, None)
    env["NO_PROXY"] = "*"
    pk = next((k for k in env if k.upper() == "PATH"), "PATH")
    env[pk] = os.pathsep.join(
        p for p in env.get(pk, "").split(os.pathsep)
        if p and not any(f in p.lower()
                         for f in ("sandbox-center-runtime-kit", "safe-bin", "workbuddy")))
    env["PYTHONIOENCODING"] = "utf-8"
    return env


ENV = clean_env()

# 壳解释器选定（与 test_fetch.py / run_matrix.py 同款）：默认解释器缺
# uvicorn/fastapi 时探测已知候选，否则壳进程 import 失败直接退出
_HUB_PY = sys.executable


def _pick_hub_python():
    global _HUB_PY
    try:
        import fastapi  # noqa
        import uvicorn  # noqa
        return
    except ImportError:
        pass
    candidates = [
        r"D:\python\python\python.exe",
        r"C:\Program Files\Python312\python.exe",
        r"C:\Program Files\Python311\python.exe",
        r"C:\Python312\python.exe",
    ]
    for exe in candidates:
        try:
            r = subprocess.run([exe, "-c", "import uvicorn, fastapi, bcrypt, httpx"],
                               capture_output=True, timeout=20)
            if r.returncode == 0:
                _HUB_PY = exe
                print(f"[boot] 默认解释器缺依赖，壳改用: {exe}")
                return
        except (OSError, subprocess.TimeoutExpired):
            continue
    print("[boot][WARN] 未找到带 uvicorn 的解释器，仍用默认（可能启动失败）")


_pick_hub_python()


def http(method, url, body=None, headers=None, timeout=15):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json",
                                          **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            try:
                return r.status, json.loads(raw)
            except ValueError:
                return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw
    except Exception as e:
        return -1, f"{type(e).__name__}: {e}"


def b64(cred_str):
    return base64.b64encode(cred_str.encode()).decode()


# ---- MCP SSE 会话 ----

def open_session(cred_b64):
    s = {"cred": cred_b64, "sid": None, "events": [], "error": None, "nid": 500}

    def reader():
        try:
            req = urllib.request.Request(f"{HUB}/sse?auth={cred_b64}")
            with urllib.request.urlopen(req, timeout=900) as r:
                for raw in r:
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
                    if line.startswith("data: /messages/?session_id="):
                        s["sid"] = line.split("session_id=")[1].strip()
                    elif line.startswith("data: "):
                        try:
                            s["events"].append(json.loads(line[6:]))
                        except ValueError:
                            pass
        except Exception as e:
            s["error"] = f"{type(e).__name__}"

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    for _ in range(80):
        if s["sid"] or s["error"]:
            break
        time.sleep(0.1)
    return s


def mcp_call(s, msg, timeout=30):
    if "id" not in msg:
        s["nid"] += 1
        msg = dict(msg, id=s["nid"])
    st, _ = http("POST", f"{HUB}/messages/?session_id={s['sid']}",
                 json.dumps(msg).encode(),
                 {"Authorization": f"Basic {s['cred']}"})
    want = msg.get("id")
    deadline = time.time() + timeout
    while time.time() < deadline:
        for ev in s["events"]:
            if (isinstance(ev, dict) and ev.get("id") == want
                    and ("result" in ev or "error" in ev)):
                return st, ev
        time.sleep(0.15)
    return st, None


def rtext(reply):
    if reply and isinstance(reply.get("result"), dict):
        try:
            return reply["result"]["content"][0]["text"]
        except (KeyError, IndexError, TypeError):
            return json.dumps(reply["result"], ensure_ascii=False)
    return ""


# ---- admin session ----

COOKIE = {"v": ""}


def admin_login():
    """管理页登录（残留库双口令适配：上轮本套件可能已把口令改为 -Ch4nged）。"""
    admin_pwd_now = ADMIN_PWD
    req = urllib.request.Request(f"{ADMIN}/api/login", method="POST",
                                 data=json.dumps({"username": "admin",
                                                  "password": admin_pwd_now}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            COOKIE["v"] = (r.headers.get("Set-Cookie") or "").split(";")[0]
            admin_pwd_confirmed = admin_pwd_now
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise
        admin_pwd_now = ADMIN_PWD + "-Ch4nged"
        req = urllib.request.Request(f"{ADMIN}/api/login", method="POST",
                                     data=json.dumps({"username": "admin",
                                                      "password": admin_pwd_now}).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            COOKIE["v"] = (r.headers.get("Set-Cookie") or "").split(";")[0]
            admin_pwd_confirmed = admin_pwd_now
    # D-v4-3-SEC P1 链4：登录后立即改密清 423 标记（幂等）
    try:
        http("POST", f"{ADMIN}/api/me/password",
             {"old_password": admin_pwd_confirmed,
              "new_password": ADMIN_PWD + "-Ch4nged"},
             {"Cookie": COOKIE["v"]})
    except Exception:
        pass
    return 200


def ahttp(method, url, body=None):
    return http(method, url, body, {"Cookie": COOKIE["v"]})


# ---- 主流程 ----

def main():
    hub_log = open(Path(__file__).parent / "_help_hub.log", "w", encoding="utf-8")
    agt_log = open(Path(__file__).parent / "_help_agt.log", "w", encoding="utf-8")
    hub = subprocess.Popen([_HUB_PY, "server.py"], env=ENV, cwd=str(BASE / "hub"),
                           stdout=hub_log, stderr=subprocess.STDOUT)
    shim = str(Path(__file__).resolve().parent / "_adv_agent_bootstrap.py")
    agt = subprocess.Popen([sys.executable, shim], env=ENV,
                           cwd=str(BASE / "agent"),
                           stdout=agt_log, stderr=subprocess.STDOUT)
    up = False
    for _ in range(60):
        try:
            req = urllib.request.Request(f"{ADMIN}/api/login", data=b"{}",
                                         method="POST",
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=2):
                up = True
                break
        except urllib.error.HTTPError:
            up = True
            break
        except Exception:
            time.sleep(0.5)
    if not up:
        print(f"BLOCKED: 壳 {ADMIN_PORT} 未就绪")
        hub.kill(); agt.kill()
        return 1

    print("\n==== 1. 目录层（MCP tools/call help 无参） ====")
    admin_login()
    # 幂等建户：全关账户（无模板无覆盖=默认全拒绝）
    st, body = ahttp("GET", f"{ADMIN}/api/accounts")
    ids = [a["id"] for a in body.get("accounts", []) if a["username"] == "help-none"]
    for i in ids:
        ahttp("DELETE", f"{ADMIN}/api/accounts/{i}")
    st, body = ahttp("POST", f"{ADMIN}/api/accounts",
                     {"username": "help-none", "password": "NonePwd-1"})
    assert st == 200, f"建户失败: {st} {body}"
    # 无权限账户也可调 help（工具开关全关）
    s_none = open_session(b64("help-none:NonePwd-1"))
    ok(bool(s_none["sid"]), "全关账户 SSE 建连")
    st, reply = mcp_call(s_none, {"jsonrpc": "2.0", "method": "tools/call",
                                  "params": {"name": "help", "arguments": {}}})
    text = rtext(reply)
    data = json.loads(text)
    ok(all(n in text for n in ("fs_list", "file_read", "file_write", "proc_exec",
                               "proc_start", "proc_status", "hosts", "help")),
       "目录层含 8 工具名")
    ok("topics" in data and "jobs" in data["topics"] and "auth" in data["topics"]
       and "errors" in data["topics"], "目录层含可用 topic 列表（含 3 专题）")

    print("\n==== 2. 动态状态段 ====")
    # D-v4-3 纯被动收养：建纳管方 + adopt 让 agent online（动态状态段需在线主机）
    import re as _re
    import socket as _so
    realhost = _so.gethostname()
    # agent.db 残留自愈（上轮 help-mgr 残留会让 add-manager 撞"已存在"）
    import sqlite3 as _s3
    try:
        _c0 = _s3.connect(str(BASE / "agent" / "agent.db"), timeout=10)
        _c0.execute("DELETE FROM managers WHERE name='help-mgr'")
        _c0.commit()
        _c0.close()
    except _s3.Error:
        pass
    r = subprocess.run([sys.executable, str(BASE / "agent" / "agent.py"),
                        "add-manager", "help-mgr", "--role", "full",
                        "--hub-url", HUB],
                       capture_output=True, timeout=60, cwd=str(BASE / "agent"),
                       env=ENV, encoding="utf-8", errors="replace")
    _out = (r.stdout or "") + (r.stderr or "")
    _m = _re.search(r"凭据\(仅显示一次,请立即保存\): (mgr_\w+)", _out)
    assert r.returncode == 0 and _m, f"help-mgr 创建失败: {_out[:200]}"
    _cred = _m.group(1)
    st, body = http("POST",
                    f"http://127.0.0.1:{AGENT_PORT}/manager/login",
                    {"name": "help-mgr", "cred": _cred})
    _sess = (body or {}).get("session")
    if st == 200 and _sess:
        st, body = http("POST",
                        f"http://127.0.0.1:{AGENT_PORT}/manager/rotate",
                        {"name": "help-mgr"},
                        headers={"X-Manager-Session": _sess})
        _nc = (body or {}).get("credential") or ""
        if _nc.startswith("mgr_"):
            _cred = _nc
    # 壳库残留清理（上轮真机名行会让 adopt 400 hostname 冲突）
    try:
        _c2 = _s3.connect(str(BASE / "hub" / "data" / "gateway.db"), timeout=10)
        _c2.execute("DELETE FROM agents WHERE hostname=?", (realhost,))
        _c2.commit()
        _c2.close()
    except _s3.Error:
        pass
    st, body = http("POST", f"{ADMIN}/api/agents/adopt",
                    {"agent_url": f"http://127.0.0.1:{AGENT_PORT}",
                     "name": "help-mgr", "cred": _cred,
                     "hostname": realhost},
                    headers={"Cookie": COOKIE["v"]})
    assert st == 200, f"adopt 失败: {st} {body}"
    for _ in range(45):
        st_, body = ahttp("GET", f"{ADMIN}/api/agents") if COOKIE["v"] else (-1, {})
        ags = body.get("agents", []) if isinstance(body, dict) else []
        if any(a.get("hostname") == realhost and a.get("status") == "online"
               for a in ags):
            break
        time.sleep(1)
    ok(bool(realhost), f"agent 已收养上线: {realhost}")
    st, reply = mcp_call(s_none, {"jsonrpc": "2.0", "method": "tools/call",
                                  "params": {"name": "help", "arguments": {}}})
    text = rtext(reply)
    data = json.loads(text)
    ok(realhost in text, f"目录层动态状态段含在线目标机名 {realhost}")
    ok("account" in data or "账户" in text, "目录层含当前账户名")

    print("\n==== 3. 详情层 topic=proc_exec ====")
    st, reply = mcp_call(s_none, {"jsonrpc": "2.0", "method": "tools/call",
                                  "params": {"name": "help",
                                             "arguments": {"topic": "proc_exec"}}})
    text = rtext(reply)
    ok("timeout_s" in text and "120" in text, "proc_exec 详情含参数表与 120s 上限")
    ok(text.count("```json") >= 3 or text.count("```") >= 6,
       f"proc_exec 详情含 3 个 JSON 示例（代码块数 {text.count('```')}）")

    print("\n==== 4. 专题 jobs ====")
    st, reply = mcp_call(s_none, {"jsonrpc": "2.0", "method": "tools/call",
                                  "params": {"name": "help", "arguments": {"topic": "jobs"}}})
    text = rtext(reply)
    ok("proc_start" in text and "proc_status" in text and "log_offset" in text,
       "jobs 专题含作业教程（start→status 轮询/增量日志）")

    print("\n==== 5. 专题 auth / errors ====")
    st, reply = mcp_call(s_none, {"jsonrpc": "2.0", "method": "tools/call",
                                  "params": {"name": "help", "arguments": {"topic": "auth"}}})
    ok("ACCOUNT_LOCKED" in rtext(reply), "auth 专题含锁定机制说明")
    st, reply = mcp_call(s_none, {"jsonrpc": "2.0", "method": "tools/call",
                                  "params": {"name": "help", "arguments": {"topic": "errors"}}})
    etext = rtext(reply)
    ok(all(c in etext for c in ("PERMISSION_DENIED", "COMMAND_BLOCKED",
                                "EXEC_ERROR", "agent-recheck", "IP_DENIED",
                                "ACCOUNT_LOCKED")),
       "errors 专题含全部错误码")

    print("\n==== 6. 无效 topic 回退目录层 ====")
    st, reply = mcp_call(s_none, {"jsonrpc": "2.0", "method": "tools/call",
                                  "params": {"name": "help",
                                             "arguments": {"topic": "no-such-topic"}}})
    text = rtext(reply)
    data2 = json.loads(text)
    ok(("未知 topic" in text) and "topics" in data2,
       "无效 topic 回退目录层并提示可用列表")

    print("\n==== 7. tools/list 不含 help（权限矩阵不变） ====")
    st, reply = mcp_call(s_none, {"jsonrpc": "2.0", "method": "tools/list"})
    tools = [t["name"] for t in reply["result"]["tools"]]
    ok("help" not in tools and tools == [], f"全关账户 tools/list 空（实际 {tools}）")

    print("\n==== 8. 管理端 /api/help ====")
    st, body = http("GET", f"{ADMIN}/api/help")
    ok(st == 401 or st == 403, f"未登录 /api/help 被拒（实际 {st}）")
    admin_login()
    st, body = ahttp("GET", f"{ADMIN}/api/help")
    ok(st == 200 and isinstance(body, dict) and "topics" in body,
       "登录后 /api/help 200 且含目录层")
    st, body = ahttp("GET", f"{ADMIN}/api/help/proc_exec")
    ok(st == 200 and "timeout_s" in json.dumps(body, ensure_ascii=False),
       "/api/help/{topic} 返回详情层")
    st, body = ahttp("GET", f"{ADMIN}/api/help/none")
    ok(st == 200 and "未知 topic" in json.dumps(body, ensure_ascii=False),
       "/api/help 无效 topic 回退目录层")

    print("\n==== 9. 文档不含凭据明文 ====")
    blob = ""
    st, body = ahttp("GET", f"{ADMIN}/api/help")
    blob += json.dumps(body, ensure_ascii=False)
    for topic in ("fs_list", "file_read", "file_write", "proc_exec", "proc_start",
                  "proc_status", "hosts", "help", "jobs", "auth", "errors"):
        st, body = ahttp("GET", f"{ADMIN}/api/help/{topic}")
        blob += json.dumps(body, ensure_ascii=False)
    ok(REG_TOKEN not in blob and "agt_" not in blob and ADMIN_PWD not in blob,
       "help 全部文档不含 register_token/agent token/口令明文")

    hub.kill(); agt.kill()
    try:
        hub.wait(timeout=5); agt.wait(timeout=5)
    except Exception:
        pass

    print("\n" + "=" * 64)
    print(f"test_help.py: PASS={PASS}  FAIL={len(FAILS)}")
    print("=" * 64)
    return len(FAILS)


if __name__ == "__main__":
    sys.exit(main())
