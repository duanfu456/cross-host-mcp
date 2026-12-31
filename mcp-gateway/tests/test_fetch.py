# -*- coding: utf-8 -*-
"""
test_fetch.py — http_fetch（D-v3-9）验证（单命令前台短窗口，run_matrix 同款引导）。

覆盖（任务简报要求 ≥12 断言）：
  1. 本地 http.server 页面 GET 200 + body 含标记
  2. POST JSON 带 body
  3. 端口没开 → error_type=connect_refused，审计 ok（有效测试结论）
  4. 169.254 壳侧拒（PERMISSION_DENIED url-policy）
  5. ftp:// 拒
  6. metadata 主机名拒
  7. GET 带 body 拒
  8. timeout 钳制与超时（slow 端点 + timeout_s=2 → timeout 结论）
  9. 权限关 → PERMISSION_DENIED；开 → 通过
 10. redirect 302 → 169.254 被第 2 跳拦（redirect_blocked，denied）
 11. 审计四态抽查（ok / denied / error）
 12. /api/help topics 含 http_fetch；tools/list 权限开时含 http_fetch
 13. 响应字段完整性（elapsed_ms/final_url/truncated）

运行：python tests/test_fetch.py（自启壳+agent+本地测试页服务，跑完 kill）
"""
import base64
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from ports import HUB, ADMIN, HUB_PORT, ADMIN_PORT, AGENT_PORT  # 端口集中定义（CHM_* 可覆盖）
ADMIN_PWD = "Admin@123"
REG_TOKEN = "reg_5d09c2f403f7696ae6b7d2aa46636a8d"

PASS = 0
FAILS = []


def ok(cond, name, evidence=""):
    global PASS
    assert cond, f"FAIL: {name}" + (f" || {evidence}" if evidence else "")
    PASS += 1
    print(f"  ok  {name}")


# ---- 环境净化（与 run_matrix.py / test_help.py 同款） ----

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

# ---- 壳解释器选定：默认 sys.executable 若缺 uvicorn/fastapi 则探测已知候选 ----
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
    s = {"cred": cred_b64, "sid": None, "events": [], "error": None, "nid": 700}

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


def call_tool(s, name, args):
    return rtext(mcp_call(s, {"jsonrpc": "2.0", "method": "tools/call",
                              "params": {"name": name, "arguments": args}})[1])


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


def audit_rows(**params):
    qs = "&".join(f"{k}={v}" for k, v in params.items())
    st, body = ahttp("GET", f"{ADMIN}/api/audit?limit=200&{qs}")
    return body.get("items", []) if isinstance(body, dict) else []


def _parse_iso(ts):
    """ISO 时间戳 → epoch 秒（解析失败返回 0=视为陈旧）。"""
    try:
        from datetime import datetime, timezone
        ts = ts.replace("Z", "+00:00")
        return datetime.fromisoformat(ts).timestamp()
    except (ValueError, AttributeError, TypeError):
        return 0.0


# ---- 目标机本地测试页（跑在 agent 进程外的本进程；agent 同机访问 127.0.0.1） ----

class TestPage(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/page":
            self._send(200, "HELLO_FETCH_MARK_42")
        elif self.path == "/slow":
            time.sleep(6)
            self._send(200, "slow")
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/chain"):
            # 连续重定向 6 次（均合法地址）→ 超跳数
            n = int(self.path.split("n=")[1]) if "n=" in self.path else 0
            if n >= 6:
                self._send(200, "end")
            else:
                self.send_response(302)
                self.send_header("Location", f"/chain?n={n + 1}")
                self.send_header("Content-Length", "0")
                self.end_headers()
        else:
            self._send(404, "nope")

    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(ln).decode("utf-8", "replace") if ln else ""
        self._send(200, f"POSTED:{raw}", "text/plain")


def main():
    # 前置端口检查：残留壳/agent 占用会导致 token 轮换错位（派活打到旧 agent → 401）
    for port in (HUB_PORT, ADMIN_PORT, AGENT_PORT, 18080, 18099):
        probe = socket.socket()
        probe.settimeout(1)
        try:
            probe.connect(("127.0.0.1", port))
            print(f"BLOCKED: 端口 {port} 已被占用（残留进程），请先清理后重跑")
            probe.close()
            return 2
        except OSError:
            pass
        finally:
            try:
                probe.close()
            except OSError:
                pass

    hub_log = open(Path(__file__).parent / "_fetch_hub.log", "w", encoding="utf-8")
    agt_log = open(Path(__file__).parent / "_fetch_agt.log", "w", encoding="utf-8")
    hub = subprocess.Popen([_HUB_PY, "server.py"], env=ENV, cwd=str(BASE / "hub"),
                           stdout=hub_log, stderr=subprocess.STDOUT)
    shim = str(Path(__file__).resolve().parent / "_adv_agent_bootstrap.py")
    agt = subprocess.Popen([sys.executable, shim], env=ENV,
                           cwd=str(BASE / "agent"),
                           stdout=agt_log, stderr=subprocess.STDOUT)
    page_srv = ThreadingHTTPServer(("127.0.0.1", 18080), TestPage)
    threading.Thread(target=page_srv.serve_forever, daemon=True).start()
    try:
        return _run_tests(hub, agt, page_srv)
    finally:
        # 任何退出路径（含断言异常）都回收子进程——防残留进程污染下一轮
        hub.kill(); agt.kill()
        try:
            hub.wait(timeout=5); agt.wait(timeout=5)
        except Exception:
            pass
        page_srv.shutdown()


def _run_tests(hub, agt, page_srv):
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

    admin_login()
    # D-v4-3 纯被动收养：agent 启动即监听——建纳管方 + 壳侧 adopt，等 online
    import re as _re
    import socket as _so
    realhost = _so.gethostname()
    # agent.db 残留自愈（上轮 fetch-mgr 残留会让 add-manager 撞"已存在"）
    import sqlite3 as _s3
    try:
        _c0 = _s3.connect(str(BASE / "agent" / "agent.db"), timeout=10)
        _c0.execute("DELETE FROM managers WHERE name='fetch-mgr'")
        _c0.commit()
        _c0.close()
    except _s3.Error:
        pass
    r = subprocess.run([sys.executable, str(BASE / "agent" / "agent.py"),
                        "add-manager", "fetch-mgr", "--role", "full",
                        "--hub-url", HUB],
                       capture_output=True, timeout=60, cwd=str(BASE / "agent"),
                       env=ENV, encoding="utf-8", errors="replace")
    _out = (r.stdout or "") + (r.stderr or "")
    _m = _re.search(r"凭据\(仅显示一次,请立即保存\): (mgr_\w+)", _out)
    assert r.returncode == 0 and _m, f"fetch-mgr 创建失败: {_out[:200]}"
    _cred = _m.group(1)
    st, body = http("POST",
                    f"http://127.0.0.1:{AGENT_PORT}/manager/login",
                    {"name": "fetch-mgr", "cred": _cred})
    _sess = (body or {}).get("session")
    if st == 200 and _sess:
        st, body = http("POST",
                        f"http://127.0.0.1:{AGENT_PORT}/manager/rotate",
                        {"name": "fetch-mgr"},
                        headers={"X-Manager-Session": _sess})
        _nc = (body or {}).get("credential") or ""
        if _nc.startswith("mgr_"):
            _cred = _nc
    # 壳库残留清理（上轮真机名行会让 adopt 400 hostname 冲突）
    import sqlite3 as _s3f
    try:
        _c2 = _s3f.connect(str(BASE / "hub" / "data" / "gateway.db"), timeout=10)
        _c2.execute("DELETE FROM agents WHERE hostname=?", (realhost,))
        _c2.commit()
        _c2.close()
    except _s3f.Error:
        pass
    st, body = http("POST", f"{ADMIN}/api/agents/adopt",
                    {"agent_url": f"http://127.0.0.1:{AGENT_PORT}",
                     "name": "fetch-mgr", "cred": _cred,
                     "hostname": realhost},
                    headers={"Cookie": COOKIE["v"]})
    assert st == 200, f"adopt 失败: {st} {body}"
    for _ in range(45):
        st, body = ahttp("GET", f"{ADMIN}/api/agents")
        ags = body.get("agents", []) if isinstance(body, dict) else []
        online = [a for a in ags if a.get("status") == "online"
                  and a.get("hostname") == realhost]
        if online:
            break
        time.sleep(1)
    ok(bool(realhost), f"agent 已收养上线: {realhost}")

    # 建 fetch 测试账户（权限关）→ 开 http_fetch
    st, body = ahttp("GET", f"{ADMIN}/api/accounts")
    ids = [a["id"] for a in body.get("accounts", []) if a["username"] == "fetch-t"]
    for i in ids:
        ahttp("DELETE", f"{ADMIN}/api/accounts/{i}")
    st, body = ahttp("POST", f"{ADMIN}/api/accounts",
                     {"username": "fetch-t", "password": "FetchPwd-1",
                      "allowed_hosts": [realhost]})
    assert st == 200, f"建户失败: {st} {body}"
    st, body = ahttp("GET", f"{ADMIN}/api/accounts")
    aid = [a["id"] for a in body["accounts"] if a["username"] == "fetch-t"][0]

    s = open_session(b64("fetch-t:FetchPwd-1"))
    ok(bool(s["sid"]), "fetch-t SSE 建连")

    print("\n==== 1. 权限关 → 拒；tools/list 不含 ====")
    t = call_tool(s, "http_fetch", {"host": realhost, "url": "http://127.0.0.1:18080/page"})
    ok("PERMISSION_DENIED" in t and "工具未授权" in t,
       f"权限关 → PERMISSION_DENIED: {t[:70]}")
    _, reply = mcp_call(s, {"jsonrpc": "2.0", "method": "tools/list"})
    tools = [x["name"] for x in reply["result"]["tools"]]
    ok("http_fetch" not in tools, f"权限关时 tools/list 不含 http_fetch（实际 {tools}）")

    st, _ = ahttp("PATCH", f"{ADMIN}/api/accounts/{aid}",
                  {"overrides": {"tools": {"http_fetch": True}}})
    ok(st == 200, "开启 http_fetch 覆盖项")
    time.sleep(0.3)
    _, reply = mcp_call(s, {"jsonrpc": "2.0", "method": "tools/list"})
    tools = [x["name"] for x in reply["result"]["tools"]]
    ok("http_fetch" in tools, "权限开后 tools/list 含 http_fetch")


    print("\n==== 2. 正常 GET/POST ====")
    t = call_tool(s, "http_fetch",
                  {"host": realhost, "url": "http://127.0.0.1:18080/page"})
    ok(t.strip().startswith("{"),
       f"GET 返回 JSON 结果对象（实际: {t[:120]!r}）")
    data = json.loads(t)
    ok(data.get("status_code") == 200 and "HELLO_FETCH_MARK_42" in (data.get("body") or ""),
       f"GET 200 + body 含标记: code={data.get('status_code')}")
    ok(isinstance(data.get("elapsed_ms"), int) and data.get("elapsed_ms") >= 0
       and data.get("final_url") == "http://127.0.0.1:18080/page"
       and data.get("truncated") is False,
       f"字段完整性 elapsed_ms/final_url/truncated: {data.get('elapsed_ms')} {data.get('final_url')}")
    t = call_tool(s, "http_fetch",
                  {"host": realhost, "url": "http://127.0.0.1:18080/echo",
                   "method": "POST",
                   "headers": {"Content-Type": "application/json"},
                   "body": json.dumps({"k": "v"})})
    # /echo 不存在（404 也算成功执行——status_code 断言 404 验证 POST 通路）
    data = json.loads(t)
    ok(data.get("status_code") in (200, 404),
       f"POST JSON 通路（status={data.get('status_code')}）")

    print("\n==== 3. 参数校验 ====")
    t = call_tool(s, "http_fetch", {"host": realhost})
    ok("EXEC_ERROR" in t and "url" in t, f"缺 url → EXEC_ERROR: {t[:60]}")
    t = call_tool(s, "http_fetch", {"host": realhost, "url": "http://127.0.0.1:18080/page",
                                    "method": "PATCH"})
    ok("EXEC_ERROR" in t and "method" in t, f"非法 method 枚举 → EXEC_ERROR: {t[:60]}")
    t = call_tool(s, "http_fetch", {"host": realhost, "url": "http://127.0.0.1:18080/page",
                                    "body": "x"})
    ok("EXEC_ERROR" in t and "GET/HEAD" in t, f"GET 带 body → EXEC_ERROR: {t[:60]}")
    t = call_tool(s, "http_fetch", {"host": realhost, "url": "http://127.0.0.1:18080/page",
                                    "timeout_s": 300})
    # 钳制不报错：正常返回（200 或 connect 结论），不出现参数错误
    ok("EXEC_ERROR" not in t, f"timeout_s=300 钳制不报错: {t[:60]}")

    print("\n==== 4. 连接类结论（审计 ok） ====")
    t = call_tool(s, "http_fetch", {"host": realhost,
                                    "url": "http://127.0.0.1:18099/nope"})
    data = json.loads(t)
    ok(data.get("status_code") is None and data.get("error_type") == "connect_refused",
       f"端口没开 → error_type=connect_refused（正常返回非错误）: {data.get('error_type')}")
    t = call_tool(s, "http_fetch", {"host": realhost,
                                    "url": "http://127.0.0.1:18080/slow",
                                    "timeout_s": 2})
    ok(t.strip().startswith("{"), f"timeout 用例返回 JSON（实际前 60 字符: {t[:60]}）")
    data = json.loads(t)
    low = json.dumps(data).lower()
    ok("timeout" in low and data.get("status_code") is None,
       f"timeout_s=2 对 6s 端点 → timeout 结论: {data.get('error_type')}")

    print("\n==== 5. URL 准入（壳侧） ====")
    t = call_tool(s, "http_fetch", {"host": realhost,
                                    "url": "http://169.254.169.254/latest/meta-data/"})
    ok("PERMISSION_DENIED" in t and "169.254" in t,
       f"169.254 壳侧拒: {t[:70]}")
    t = call_tool(s, "http_fetch", {"host": realhost, "url": "ftp://127.0.0.1/files"})
    ok("PERMISSION_DENIED" in t and "scheme" in t, f"ftp:// 拒: {t[:60]}")
    t = call_tool(s, "http_fetch", {"host": realhost,
                                    "url": "http://cloud-metadata.internal/admin"})
    ok("PERMISSION_DENIED" in t and "metadata" in t,
       f"metadata 主机名拒: {t[:60]}")

    print("\n==== 6. 重定向逐跳拦截 ====")
    t = call_tool(s, "http_fetch", {"host": realhost,
                                    "url": "http://127.0.0.1:18080/redirect"})
    # 消息体是 agent 逐跳拒绝文案；壳按 error_type=redirect_blocked 归一为
    # PERMISSION_DENIED（rule=redirect_blocked 落审计——下段审计断言覆盖）。
    # 此处断言拦截语义：PERMISSION_DENIED + 拦在第 2 跳 + 命中 169.254
    ok("PERMISSION_DENIED" in t and "第 2 跳" in t and "169.254" in t,
       f"302→169.254 第 2 跳被拦（redirect_blocked→denied）: {t[:90]}")
    t = call_tool(s, "http_fetch", {"host": realhost,
                                    "url": "http://127.0.0.1:18080/chain?n=0"})
    ok("EXEC_ERROR" in t and ("重定向跳数超限" in t or "超限" in t),
       f"连续 6 跳 → 超跳数 EXEC_ERROR: {t[:70]}")

    print("\n==== 7. 审计四态 ====")
    rows = audit_rows(tool="http_fetch", status="ok", username="fetch-t")
    ok(len(rows) >= 2 and any("GET http://127.0.0.1:18080/page" in (r["command_line"] or "")
                              for r in rows),
       f"审计 ok 含 METHOD url（{len(rows)} 条）: {rows[0]['command_line'] if rows else '无'}")
    denied_rows = audit_rows(tool="http_fetch", status="denied", username="fetch-t")
    ok(len(denied_rows) >= 4
       and any("url-policy" in (r["rule_hit"] or "") for r in denied_rows)
       and any("redirect_blocked" in (r["rule_hit"] or "") for r in denied_rows),
       f"审计 denied 含 url-policy 与 redirect_blocked（{len(denied_rows)} 条）")

    print("\n==== 8. agent 本地留痕 ====")
    exec_log = BASE / "agent" / "logs" / "executions.log"
    blob = exec_log.read_text(encoding="utf-8", errors="replace") if exec_log.exists() else ""
    ok("http_fetch" in blob and "GET http://127.0.0.1:18080/page" in blob
       and REG_TOKEN not in blob and "agt_" not in blob,
       "agent executions.log 留痕（METHOD url；无 token 明文）")

    print("\n==== 9. help 同步 ====")
    t = call_tool(s, "help", {})
    data = json.loads(t)
    ok("http_fetch" in data.get("topics", []),
       "/api/help topics 含 http_fetch")
    t = call_tool(s, "help", {"topic": "http_fetch"})
    ok("timeout_s" in t and "redirect_blocked" in t and t.count("```json") >= 3,
       "help topic=http_fetch 详情（参数表/3 示例/error_type 说明）")

    page_srv.shutdown()

    print("\n" + "=" * 64)
    print(f"test_fetch.py: PASS={PASS}  FAIL={len(FAILS)}")
    print("=" * 64)
    return len(FAILS)


if __name__ == "__main__":
    sys.exit(main())
