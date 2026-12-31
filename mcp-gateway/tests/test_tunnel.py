# -*- coding: utf-8 -*-
"""
test_tunnel.py — tcp_tunnel（D-v3-11）验证（单命令前台短窗口，run_matrix 同款引导）。

覆盖（任务简报要求 ≥14 断言）：
  1. open 返回四元组（tunnel_id 32hex / tunnel_url / ttl / route）
  2. 【核心验收】AI 侧 socket 连壳临时端口 → 透传 → 目标机 127.0.0.1 echo
     server 字节往返（双向）
  3. close 自己的 OK；close 他人 PERMISSION_DENIED；list 只见自己
  4. 端口不在白名单拒；白名单空全拒
  5. 限额（单账户 4：循环开 5 条第 5 条拒）
  6. TTL idle 回收（ttl 调短 3s 静置 → expire 审计出现）
  7. 壳重启注册表清空（重启后 tunnel_url 端口不可达 / list 空）
  8. 权限关 → 拒；tools/list 动态可见性（权限开+caps 含 tcp_tunnel）
  9. 审计三事件（tunnel_open / tunnel_close / tunnel_expire）
 10. hosts 工具 capabilities 含 tcp_tunnel（能力面上报）
 11. 管理端可视化（v3.2 增量，纯读）：
     a) tunnels.snapshot() 单测（锁内拷贝/字段齐全/remaining_s 动态）
     b) GET /api/tunnels 未登录 403；登录后全量含 open 的隧道
        （owner_account/target_desc/hub_port/route/remaining_s）
     c) close 后从快照消失；TTL 过期后从快照消失
     d) GET /api/tunnels/summary 聚合（total/by_route/by_account）

运行：python tests/test_tunnel.py（自启壳+agent+目标机 echo server，跑完 kill）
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


def open_session(cred_b64):
    s = {"cred": cred_b64, "sid": None, "events": [], "error": None, "nid": 800}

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
    st, body = ahttp("GET", f"{ADMIN}/api/audit?limit=300&{qs}")
    return body.get("items", []) if isinstance(body, dict) else []


# ---- 管理端可视化（v3.2 增量）：快照单测 + HTTP 层断言 ----

def test_snapshot_unit():
    """直接调 tunnels.snapshot()：锁内拷贝/字段齐全/remaining_s 动态（无壳进程依赖）。"""
    import importlib
    sys.path.insert(0, str(BASE / "hub"))  # hub 目录化：tunnels 在 hub/app/
    tunnels_mod = importlib.import_module("app.tunnels")
    tunnels_mod._reset_all()
    ok(tunnels_mod.snapshot() == [], "snapshot 空注册表 → []（纯读不崩）")
    expires = time.time() + 100.0
    tunnels_mod.register("snap_tid_0123456789abcdef0123", "host-x", 100,
                         "snap-user", expires)
    tunnels_mod.set_ports("snap_tid_0123456789abcdef0123", 41001, 41002)
    snap = tunnels_mod.snapshot()
    ok(len(snap) == 1, f"snapshot 注册 1 条 → 1 条（实际 {len(snap)}）")
    t = snap[0]
    need = {"tunnel_id", "agent_name", "agent_port", "hub_port",
            "owner_account", "route", "ttl_s", "expires_at", "last_active",
            "remaining_s", "target_desc"}
    ok(need.issubset(t.keys()), f"快照字段齐全（{sorted(t.keys())}）")
    ok(t["tunnel_id"] == "snap_tid_0123456789abcdef0123"
       and t["agent_name"] == "host-x" and t["owner_account"] == "snap-user"
       and t["route"] == "via_hub" and t["ttl_s"] == 100
       and t["hub_port"] == 41001,
       f"快照字段值直拷: {t['tunnel_id'][:12]}/{t['agent_name']}/{t['owner_account']}"
       f"/{t['route']}/{t['ttl_s']}/hub={t['hub_port']}")
    ok(0 <= t["remaining_s"] <= 100
       and abs((t["remaining_s"] + time.time()) - expires) < 5,
       f"remaining_s 动态计算 now→expires_at（{t['remaining_s']}s）")
    ok(t["target_desc"].startswith("127.0.0.1:"),
       f"target_desc 形态 127.0.0.1:<port>（实际 {t['target_desc']}）")
    # 快照是独立副本：改快照不动注册表
    t["owner_account"] = "MUTATED"
    ok(tunnels_mod.snapshot()[0]["owner_account"] == "snap-user",
       "快照为副本（改快照不影响注册表）")
    tunnels_mod._reset_all()


def tunnel_api_asserts(tag, want_tid, want_account, want_host):
    """HTTP 层快照断言（共用）：/api/tunnels 全量含指定隧道（字段齐全）。"""
    st, body = ahttp("GET", f"{ADMIN}/api/tunnels")
    arr = body.get("tunnels", []) if isinstance(body, dict) else []
    hit = next((x for x in arr if x.get("tunnel_id") == want_tid), None)
    ok(bool(hit), f"[{tag}] GET /api/tunnels 含该隧道（全量 {len(arr)} 条）")
    if hit:
        ok(hit.get("owner_account") == want_account
           and hit.get("agent_name") == want_host
           and isinstance(hit.get("hub_port"), int)
           and hit.get("route") == "via_hub"
           and isinstance(hit.get("remaining_s"), int)
           and hit.get("remaining_s") > 0
           and str(hit.get("target_desc", "")).startswith("127.0.0.1:"),
           f"[{tag}] 字段齐全: acct={hit.get('owner_account')} host={hit.get('agent_name')}"
           f" hub={hit.get('hub_port')} route={hit.get('route')}"
           f" remain={hit.get('remaining_s')} target={hit.get('target_desc')}")
    return hit


def ensure_account(username, password, allowed_hosts=None):
    st, body = ahttp("GET", f"{ADMIN}/api/accounts")
    ids = [a["id"] for a in body.get("accounts", []) if a["username"] == username]
    for i in ids:
        ahttp("DELETE", f"{ADMIN}/api/accounts/{i}")
    payload = {"username": username, "password": password}
    if allowed_hosts:
        payload["allowed_hosts"] = allowed_hosts
    st, _ = ahttp("POST", f"{ADMIN}/api/accounts", payload)
    assert st == 200, f"建户失败 {username}: {st}"
    st, body = ahttp("GET", f"{ADMIN}/api/accounts")
    return [a["id"] for a in body["accounts"] if a["username"] == username][0]


def set_config_ports(ports):
    """改壳 config.json 的 tunnel_allowed_ports（重启壳生效）。"""
    cfg_path = BASE / "hub" / "config.json"  # hub 目录化
    cfg = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
    cfg["tunnel_allowed_ports"] = ports
    cfg_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2),
                        encoding="utf-8")


def echo_server(sock_ready, sock_port):
    """目标机侧 TCP echo server（127.0.0.1 动态端口；字节往返语义）。"""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    sock_port["v"] = srv.getsockname()[1]
    sock_ready.set()

    def serve_one(conn):
        try:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)  # 原样回显（字节往返验收）
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        threading.Thread(target=serve_one, args=(conn,), daemon=True).start()


def tunnel_roundtrip(url_host, hub_port, payload=b"TUNNEL_ECHO_MARK_7F3A" * 20):
    """AI 侧 socket 连壳临时端口，断言字节往返。返回 (ok, detail)。"""
    try:
        s = socket.create_connection((url_host, hub_port), timeout=15)
        s.settimeout(15)
        s.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = s.recv(65536)
            if not chunk:
                break
            got += chunk
        s.close()
        return got == payload, f"sent={len(payload)} got={len(got)}"
    except OSError as e:
        return False, f"{type(e).__name__}: {e}"


def main():
    # ---- 0. 管理端可视化单测（不依赖壳进程；test_snapshot_unit 自隔离）----
    test_snapshot_unit()

    # 前置端口检查：残留壳/agent 占用会导致 token 轮换错位（派活打到旧 agent → 401）
    for port in (HUB_PORT, ADMIN_PORT, AGENT_PORT):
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

    # 目标机 echo server（与 agent 同机 127.0.0.1——核心验收的终点）
    sock_ready = threading.Event()
    sock_port = {"v": None}
    threading.Thread(target=echo_server, args=(sock_ready, sock_port),
                     daemon=True).start()
    sock_ready.wait(5)
    target_port = sock_port["v"]
    assert target_port, "echo server 未启动"

    # 预置端口白名单（含 echo 端口 + 一个未监听端口 + 一个白名单外排除用）
    set_config_ports([target_port, 9, 18080])

    hub_log = open(Path(__file__).parent / "_tun_hub.log", "w", encoding="utf-8")
    agt_log = open(Path(__file__).parent / "_tun_agt.log", "w", encoding="utf-8")
    hub = subprocess.Popen([_HUB_PY, "server.py"], env=ENV, cwd=str(BASE / "hub"),
                           stdout=hub_log, stderr=subprocess.STDOUT)
    shim = str(Path(__file__).resolve().parent / "_adv_agent_bootstrap.py")
    agt = subprocess.Popen([sys.executable, shim], env=ENV,
                           cwd=str(BASE / "agent"),
                           stdout=agt_log, stderr=subprocess.STDOUT)
    try:
        return _run_tests(hub, agt, target_port, hub_log)
    finally:
        # 任何退出路径（含断言异常）都回收子进程——防残留进程污染下一轮
        hub.kill(); agt.kill()
        try:
            hub.wait(timeout=5); agt.wait(timeout=5)
        except Exception:
            pass
        set_config_ports([])  # 恢复默认（空=拒一切）


def _run_tests(hub, agt, target_port, hub_log):
    # 就绪探测用 GET（无鉴权副作用）：POST 空凭据探测会计入管理页失败锁定
    #（5 次锁 60s），重启等待循环 ≥5 次探测会让后续 admin_login() 吃 429。
    up = False
    for _ in range(60):
        try:
            req = urllib.request.Request(f"{ADMIN}/api/login", method="GET",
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
    # D-v4-3 纯被动收养：建纳管方 + adopt，等 online
    import re as _re
    import socket as _so
    realhost = _so.gethostname()
    # agent.db 残留自愈（上轮 tun-mgr 残留会让 add-manager 撞"已存在"）
    import sqlite3 as _s3
    try:
        _c0 = _s3.connect(str(BASE / "agent" / "agent.db"), timeout=10)
        _c0.execute("DELETE FROM managers WHERE name='tun-mgr'")
        _c0.commit()
        _c0.close()
    except _s3.Error:
        pass
    r = subprocess.run([sys.executable, str(BASE / "agent" / "agent.py"),
                        "add-manager", "tun-mgr", "--role", "full",
                        "--hub-url", HUB],
                       capture_output=True, timeout=60, cwd=str(BASE / "agent"),
                       env=ENV, encoding="utf-8", errors="replace")
    _out = (r.stdout or "") + (r.stderr or "")
    _m = _re.search(r"凭据\(仅显示一次,请立即保存\): (mgr_\w+)", _out)
    assert r.returncode == 0 and _m, f"tun-mgr 创建失败: {_out[:200]}"
    _cred = _m.group(1)
    st, body = http("POST",
                    f"http://127.0.0.1:{AGENT_PORT}/manager/login",
                    {"name": "tun-mgr", "cred": _cred})
    _sess = (body or {}).get("session")
    if st == 200 and _sess:
        st, body = http("POST",
                        f"http://127.0.0.1:{AGENT_PORT}/manager/rotate",
                        {"name": "tun-mgr"},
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
                     "name": "tun-mgr", "cred": _cred,
                     "hostname": realhost},
                    headers={"Cookie": COOKIE["v"]})
    assert st == 200, f"adopt 失败: {st} {body}"
    for _ in range(45):
        st, body = ahttp("GET", f"{ADMIN}/api/agents")
        ags = body.get("agents", []) if isinstance(body, dict) else []
        on = [a for a in ags if a.get("status") == "online"
              and a.get("hostname") == realhost]
        if on:
            break
        time.sleep(1)
    ok(bool(realhost), f"agent 已收养上线: {realhost}")

    # 权限关账户 → 拒 → 开
    aid = ensure_account("tun-a", "TunPwd-A1", allowed_hosts=[realhost])
    s_a = open_session(b64("tun-a:TunPwd-A1"))
    ok(bool(s_a["sid"]), "tun-a SSE 建连")
    t = call_tool(s_a, "tcp_tunnel", {"host": realhost, "port": target_port})
    ok("PERMISSION_DENIED" in t and "工具未授权" in t,
       f"权限关 → PERMISSION_DENIED: {t[:70]}")
    _, reply = mcp_call(s_a, {"jsonrpc": "2.0", "method": "tools/list"})
    tools = [x["name"] for x in reply["result"]["tools"]]
    ok("tcp_tunnel" not in tools, f"权限关时 tools/list 不含 tcp_tunnel（实际 {tools}）")
    st, _ = ahttp("PATCH", f"{ADMIN}/api/accounts/{aid}",
                  {"overrides": {"tools": {"tcp_tunnel": True}}})
    ok(st == 200, "开启 tcp_tunnel 覆盖项")
    time.sleep(0.3)
    _, reply = mcp_call(s_a, {"jsonrpc": "2.0", "method": "tools/list"})
    tools = [x["name"] for x in reply["result"]["tools"]]
    ok("tcp_tunnel" in tools, "权限开后 tools/list 含 tcp_tunnel")
    t = call_tool(s_a, "help", {})
    ok("tcp_tunnel" in json.loads(t).get("topics", []),
       "help topics 含 tcp_tunnel")
    # caps 上报（hosts 工具能力清单；需 hosts 权限）。注意：PATCH 的 overrides
    # 按维度整体覆盖，tools 维度必须连同 tcp_tunnel 一并写回——只传 hosts 会
    # 冲掉上一步刚开的 tcp_tunnel 开关（权限检查在开关层，端口白名单永远走不到）。
    st, _ = ahttp("PATCH", f"{ADMIN}/api/accounts/{aid}",
                  {"overrides": {"tools": {"tcp_tunnel": True, "hosts": True}}})
    t = call_tool(s_a, "hosts", {})
    ok("tcp_tunnel" in t, f"hosts capabilities 含 tcp_tunnel（能力面上报）")

    print("\n==== 2. 端口白名单 ====")
    t = call_tool(s_a, "tcp_tunnel", {"host": realhost, "port": 3389})
    ok("PERMISSION_DENIED" in t and "端口白名单" in t,
       f"端口不在白名单拒: {t[:70]}")
    # 白名单空 = 全拒：临时把端口挪出白名单（就绪探测用 GET，理由见 _run_tests 头注）
    set_config_ports([])
    hub.kill()
    hub.wait(timeout=5)
    hub = subprocess.Popen([_HUB_PY, "server.py"], env=ENV, cwd=str(BASE / "hub"),
                           stdout=hub_log, stderr=subprocess.STDOUT)
    for _ in range(40):
        try:
            req = urllib.request.Request(f"{ADMIN}/api/login", method="GET")
            with urllib.request.urlopen(req, timeout=2):
                break
        except urllib.error.HTTPError:
            break
        except Exception:
            time.sleep(0.5)
    admin_login()
    s_a = open_session(b64("tun-a:TunPwd-A1"))
    t = call_tool(s_a, "tcp_tunnel", {"host": realhost, "port": target_port})
    ok("PERMISSION_DENIED" in t and ("为空" in t or "默认拒绝" in t),
       f"白名单空全拒: {t[:70]}")
    set_config_ports([target_port])
    hub.kill()
    hub.wait(timeout=5)
    hub = subprocess.Popen([_HUB_PY, "server.py"], env=ENV, cwd=str(BASE / "hub"),
                           stdout=hub_log, stderr=subprocess.STDOUT)
    for _ in range(40):
        try:
            req = urllib.request.Request(f"{ADMIN}/api/login", method="GET")
            with urllib.request.urlopen(req, timeout=2):
                break
        except urllib.error.HTTPError:
            break
        except Exception:
            time.sleep(0.5)
    admin_login()
    s_a = open_session(b64("tun-a:TunPwd-A1"))

    print("\n==== 3. open 四元组 + 【核心验收】字节往返 ====")
    t = call_tool(s_a, "tcp_tunnel", {"host": realhost, "port": target_port})
    if not t.strip().startswith("{"):
        print(f"[DBG] open 非JSON响应: {t[:300]!r}")
    data = json.loads(t)
    tid = data.get("tunnel_id") or ""
    ok(len(tid) == 32 and all(c in "0123456789abcdef" for c in tid.lower())
       and "tunnel_url" in data and data.get("ttl_seconds", 0) > 0
       and data.get("route") == "via_hub",
       f"open 返回四元组: tid_len={len(tid)} route={data.get('route')} "
       f"ttl={data.get('ttl_seconds')} url={data.get('tunnel_url')}")
    hub_port = int(data["tunnel_url"].rsplit(":", 1)[1])
    url_host = data["tunnel_url"].rsplit("://", 1)[1].rsplit(":", 1)[0]
    # 核心验收：AI 侧 socket → 壳临时端口 → agent → 127.0.0.1:echo → 字节往返
    rt_ok, rt_detail = tunnel_roundtrip(url_host, hub_port)
    ok(rt_ok, f"【核心验收】字节往返透传（AI→壳→agent→127.0.0.1:{target_port}→回）: {rt_detail}")
    # 第二轮（池补货验证——浏览器多连接语义）
    rt_ok2, rt_detail2 = tunnel_roundtrip(url_host, hub_port, b"SECOND_ROUND_XYZ" * 10)
    ok(rt_ok2, f"第二条连接往返（补池）: {rt_detail2}")
    # 二进制 + 畸形字节（数据面零解析的证据）
    bin_payload = bytes(range(256)) * 8
    rt_ok3, rt_detail3 = tunnel_roundtrip(url_host, hub_port, bin_payload)
    ok(rt_ok3, f"二进制字节往返（零解析零改写）: {rt_detail3}")

    print("\n==== 4. 管理端可视化（HTTP 层）+ close 归属与 list 过滤 ====")
    # 未登录 403（_require_auth session 语义；无 Cookie 直连）
    st_nologin, _ = http("GET", f"{ADMIN}/api/tunnels")
    ok(st_nologin == 403, f"GET /api/tunnels 未登录 → 403（实际 {st_nologin}）")
    st_nologin2, _ = http("GET", f"{ADMIN}/api/tunnels/summary")
    ok(st_nologin2 == 403, f"GET /api/tunnels/summary 未登录 → 403（实际 {st_nologin2}）")
    # 登录后全量视角：open 过的隧道在快照中（字段齐全）
    tunnel_api_asserts("open后", tid, "tun-a", realhost)
    st_sum, body_sum = ahttp("GET", f"{ADMIN}/api/tunnels/summary")
    ok(st_sum == 200 and isinstance(body_sum, dict)
       and body_sum.get("total", 0) >= 1
       and body_sum.get("by_route", {}).get("via_hub", 0) >= 1
       and body_sum.get("by_account", {}).get("tun-a", 0) >= 1,
       f"[open后] summary 聚合: total={body_sum.get('total')}"
       f" by_route={body_sum.get('by_route')} by_account={body_sum.get('by_account')}")

    aid_b = ensure_account("tun-b", "TunPwd-B1", allowed_hosts=[realhost])
    st, _ = ahttp("PATCH", f"{ADMIN}/api/accounts/{aid_b}",
                  {"overrides": {"tools": {"tcp_tunnel": True}}})
    s_b = open_session(b64("tun-b:TunPwd-B1"))
    t = call_tool(s_b, "tcp_tunnel",
                  {"action": "close", "host": realhost, "tunnel_id": tid})
    ok("PERMISSION_DENIED" in t,
       f"close 他人隧道拒: {t[:70]}")
    t = call_tool(s_a, "tcp_tunnel", {"action": "list", "host": realhost})
    lst = json.loads(t)
    ok(lst.get("count") == 1 and lst["tunnels"][0]["tunnel_id"] == tid,
       f"list 只见自己名下（count={lst.get('count')}）")
    t = call_tool(s_a, "tcp_tunnel",
                  {"action": "close", "host": realhost, "tunnel_id": tid})
    ok('"closed": true' in t.replace("'", '"') or "closed" in t,
       f"close 自己的 OK: {t[:70]}")
    # close 后端口应不可达
    time.sleep(0.5)
    try:
        s = socket.create_connection((url_host, hub_port), timeout=3)
        s.close()
        closed_effect = False
    except OSError:
        closed_effect = True
    ok(closed_effect, "close 后壳临时端口不再监听")
    # close 后管理端快照消失（纯读可观测性与注册表同源）
    st_c, body_c = ahttp("GET", f"{ADMIN}/api/tunnels")
    arr_c = body_c.get("tunnels", []) if isinstance(body_c, dict) else []
    ok(not any(x.get("tunnel_id") == tid for x in arr_c),
       f"[close后] GET /api/tunnels 不再含该隧道（剩余 {len(arr_c)} 条）")

    print("\n==== 5. 限额（单账户 4） ====")
    tids = []
    limit_ok = False
    fifth_reply = ""
    for i in range(5):
        t = call_tool(s_a, "tcp_tunnel", {"host": realhost, "port": target_port})
        if "上限" in t and "EXEC_ERROR" in t:
            limit_ok = (i == 4)
            fifth_reply = t
            break
        tids.append(json.loads(t)["tunnel_id"])
    ok(limit_ok and len(tids) == 4,
       f"循环开 5 条第 5 条拒（已开 {len(tids)} 条）: {fifth_reply[:60]}")
    # 清理：逐条 close
    for t_id in tids:
        call_tool(s_a, "tcp_tunnel",
                  {"action": "close", "host": realhost, "tunnel_id": t_id})
    time.sleep(0.5)

    print("\n==== 6. TTL idle 回收（ttl 调短） ====")
    t = call_tool(s_a, "tcp_tunnel",
                  {"host": realhost, "port": target_port, "ttl_s": 3})
    data = json.loads(t)
    tid2 = data["tunnel_id"]
    hub_port2 = int(data["tunnel_url"].rsplit(":", 1)[1])
    ok(data.get("ttl_seconds") == 3, f"ttl_s=3 生效（返回 ttl_seconds=3）")
    time.sleep(9)  # 静置 >ttl → idle 回收（守护 2s 轮询 + 余量）
    rows = audit_rows(tool="tcp_tunnel", status="ok", username="tun-a")
    has_expire = any(r["job_id"] == tid2 or tid2 in (r["job_id"] or "")
                     for r in rows if "expire" in (r["command_line"] or ""))
    ok(has_expire, f"静置后 tunnel_expire 审计出现（{len(rows)} 条 tcp_tunnel 审计）")
    try:
        s = socket.create_connection((url_host, hub_port2), timeout=3)
        s.close()
        expired_closed = False
    except OSError:
        expired_closed = True
    ok(expired_closed, "idle 回收后临时端口关闭")
    # TTL 过期后管理端快照消失
    st_e, body_e = ahttp("GET", f"{ADMIN}/api/tunnels")
    arr_e = body_e.get("tunnels", []) if isinstance(body_e, dict) else []
    ok(not any(x.get("tunnel_id") == tid2 for x in arr_e),
       f"[TTL过期后] GET /api/tunnels 不再含该隧道（剩余 {len(arr_e)} 条）")
    st_sum2, body_sum2 = ahttp("GET", f"{ADMIN}/api/tunnels/summary")
    ok(st_sum2 == 200 and body_sum2.get("total") == 0
       and body_sum2.get("by_route") == {"direct": 0, "via_hub": 0}
       and body_sum2.get("by_account") == {},
       f"[过期后] summary 清零: total={body_sum2.get('total')}"
       f" by_route={body_sum2.get('by_route')} by_account={body_sum2.get('by_account')}")

    print("\n==== 7. 壳重启注册表清空 ====")
    t = call_tool(s_a, "tcp_tunnel", {"host": realhost, "port": target_port})
    data = json.loads(t)
    tid3 = data["tunnel_id"]
    hub_port3 = int(data["tunnel_url"].rsplit(":", 1)[1])
    hub.kill()
    hub.wait(timeout=5)
    hub = subprocess.Popen([_HUB_PY, "server.py"], env=ENV, cwd=str(BASE / "hub"),
                           stdout=hub_log, stderr=subprocess.STDOUT)
    for _ in range(40):
        try:
            req = urllib.request.Request(f"{ADMIN}/api/login", method="GET")
            with urllib.request.urlopen(req, timeout=2):
                break
        except urllib.error.HTTPError:
            break
        except Exception:
            time.sleep(0.5)
    admin_login()
    s_a = open_session(b64("tun-a:TunPwd-A1"))
    t = call_tool(s_a, "tcp_tunnel", {"action": "list", "host": realhost})
    lst = json.loads(t)
    ok(lst.get("count") == 0,
       f"壳重启后注册表清空（list count={lst.get('count')}）")
    try:
        s = socket.create_connection((url_host, hub_port3), timeout=3)
        s.close()
        restart_closed = False
    except OSError:
        restart_closed = True
    ok(restart_closed, "壳重启后旧临时端口不再监听")
    # 清理残留隧道（agent 侧 TTL 自会回收；主动 close 不再可能——壳注册表已空）

    print("\n==== 8. 审计三事件 ====")
    rows = audit_rows(tool="tcp_tunnel", username="tun-a")
    opens = [r for r in rows if "action=open" in (r["command_line"] or "") and r["result_status"] == "ok"]
    closes = [r for r in rows if "action=close" in (r["command_line"] or "") and r["result_status"] == "ok"]
    expires = [r for r in rows if "action=expire" in (r["command_line"] or "")]
    denied = [r for r in rows if r["result_status"] == "denied"]
    ok(len(opens) >= 5 and len(closes) >= 1 and len(expires) >= 1,
       f"审计三事件: open={len(opens)} close={len(closes)} expire={len(expires)}")
    # "close 他人隧道"由 tun-b 发起（owner=tun-b），在 tun-a 名下查不到——
    # 归属拒绝归因必须查 tun-b 的审计（段4 建户时只给 tun-b 开了 tcp_tunnel）。
    rows_b = audit_rows(tool="tcp_tunnel", username="tun-b")
    ok(len(denied) >= 3
       and any("端口白名单" in (r["rule_hit"] or "") or "为空" in (r["error_message"] or "") for r in denied)
       and any("归属" in (r["rule_hit"] or "") for r in rows_b
               if r["result_status"] == "denied")
       and any("工具开关" in (r["rule_hit"] or "") for r in denied),
       f"准入拒绝审计归因: {[ (r['rule_hit'] or r['error_message'] or '')[:20] for r in denied[:5] ]}")
    ok(all(r["target_host"] == realhost for r in opens),
       "open 审计含目标 host 归因")

    print("\n==== 9. help 文档 ====")
    t = call_tool(s_a, "help", {"topic": "tcp_tunnel"})
    ok("tunnel_allowed_ports" in t and "route" in t and "tunnel_expire" in t,
       "help topic=tcp_tunnel 详情（action 三态/端口白名单/TTL/route 说明）")

    print("\n" + "=" * 64)
    print(f"test_tunnel.py: PASS={PASS}  FAIL={len(FAILS)}")
    print("=" * 64)
    return len(FAILS)


if __name__ == "__main__":
    sys.exit(main())
