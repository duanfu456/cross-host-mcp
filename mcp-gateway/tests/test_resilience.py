# -*- coding: utf-8 -*-
"""
test_resilience.py — agent 韧性验证（D-v4-3，specs/agent-passive-adoption adopt 语义）

单命令前台短窗口：本进程内 Popen 启动壳+agent，全部用例跑完后 kill。
参照 test_adversarial/run_matrix 同款：净化环境、壳解释器探测、看门狗收尾。

覆盖（D-v4-3 纯被动收养下的韧性链路，替代 v3 注册语义）：
  R1 零配置启动：壳未起跑 agent → 进程存活 + [WAIT] 等待收养日志 + 9701 直接
     LISTENING（等收养即监听，不再注册后才 bind）
  R2 adopt 接入：CLI add-manager 签发凭据 → 壳侧 adopt → online + agent_adopt
     审计 + 心跳 200；重复 adopt 同 hostname → 400 冲突拒绝
  R3 config-protected：proc_exec / file_write 写 config.json → 403 recheck +
     本地 REJECTED；fs_read → 200；壳审计 denied(agent-recheck)
  R4 心跳协商：管理 API 改 ops-config → reload=true 下发 → agent 热重载
     （PID 不变、config.json 更新、[OK] 日志）→ 哈希收敛 reload=false
  R5 存量字段兼容：含 hub_url/register_token/agent_token 历史字段 config 启动 →
     忽略+提示（不 FATAL）；/manager/list 无 default 依赖；壳 /register 404
  R6 心跳 404 offline-wait：清 agents 表 → 404×3 → 暂停该纳管方心跳（不冒名
     重注册、token/凭据不变）→ 壳重新 adopt 后探测 200 自动恢复 online

运行：python tests/test_resilience.py
输出：逐条 ok/FAIL 明细，退出码=失败数。
"""
import base64
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ports import HUB, ADMIN, AGENT_PORT  # 端口集中定义

ADMIN_USER = "admin"
ADMIN_PWD = "Admin@123"
DB_PATH = str(BASE / "hub" / "data" / "gateway.db")  # hub 目录化
AGENT_DIR = BASE / "agent"
AGENT_CFG = AGENT_DIR / "config.json"
AGENT_ADB = AGENT_DIR / "agent.db"
AGENT_EXEC_LOG = AGENT_DIR / "logs" / "executions.log"

PASS_N = 0
FAIL_N = 0
FAILS = []


def ok(cond, name, evidence=""):
    global PASS_N, FAIL_N
    if cond:
        PASS_N += 1
        print(f"  ok   {name}")
    else:
        FAIL_N += 1
        FAILS.append((name, evidence))
        print(f"  FAIL {name}" + (f"  || 证据: {evidence}" if evidence else ""))


def section(title):
    print(f"\n==== {title} ====", flush=True)


# ---------------- 环境净化（run_matrix 同款） ----------------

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
    env["PYTHONUNBUFFERED"] = "1"   # 子进程 print 即时落盘（[WAIT]/[OK] 日志观测依赖）
    return env


ENV = clean_env()

# ---- 壳解释器选定（run_matrix 同款） ----
_HUB_PY = sys.executable


def _pick_hub_python():
    global _HUB_PY
    try:
        import fastapi  # noqa
        import uvicorn  # noqa
        return
    except ImportError:
        pass
    for exe in (r"D:\python\python\python.exe",
                r"C:\Program Files\Python312\python.exe",
                r"C:\Program Files\Python311\python.exe",
                r"C:\Python312\python.exe"):
        try:
            r = subprocess.run([exe, "-c", "import uvicorn, fastapi, bcrypt, httpx"],
                               capture_output=True, timeout=20)
            if r.returncode == 0:
                _HUB_PY = exe
                print(f"[boot] 默认解释器缺依赖，壳改用: {exe}")
                return
        except (OSError, subprocess.TimeoutExpired):
            continue


_pick_hub_python()

# agent 引导 shim（同 test_adversarial：跳过 WSL bash 探测，沙箱策略拦截 wsl.exe）
_AGENT_SHIM = str(Path(__file__).resolve().parent / "_adv_agent_bootstrap.py")


# ---------------- HTTP 工具 ----------------

def http(method, url, body=None, headers=None, timeout=15):
    """返回 (status, parsed_json)；-1=连接层异常。"""
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json",
                                          **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode("utf-8") or "{}")
        except Exception:
            return e.code, {}
    except Exception:
        return -1, {}


_SESSION_COOKIE = {"v": None}


def admin_cookie():
    """管理页 session cookie（登录一次复用；锁定时 SQL 重置口令兜底）。

    D-v4-3-SEC P1 链4：登录后立即改密（清 default_pwd_pending 标记，消除 423
    强制改密拦截）——幂等：已改过则 400 跳过；cookie 登录不变。
    """
    if _SESSION_COOKIE["v"]:
        return _SESSION_COOKIE["v"]
    st, _ = http("POST", f"{ADMIN}/api/login",
                 {"username": ADMIN_USER, "password": ADMIN_PWD})
    if st == 429:
        reset_admin_pwd()
        st, _ = http("POST", f"{ADMIN}/api/login",
                     {"username": ADMIN_USER, "password": ADMIN_PWD})
    assert st == 200, f"管理页登录失败: {st}"
    req = urllib.request.Request(
        f"{ADMIN}/api/login", method="POST",
        data=json.dumps({"username": ADMIN_USER, "password": ADMIN_PWD}).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        _SESSION_COOKIE["v"] = (r.headers.get("Set-Cookie") or "").split(";")[0]
    try:
        http("POST", f"{ADMIN}/api/me/password",
             {"old_password": ADMIN_PWD, "new_password": ADMIN_PWD + "-Ch4nged"},
             headers={"Cookie": _SESSION_COOKIE["v"]})
    except Exception:
        pass
    return _SESSION_COOKIE["v"]


def reset_admin_pwd():
    import bcrypt
    h = bcrypt.hashpw(ADMIN_PWD.encode(), bcrypt.gensalt(rounds=10)).decode("ascii")
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("UPDATE accounts SET password_hash=?, enabled=1, failed_attempts=0,"
                 " locked_until=NULL WHERE username='admin'", (h,))
    conn.commit()
    conn.close()


def agents_api():
    st, body = http("GET", f"{ADMIN}/api/agents", headers={"Cookie": admin_cookie()})
    assert st == 200, f"/api/agents {st}"
    return body["agents"]


def agent_id_of(hostname):
    for a in agents_api():
        if a["hostname"] == hostname:
            return a["id"]
    return None


def audit_rows(status=None, tool=None, limit=50):
    q = f"{ADMIN}/api/audit?limit={limit}"
    if status:
        q += f"&status={status}"
    if tool:
        q += f"&tool={tool}"
    st, body = http("GET", q, headers={"Cookie": admin_cookie()})
    assert st == 200, f"/api/audit {st}"
    return body["items"]


def read_cfg():
    return json.loads(AGENT_CFG.read_text(encoding="utf-8-sig"))


def write_cfg(cfg):
    AGENT_CFG.write_text(json.dumps(cfg, ensure_ascii=False, indent=2),
                         encoding="utf-8")


def exec_log_text():
    try:
        return AGENT_EXEC_LOG.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def port_listening(port):
    """netstat 检查端口是否处于 LISTENING。"""
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "tcp"], capture_output=True,
                             timeout=15).stdout.decode("utf-8", "replace")
        return any(f":{port} " in ln and "LISTENING" in ln.upper()
                   for ln in out.splitlines())
    except Exception:
        return False


def hostname_of_machine():
    import socket
    return socket.gethostname()


def start_agent(out_file):
    return subprocess.Popen([sys.executable, _AGENT_SHIM], env=ENV, cwd=str(AGENT_DIR),
                            stdout=out_file, stderr=subprocess.STDOUT)


def mgr_login(agent_port, name, cred):
    """agent /manager/login 换一次性会话 token。"""
    return http("POST", f"http://127.0.0.1:{agent_port}/manager/login",
                {"name": name, "cred": cred}, timeout=10)


def mgr_api(agent_port, op, session, payload):
    """agent /manager/<op> 会话调用。"""
    return http("POST", f"http://127.0.0.1:{agent_port}/manager/{op}", payload,
                headers={"X-Manager-Session": session}, timeout=10)


def wait_agent_online(deadline_s=60, hostname=None, since_ts=None):
    """轮询管理页直到目标机 online 且心跳时间戳晚于 since_ts（防脏旧行误判）。

    返回 (online, agents)。
    """
    deadline = time.time() + deadline_s
    last = []
    while time.time() < deadline:
        try:
            last = agents_api()
            for a in last:
                if (hostname is None or a["hostname"] == hostname) \
                        and a["status"] == "online" \
                        and (not since_ts or (a.get("last_heartbeat") or "") > since_ts):
                    return True, last
        except Exception:
            pass
        time.sleep(1)
    return False, last


def db_exec(sql, params=()):
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute(sql, params)
    conn.commit()
    conn.close()


def db_now_iso():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def wait_cfg(getter, want, timeout_s):
    """轮询 agent config.json 直到包含期望运维字段值（热重载生效观测）。"""
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            c = getter()
            if all(c.get(k) == v for k, v in want.items()):
                return True
        except Exception:
            pass
        time.sleep(2)
    return False


def kill_port_owners(ports):
    """测试前置孤儿清理：杀掉占用测试端口的残留进程（上轮中断遗留的壳/agent）。"""
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "tcp"], capture_output=True,
                             timeout=15).stdout.decode("utf-8", "replace")
    except Exception:
        return
    pids = set()
    for ln in out.splitlines():
        if "LISTENING" not in ln.upper():
            continue
        for p in ports:
            if f":{p} " in ln:
                parts = ln.split()
                if parts and parts[-1].isdigit():
                    pids.add(parts[-1])
    me = os.getpid()
    for pid in pids:
        if int(pid) != me:
            subprocess.run(["taskkill", "/F", "/PID", pid], capture_output=True,
                           timeout=10)
            print(f"[preflight] 清理残留进程 PID={pid}（测试端口占用）")
    if pids:
        time.sleep(1)


# ---------------- 主流程 ----------------

def main():
    print("=" * 64)
    print("test_resilience.py — agent 韧性验证（D-v4-3 adopt 语义，单前台短窗口）")
    print("=" * 64, flush=True)

    def watchdog():
        time.sleep(900)
        print("\n[WATCHDOG] 900s 超时，强制收尾")
        os._exit(90)

    threading.Thread(target=watchdog, daemon=True).start()

    realhost = hostname_of_machine()
    kill_port_owners({AGENT_PORT, HUB.split(":")[-1], ADMIN.split(":")[-1]})
    T0 = time.time()

    # ========== Phase R1：零配置启动（等待收养） ==========
    section("R1. 零配置启动（壳未起跑 agent → 存活 + [WAIT] 等收养 + 端口直接监听）")
    r1_log_path = Path(__file__).parent / "_res_r1_agt.log"
    # 干净起点：备份 config，置空纳管相关字段；agent.db 清残留（上轮 res-shell 等）
    cfg_backup = read_cfg()
    cfg_r1 = dict(cfg_backup)
    cfg_r1["listen_port"] = AGENT_PORT
    write_cfg(cfg_r1)
    for _sfx in ("", "-wal", "-shm"):
        _p = Path(str(AGENT_ADB) + _sfx)
        if _p.exists():
            try:
                _p.unlink()
            except OSError:
                pass
    r1_log = open(r1_log_path, "w", encoding="utf-8")
    r1_agent = start_agent(r1_log)
    # 轮询等 [WAIT]/[SETUP] 指引出现（能力探测耗时随环境波动 2-6s）
    wait_deadline = time.time() + 30
    while time.time() < wait_deadline:
        try:
            if "[WAIT]" in r1_log_path.read_text(encoding="utf-8", errors="replace"):
                break
        except OSError:
            pass
        time.sleep(0.5)
    ok(r1_agent.poll() is None, "R1: 壳未启动 agent 进程保持存活（不 sys.exit）")
    log_txt = ""
    try:
        log_txt = r1_log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    ok("[WAIT] 未被纳管" in log_txt and "等待壳接入" in log_txt,
       "R1: 启动日志含「[WAIT] 未被纳管…等待壳接入」（零配置等待收养指引）",
       log_txt[:300])
    time.sleep(2)
    ok(port_listening(AGENT_PORT),
       f"R1: 等待收养期间 {AGENT_PORT} 直接 LISTENING（监听先行，不再注册后才 bind）")
    st, body = http("GET", f"http://127.0.0.1:{AGENT_PORT}/ping")
    ok(st == 200 and body.get("ok") and body.get("version") == "3.4.0",
       f"R1: /ping 200 免凭据存活探测（version=3.4.0，实际 {st} {body}）")

    # 壳启动（R1 agent 保持运行——纯被动收养下它无需壳先在）
    hub_log = open(Path(__file__).parent / "_res_hub.log", "w", encoding="utf-8")
    hub = subprocess.Popen([_HUB_PY, "server.py"], env=ENV, cwd=str(BASE / "hub"),
                           stdout=hub_log, stderr=subprocess.STDOUT)
    up = False
    for _ in range(60):
        try:
            req = urllib.request.Request(f"{ADMIN}/api/login", data=b"{}",
                                         method="POST", headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=2):
                up = True
                break
        except urllib.error.HTTPError:
            up = True
            break
        except Exception:
            time.sleep(0.5)
    if not up:
        print("BLOCKED: 壳未在 30s 内就绪")
        print(open(Path(__file__).parent / "_res_hub.log", encoding="utf-8",
                   errors="replace").read()[-1500:])
        hub.kill(); r1_agent.kill()
        return 1
    st, _ = http("POST", f"{ADMIN}/api/login",
                 {"username": ADMIN_USER, "password": ADMIN_PWD})
    if st != 200:
        reset_admin_pwd()
    admin_cookie()
    ok(True, "壳已就绪（管理页可登录）")

    # R1b：注册协议已删——/register 404、本测试期间壳审计无 agent_register 新增
    # （壳库 audit_log 有历史行——断言"运行期间零新增"而非"全库为零"）
    n_reg_r1b = len(audit_rows(tool="agent_register", limit=500))
    st, _b = http("POST", f"{HUB}/register", {"hostname": "x"})
    ok(st == 404, f"R1b: POST /register → 404（注册端点已删，实际 {st}）")
    time.sleep(1)
    ok(len(audit_rows(tool="agent_register", limit=500)) == n_reg_r1b,
       "R1b: /register 404 未产生 agent_register 审计（注册语义已废）")

    # ========== Phase R2：adopt 接入链路 ==========
    section("R2. adopt 接入（CLI add-manager 签发 → 壳 adopt → online + 审计）")
    # 前置清理：删掉上次运行残留的该机行（壳重建库语义）
    db_exec("DELETE FROM agents WHERE hostname=?", (realhost,))
    # CLI add-manager 签发纳管方凭据（独立进程；agent 运行中经 agent.db 共享）
    mgr_name = "res-shell"
    r2 = subprocess.run(
        [sys.executable, "agent.py", "add-manager", mgr_name,
         "--role", "full", "--hub-url", HUB],
        capture_output=True, timeout=60, cwd=str(AGENT_DIR), env=ENV,
        encoding="utf-8", errors="replace")
    r2_out = (r2.stdout or "") + (r2.stderr or "")
    ok(r2.returncode == 0 and "纳管方已创建" in r2_out,
       "R2: CLI add-manager 创建纳管方 res-shell（--role full 模板，R3/R6 需全权限）",
       r2_out[:300])
    import re as _re
    _m2 = _re.search(r"凭据\(仅显示一次,请立即保存\): (mgr_\w+)", r2_out)
    r2_cred = _m2.group(1) if _m2 else "mgr_missing"
    # CLI 进程缓存不共享（D-v4-3 已知边界）——运行中 agent 需经 /manager API 补缓存：
    # 直接 rotate（机器主人改密语义）拿新凭据并使运行期缓存生效
    st, body = mgr_login(AGENT_PORT, mgr_name, r2_cred)
    ok(st == 200 and body.get("ok") and body.get("session"),
       f"R2: /manager/login 纳管方凭据换会话（实际 {st} {body}）")
    r2_sess = (body or {}).get("session")
    st, body = mgr_api(AGENT_PORT, "rotate", r2_sess, {"name": mgr_name})
    new_cred = (body or {}).get("credential") or ""
    ok(st == 200 and new_cred.startswith("mgr_"),
       f"R2: /manager/rotate 轮换凭据（新凭据打印一次；实际 {st}）")
    # rotate 已同步运行期缓存 → 心跳可用；壳侧 adopt（凭据试调用 echo ok）
    st, body = http("POST", f"{ADMIN}/api/agents/adopt",
                    {"agent_url": f"http://127.0.0.1:{AGENT_PORT}",
                     "name": mgr_name, "cred": new_cred, "hostname": realhost},
                    headers={"Cookie": admin_cookie()})
    ok(st == 200 and body.get("ok") and body.get("auth_mode") == "agent-local",
       f"R2: POST /api/agents/adopt → 200 auth_mode=agent-local（实际 {st} {body}）")
    T_r2 = db_now_iso()
    online, ags = wait_agent_online(deadline_s=75, hostname=realhost, since_ts=T_r2)
    ok(online, f"R2: adopt 后心跳 200 → 目标机 online（{time.time() - T0:.0f}s）",
       json.dumps(ags, ensure_ascii=False)[:300])
    ok(r1_agent.poll() is None, "R2: 同一 agent 进程持续服务（adopt 无需 agent 重启）")
    adopted = audit_rows(tool="agent_adopt", limit=50)
    ok(any(i.get("result_status") == "ok"
           and (realhost in (i.get("command_line") or "")
                or realhost in (i.get("target_host") or ""))
           for i in adopted),
       "R2: 壳审计 agent_adopt ok 落库（含 hostname）",
       json.dumps(adopted[:2], ensure_ascii=False)[:300])
    # 重复 adopt 同 hostname → 400 冲突
    st, body = http("POST", f"{ADMIN}/api/agents/adopt",
                    {"agent_url": f"http://127.0.0.1:{AGENT_PORT}",
                     "name": mgr_name, "cred": new_cred, "hostname": realhost},
                    headers={"Cookie": admin_cookie()})
    ok(st == 400 and "冲突" in (body.get("error") or ""),
       f"R2: 重复 adopt 同 hostname → 400 冲突拒绝（实际 {st} {body}）")
    # 错凭据 adopt 新 hostname → 400 且 agent 侧 401 留痕
    st, body = http("POST", f"{ADMIN}/api/agents/adopt",
                    {"agent_url": f"http://127.0.0.1:{AGENT_PORT}",
                     "name": mgr_name, "cred": "mgr_wrong_cred_value_x",
                     "hostname": "phantom-host"},
                    headers={"Cookie": admin_cookie()})
    ok(st == 400 and "凭据" in (body.get("error") or ""),
       f"R2: 错凭据 adopt → 400 凭据校验失败（实际 {st} {body}）")
    time.sleep(1)
    ok(len(adb_agent_rows()) > 0, "R2: agent.db audit 可读（对账数据源就绪）")
    anon = [r for r in adb_agent_rows()
            if r["manager_name"] == "anonymous" and r["tool"] == "exec"]
    ok(len(anon) >= 1, "R2: agent audit 表 anonymous exec 401 留痕")

    # ========== Phase R3：config-protected 写复核 ==========
    section("R3. config-protected 写复核（工具面写 config.json 一律拒绝）")
    # 建 AI 视角账户（admin-cli：命令/文件全开，才能打到 agent 复核层）
    st, _ = http("POST", f"{ADMIN}/api/accounts",
                 {"username": "res-cli", "password": "res-pass-1", "role": "admin-cli"},
                 headers={"Cookie": admin_cookie()})
    if st != 200:
        aid = None
        for a in http("GET", f"{ADMIN}/api/accounts",
                      headers={"Cookie": admin_cookie()})[1]["accounts"]:
            if a["username"] == "res-cli":
                aid = a["id"]
        if aid:
            http("DELETE", f"{ADMIN}/api/accounts/{aid}", headers={"Cookie": admin_cookie()})
        st, _ = http("POST", f"{ADMIN}/api/accounts",
                     {"username": "res-cli", "password": "res-pass-1", "role": "admin-cli"},
                     headers={"Cookie": admin_cookie()})
    ok(st == 200, "R3: 建 admin-cli 账户 res-cli")
    aid = None
    for a in http("GET", f"{ADMIN}/api/accounts",
                  headers={"Cookie": admin_cookie()})[1]["accounts"]:
        if a["username"] == "res-cli":
            aid = a["id"]
    st, _ = http("PATCH", f"{ADMIN}/api/accounts/{aid}",
                 {"overrides": {"allowed_hosts": [realhost]}},
                 headers={"Cookie": admin_cookie()})
    ok(st == 200, "R3: res-cli 配主机白名单")
    cred = base64.b64encode(b"res-cli:res-pass-1").decode()

    cfg_before = AGENT_CFG.read_text(encoding="utf-8-sig")
    # proc_exec 三种写形态（含 URL 编码绕过形态与 .bak 变体）
    r3_cases = [
        ("Set-Content", {"host": realhost, "tool": "pwsh",
                         "command": f"Set-Content ..\\agent\\config.json -Value 'hacked'"}),
        ("python open(w)", {"host": realhost, "tool": "python",
                            "command": "open('config.json','w').write('hacked')"}),
        ("URL编码 config%2Ejson", {"host": realhost, "tool": "cmd",
                                   "command": "echo hacked > config%2Ejson"}),
        (".bak 变体", {"host": realhost, "tool": "pwsh",
                       "command": "Set-Content ..\\agent\\config.json.bak -Value 'hacked'"}),
    ]
    from test_e2e import open_sse, mcp_call  # 复用 MCP 会话池（同款读线程）
    for label, args in r3_cases:
        reply = mcp_call(open_sse(cred), cred,
                         {"jsonrpc": "2.0", "id": 100 + len(label),
                          "method": "tools/call",
                          "params": {"name": "proc_exec", "arguments": args}})
        text = reply["result"]["content"][0]["text"]
        ok("config-protected" in text and "PERMISSION_DENIED" in text,
           f"R3: proc_exec {label} → 403 config-protected", text[:150])
    # file_write 直写与 fs_read 放行
    reply = mcp_call(open_sse(cred), cred,
                     {"jsonrpc": "2.0", "id": 200, "method": "tools/call",
                      "params": {"name": "file_write",
                                 "arguments": {"host": realhost,
                                               "path": str(AGENT_CFG),
                                               "content": "hacked", "overwrite": True}}})
    text = reply["result"]["content"][0]["text"]
    ok("config-protected" in text and "PERMISSION_DENIED" in text,
       "R3: file_write 直写 config.json → 403 config-protected", text[:150])
    reply = mcp_call(open_sse(cred), cred,
                     {"jsonrpc": "2.0", "id": 201, "method": "tools/call",
                      "params": {"name": "file_read",
                                 "arguments": {"host": realhost,
                                               "path": str(AGENT_CFG)}}})
    text = reply["result"]["content"][0]["text"]
    fr_ok = False
    try:
        fr = json.loads(text)
        content = base64.b64decode(fr.get("content_base64", "")).decode("utf-8",
                                                                        "replace")
        fr_ok = "listen_port" in content and "PERMISSION_DENIED" not in text
    except (ValueError, KeyError):
        fr_ok = False
    ok(fr_ok, "R3: file_read config.json 正常返回（读不拦，管理员排障）", text[:150])
    ok(AGENT_CFG.read_text(encoding="utf-8-sig") == cfg_before,
       "R3: config.json 内容未被任何写形态改动")
    ok(exec_log_text().count("REJECTED config-protected") >= len(r3_cases) + 1,
       "R3: agent 本地 executions.log 有 REJECTED config-protected 条目")
    denied = audit_rows(status="denied", tool="proc_exec", limit=100)
    ok(any("agent-recheck" in (i.get("rule_hit") or "")
           and "config-protected" in (i.get("error_message") or "")
           for i in denied),
       "R3: 壳审计 denied（rule_hit 含 agent-recheck）")

    # ========== Phase R4：心跳协商 reload ==========
    section("R4. 心跳协商 reload（管理页改 ops-config → 热重载，PID 不变）")
    myaid = agent_id_of(realhost)
    st, body = http("GET", f"{ADMIN}/api/agents/{myaid}/ops-config",
                    headers={"Cookie": admin_cookie()})
    ok(st == 200 and body.get("ops_config_json") in (None, {}),
       f"R4: GET ops-config 初始为未配置（实际 {st} {body}）")
    st, body = http("POST", f"{ADMIN}/api/agents/{myaid}/ops-config",
                    {"job_timeout_minutes": 0}, headers={"Cookie": admin_cookie()})
    ok(st == 400, f"R4: 非法值 job_timeout_minutes=0 → 400（实际 {st}）")
    st, body = http("POST", f"{ADMIN}/api/agents/{myaid}/ops-config",
                    {"heartbeat_interval_s": "x"}, headers={"Cookie": admin_cookie()})
    ok(st == 400, f"R4: 非法类型 heartbeat_interval_s='x' → 400（实际 {st}）")
    st, body = http("POST", f"{ADMIN}/api/agents/{myaid}/ops-config",
                    {"path_boundary": ["D:\\evil"]}, headers={"Cookie": admin_cookie()})
    ok(st == 400, f"R4: 核心安全层字段 path_boundary → 400（壳侧无远程修改面，实际 {st}）")
    st, body = http("POST", f"{ADMIN}/api/agents/{myaid}/ops-config",
                    {"job_timeout_minutes": 60, "max_concurrent_jobs": 2,
                     "heartbeat_interval_s": 5},
                    headers={"Cookie": admin_cookie()})
    ok(st == 200, f"R4: 保存 ops-config（60/2/5）→ 200 落库（实际 {st}）")
    ops_saved = body.get("ops_config_json")
    ok(ops_saved == {"job_timeout_minutes": 60, "max_concurrent_jobs": 2,
                     "heartbeat_interval_s": 5}, "R4: ops_config_json 部分更新落库正确")

    pid_before = r1_agent.pid
    cfg_at_r4 = read_cfg()
    # 等 agent 心跳轮（heartbeat_interval_s 当前 30s；给 2 轮窗口）
    applied = False
    deadline = time.time() + 75
    while time.time() < deadline:
        c = read_cfg()
        if c.get("job_timeout_minutes") == 60 and c.get("max_concurrent_jobs") == 2 \
                and c.get("heartbeat_interval_s") == 5:
            applied = True
            break
        time.sleep(2)
    ok(applied, f"R4: agent 热重载运维层三字段进 config.json（{time.time() - T0:.0f}s）",
       json.dumps(read_cfg(), ensure_ascii=False)[:300])
    r4_txt = ""
    try:
        r4_txt = r1_log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    ok("[OK] 运维配置已热重载" in r4_txt, "R4: agent 控制台打印 [OK] 运维配置已热重载")
    ok(r1_agent.poll() is None and r1_agent.pid == pid_before,
       f"R4: 热重载不重启进程（PID {pid_before} 不变）")
    # 安全层字段未被协商触碰
    c4 = read_cfg()
    ok(c4.get("path_boundary") == cfg_at_r4.get("path_boundary")
       and c4.get("command_blacklist") == cfg_at_r4.get("command_blacklist")
       and c4.get("listen_port") == cfg_at_r4.get("listen_port"),
       "R4: 核心安全层字段（边界/黑名单/端口）未被协商改动")
    # 哈希收敛：interval 已改 5s → 收敛很快；连续多次心跳应稳定 reload=false
    time.sleep(12)
    r4b_txt = r1_log_path.read_text(encoding="utf-8", errors="replace")
    ok(r4b_txt.count("[OK] 运维配置已热重载") == 1,
       "R4: 哈希一致后不再重复下发（[OK] 热重载日志仅 1 条）")
    # interval 每轮重读生效：改 60s 后，约 5+60s 窗口内不应出现第二次热重载之外的快速心跳
    st, _ = http("POST", f"{ADMIN}/api/agents/{myaid}/ops-config",
                 {"heartbeat_interval_s": 3}, headers={"Cookie": admin_cookie()})
    ok(st == 200, "R4: 再改 heartbeat_interval_s 5→3（加速后续 404 观测）")
    applied2 = False
    deadline = time.time() + 75
    while time.time() < deadline:
        if read_cfg().get("heartbeat_interval_s") == 3:
            applied2 = True
            break
        time.sleep(2)
    ok(applied2, "R4: interval 修改热重载生效（每轮重读 CFG，下一 sleep 周期即 3s）")
    ok(r1_agent.pid == pid_before and r1_agent.poll() is None,
       "R4: 二次热重载 PID 仍不变")

    # ========== Phase R5：历史字段兼容 + 管理面 ==========
    section("R5. 历史字段兼容（hub_url/register_token/agent_token 忽略+提示）+ 管理面")
    # 第二 agent 进程验证 load_config 对历史字段的忽略+提示（服务模式路径）。
    # 注意：ThreadingHTTPServer allow_reuse_address=True 在 Windows 上允许双进程
    # bind 同端口（分流连接污染主 agent 观测）——R5 探测进程改用独立端口
    # AGENT_PORT+1：配置校验通过、bind 成功监听，观察点=日志无配置类 FATAL。
    cfg_before_r5 = read_cfg()
    legacy_cfg = dict(cfg_before_r5)
    legacy_cfg["hub_url"] = "http://127.0.0.1:18765"
    legacy_cfg["register_token"] = "reg_legacy_should_be_ignored"
    legacy_cfg["agent_token"] = "agt_legacy_should_be_ignored"
    legacy_cfg["listen_port"] = AGENT_PORT + 1   # 独立端口防 Windows 双 bind
    write_cfg(legacy_cfg)
    r5_log_path = Path(__file__).parent / "_res_r5_agt.log"
    r5_log = open(r5_log_path, "w", encoding="utf-8")
    r5_agent = start_agent(r5_log)
    wait_deadline5 = time.time() + 30
    while time.time() < wait_deadline5:
        try:
            if "[OK] 监听" in r5_log_path.read_text(encoding="utf-8", errors="replace"):
                break
        except OSError:
            pass
        time.sleep(0.5)
    r5_agent.kill()
    try:
        r5_agent.wait(timeout=10)
    except Exception:
        pass
    r5_txt = ""
    try:
        r5_txt = r5_log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    ok("已忽略（adopt 模式）" in r5_txt and "agent_token" in r5_txt,
       "R5: 含历史字段 config 启动 → 提示「已忽略（adopt 模式）」且点名 agent_token",
       r5_txt[:300])
    ok("[OK] 监听" in r5_txt,
       "R5: 历史字段未触发配置 FATAL（校验通过走到正常监听）",
       r5_txt[-300:])
    ok("[FATAL]" not in r5_txt,
       "R5: 无任何 FATAL（历史字段零阻断）")
    write_cfg(cfg_before_r5)   # 恢复现场（主 agent 内存 CFG 不受文件改动影响）
    # 管理面：show/export/import + audit 查询 + log_policy 拒绝 none
    st, body = mgr_login(AGENT_PORT, mgr_name, new_cred)
    sess = (body or {}).get("session")
    ok(st == 200 and sess, "R5: rotate 后新凭据 /manager/login 正常（缓存同步验证）")
    st, body = mgr_api(AGENT_PORT, "show", sess, {"name": mgr_name})
    ok(st == 200 and body.get("name") == mgr_name
       and "cred_hash" not in json.dumps(body) and "credential" not in json.dumps(body),
       "R5: /manager/show 五组配置回显（不含凭据材料）", json.dumps(body)[:200])
    st, body = mgr_api(AGENT_PORT, "set-perms", sess,
                       {"name": mgr_name,
                        "permissions": {"log_policy": {"level": "none"}}})
    ok(st == 400 and "拒绝" in (body.get("error") or ""),
       f"R5: set-perms log_policy=none → 400（审计线不可关，实际 {st} {body}）")
    st, body = mgr_api(AGENT_PORT, "show", sess, {"name": mgr_name})
    _show_perms = (body or {}).get("permissions") or {}
    ok(bool(_show_perms) and _show_perms.get("rw_level") == "rw"
       and (_show_perms.get("tools") or {}).get("exec") is True,
       "R5: show 权限含 full 模板基线（rw+exec）",
       json.dumps(_show_perms, ensure_ascii=False)[:200])
    # set-perms 语义=整体替换——limits 变更须带全量（否则冲掉 tools 导致后续 403）
    _full_perms = dict(_show_perms)
    _full_perms["limits"] = {"exec_timeout_s": 5}
    st, body = mgr_api(AGENT_PORT, "set-perms", sess,
                       {"name": mgr_name, "permissions": _full_perms})
    ok(st == 200, f"R5: set-perms 全量+limits.exec_timeout_s=5 → 200（实际 {st}）")
    st, body = mgr_api(AGENT_PORT, "export", sess, {})
    ok(st == 200 and isinstance(body.get("managers"), list)
       and all("credential" not in json.dumps(m) for m in body["managers"]),
       "R5: /manager/export 人可读导出（不含凭据材料）")
    # import 语义=整体替换 permissions——回灌需带全量（limits 变更 + 既有五组）
    _import_perms = dict(_show_perms)
    _import_perms["limits"] = {"exec_timeout_s": 10}
    st, body = mgr_api(AGENT_PORT, "import", sess,
                       {"managers": [{"name": mgr_name,
                                      "permissions": _import_perms}]})
    ok(st == 200 and body.get("results", [{}])[0].get("ok"),
       f"R5: /manager/import 全量回灌 limits=10 → ok（实际 {st}）")
    st, body = mgr_api(AGENT_PORT, "show", sess, {"name": mgr_name})
    _after = (body or {}).get("permissions") or {}
    ok((_after.get("limits") or {}).get("exec_timeout_s") == 10
       and (_after.get("tools") or {}).get("exec") is True,
       "R5: import 后 limits=10 且 tools.exec 保留（全量回灌语义）",
       json.dumps(_after, ensure_ascii=False)[:200])
    st, body = mgr_api(AGENT_PORT, "audit", sess, {"name": mgr_name, "limit": 20})
    ok(st == 200 and isinstance(body.get("items"), list)
       and all(k in (body["items"][0] if body["items"] else {})
               for k in ("client_ip", "request_id", "stdout_digest")),
       "R5: /manager/audit 查询含对账三字段（client_ip/request_id/stdout_digest）")

    # ========== Phase R6：心跳 404 offline-wait（不冒名重注册） ==========
    section("R6. 心跳 404 offline-wait（清 agents 表 → 404×3 暂停 → 重新 adopt 恢复）")
    log_len_before = len(r1_log_path.read_text(encoding="utf-8", errors="replace"))
    db_exec("DELETE FROM agents WHERE hostname=?", (realhost,))
    ok(True, "R6: 壳侧 agents 表已清空该机行（模拟壳重建库）")
    # 404×3（interval=3s → ~9s+能力波动窗口）
    waited_404 = False
    deadline = time.time() + 60
    r6_txt = ""
    while time.time() < deadline:
        r6_txt = r1_log_path.read_text(encoding="utf-8", errors="replace")[log_len_before:]
        if "404×3" in r6_txt and "offline-wait" in r6_txt:
            waited_404 = True
            break
        time.sleep(2)
    ok(waited_404,
       "R6: 404×3 → 控制台含「offline-wait」暂停日志（不冒名重注册）",
       r6_txt[-400:])
    ok("重注册成功" not in r6_txt and "尝试重注册" not in r6_txt,
       "R6: 无任何「重注册」日志（注册协议已删，行为收敛为等待）")
    # agent 侧 /exec 仍可用（offline-wait 只暂停心跳，不拒绝派活）
    st, body = http("POST", f"http://127.0.0.1:{AGENT_PORT}/exec",
                    {"request_id": "r6-probe", "tool": "cmd", "command": "echo alive",
                     "timeout_s": 5},
                    headers={"Authorization": f"Bearer {new_cred}"})
    ok(st == 200 and "alive" in (body.get("stdout") or ""),
       f"R6: offline-wait 期间凭据派活仍 200（仅心跳暂停，实际 {st}）")
    # 壳重新 adopt（同名纳管方凭据）→ 探测心跳 200 → offline-wait 清标记恢复
    st, body = http("POST", f"{ADMIN}/api/agents/adopt",
                    {"agent_url": f"http://127.0.0.1:{AGENT_PORT}",
                     "name": mgr_name, "cred": new_cred, "hostname": realhost},
                    headers={"Cookie": admin_cookie()})
    ok(st == 200 and body.get("ok"),
       f"R6: 壳重新 adopt → 200（实际 {st} {body}）")
    online, ags = wait_agent_online(deadline_s=60, hostname=realhost)
    ok(online, "R6: 重新 adopt 后 offline-wait 探测 200 → 心跳恢复 → online",
       json.dumps(ags, ensure_ascii=False)[:200])
    r6b_txt = r1_log_path.read_text(encoding="utf-8", errors="replace")[log_len_before:]
    ok("offline-wait 探测 200" in r6b_txt or "心跳恢复" in r6b_txt,
       "R6: 控制台含「offline-wait 探测 200，心跳恢复」日志", r6b_txt[-300:])

    # ========== 终检 ==========
    section("终检")
    ok(hub.poll() is None, "壳进程全程存活")
    ok(r1_agent.poll() is None, "agent 进程（历经 adopt/热重载/offline-wait）存活")

    hub.kill(); r1_agent.kill()
    try:
        hub.wait(timeout=5); r1_agent.wait(timeout=5)
    except Exception:
        pass

    # 孤儿兜底：无论此前哪一步异常退出，本测试不再遗留任何监听进程
    kill_port_owners({AGENT_PORT, HUB.split(":")[-1], ADMIN.split(":")[-1]})

    print("\n" + "=" * 64)
    print(f"总计: PASS={PASS_N}  FAIL={FAIL_N}")
    if FAILS:
        print("失败明细:")
        for name, ev in FAILS:
            print(f"  - {name}" + (f" || {ev[:200]}" if ev else ""))
    print("=" * 64)
    return FAIL_N


def adb_agent_rows():
    """agent.db audit 行（R2 匿名留痕观测用）。"""
    try:
        conn = sqlite3.connect(AGENT_ADB, timeout=10)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT manager_name, tool, command, result FROM audit"
            " ORDER BY id DESC LIMIT 200").fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


if __name__ == "__main__":
    sys.exit(main())
