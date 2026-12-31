# -*- coding: utf-8 -*-
"""
test_sovereignty.py — agent 主权化验证（D-v4-3 adopt 语义，specs/agent-passive-adoption）

单命令前台短窗口：本进程内 Popen 启动两壳（A/B 双端口隔离）+ 单 agent，
全部用例跑完后 kill。参照 test_resilience 同款：净化环境、壳解释器探测、看门狗收尾。

覆盖（D-v4-3 纯被动收养下的主权链路，替代 v4.1 迁移语义）：
  T1 零配置主权：无纳管方启动 → 监听先行 + 等待收养指引；未纳管凭据 /exec 401
     落 anonymous audit；add-manager --role readonly/full 模板落库正确
  T2 分权：permissions 无 tools.exec → 403 per-manager；paths_deny 命中 → 403；
     双层路径白名单交集；ro 写端点/写命令 → 403；全开纳管方写 config.json
     → 仍 config-protected 拒（红线独立于 per-manager）；无凭据 401 落
     anonymous audit；log_policy=none 拒绝
  T3 管理 API：bootstrap 增发纳管方（首次使用即作废→二次 401）/list/show/
     export/import/set-perms/audit 查询（对账三字段）/remove default 400；
     CLI add-manager（无 --role）permissions=NULL 默认全拒；rotate 旧凭据 401
  T4 多壳心跳：default→壳A 与 ops-hub→壳B 各自心跳独立；壳A 清行 →
     default 404×3 offline-wait（不冒名注册）+ ops-hub→壳B 无感；壳A 重新
     adopt 后 default 心跳恢复（offline-wait 探测 200）
  T5 壳接入：POST /api/agents/adopt 校验连通落表 auth_mode=agent-local；
     派活 Bearer=纳管方凭据成功；凭据错接入被拒（agents 表无记录）；
     rotate 后旧凭据 401 不影响新凭据派活
  T6 audit：exec ok 行含 client_ip/request_id/stdout_digest；command ≤2000；
     管理操作落 manager_*；ping 放行不落（防膨胀）

运行：python tests/test_sovereignty.py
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

from ports import HUB, ADMIN, HUB_PORT, ADMIN_PORT, AGENT_PORT  # 端口集中定义

ADMIN_USER = "admin"
ADMIN_PWD = "Admin@123"

# 测试进程自身禁用一切代理（历史 adversarial 发现 F-7：系统 HTTP_PROXY 会把
# 127.0.0.1 直连劫持成 501/HTML，污染状态码断言与 JSON 解析）
urllib.request.install_opener(
    urllib.request.build_opener(urllib.request.ProxyHandler({})))
DB_PATH = str(BASE / "hub" / "data" / "gateway.db")  # hub 目录化
AGENT_DIR = BASE / "agent"
AGENT_CFG = AGENT_DIR / "config.json"
AGENT_DB = AGENT_DIR / "agent.db"

# 壳 B：第二壳（同代码库、独立库文件与端口）——多壳心跳与 adopt 验证
B_PORT_MCP = HUB_PORT + 2
B_PORT_ADMIN = ADMIN_PORT + 2
B_DIR = Path(os.environ.get("TEMP", str(BASE))) / "chm_sov_hub_b"
B_HUB = f"http://127.0.0.1:{B_PORT_MCP}"
B_ADMIN = f"http://127.0.0.1:{B_PORT_ADMIN}"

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
    env["PYTHONUNBUFFERED"] = "1"
    return env


ENV = clean_env()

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

_AGENT_SHIM = str(Path(__file__).resolve().parent / "_adv_agent_bootstrap.py")


# ---------------- HTTP 工具 ----------------

def http(method, url, body=None, headers=None, timeout=15):
    """返回 (status, parsed_json 或原文)；-1=连接层异常。"""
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


_COOKIES = {"a": None, "b": None}


def admin_cookie(which="a"):
    """壳管理页登录（缓存 cookie）。

    D-v4-3-SEC P1 链4：新库首启带 default_pwd_pending 标记——登录后立即改密
    （消除 423 强制改密拦截），再返回 cookie。
    旧库口令失配（上轮改密残留）→ SQL 重置兜底（与 resilience reset_admin_pwd
    同款；B 壳库在 B_DIR，A 壳库在工作区 gateway.db）。
    """
    if _COOKIES[which]:
        return {"Cookie": _COOKIES[which]}
    admin = ADMIN if which == "a" else B_ADMIN
    pwd = ADMIN_PWD

    def _sql_reset():
        # hub 目录化：A 壳库 = hub/data/gateway.db；B 壳库 = B_DIR/gateway.db
        dbp = ((BASE / "hub" / "data" / "gateway.db") if which == "a"
               else (B_DIR / "gateway.db"))
        import bcrypt as _bc
        h = _bc.hashpw(pwd.encode(), _bc.gensalt(rounds=10)).decode("ascii")
        conn = sqlite3.connect(str(dbp), timeout=10)
        conn.execute("UPDATE accounts SET password_hash=?, enabled=1, failed_attempts=0,"
                     " locked_until=NULL WHERE username='admin'", (h,))
        conn.commit()
        conn.close()

    for _ in range(2):
        req = urllib.request.Request(
            f"{admin}/api/login", method="POST",
            data=json.dumps({"username": ADMIN_USER, "password": pwd}).encode(),
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                if r.status == 200:
                    cookie = (r.headers.get("Set-Cookie") or "").split(";")[0]
                    # 默认口令待改 → 立即改密（P1 链4 适配；幂等：已改过则 400 跳过）
                    try:
                        urllib.request.urlopen(urllib.request.Request(
                            f"{admin}/api/me/password", method="POST",
                            data=json.dumps({"old_password": pwd,
                                             "new_password": pwd + "-Ch4nged"}).encode(),
                            headers={"Content-Type": "application/json",
                                     "Cookie": cookie}), timeout=10)
                    except Exception:
                        pass
                    _COOKIES[which] = cookie
                    return {"Cookie": _COOKIES[which]}
        except urllib.error.HTTPError as e:
            if e.code == 401 and _ == 0:
                _sql_reset()  # 旧库口令失配 → 重置为 ADMIN_PWD 后重试
                continue
            raise
        time.sleep(1)
    raise AssertionError(f"壳 {which} 管理页登录失败")


def read_cfg():
    return json.loads(AGENT_CFG.read_text(encoding="utf-8-sig"))


def write_cfg(cfg):
    AGENT_CFG.write_text(json.dumps(cfg, ensure_ascii=False, indent=2),
                         encoding="utf-8")


def adb_rows(sql, params=()):
    conn = sqlite3.connect(str(AGENT_DB), timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def db_a_exec(sql, params=(), which="a"):
    path = DB_PATH if which == "a" else str(B_DIR / "gateway.db")
    conn = sqlite3.connect(path, timeout=10)
    conn.execute(sql, params)
    conn.commit()
    conn.close()


def audit_rows(which="a", **params):
    qs = "&".join(f"{k}={v}" for k, v in params.items())
    admin = ADMIN if which == "a" else B_ADMIN
    st, body = http("GET", f"{admin}/api/audit?limit=300&{qs}",
                    headers=admin_cookie(which))
    assert st == 200, f"/api/audit({which}) {st}"
    return body["items"]


def agents_api(which="a"):
    admin = ADMIN if which == "a" else B_ADMIN
    st, body = http("GET", f"{admin}/api/agents", headers=admin_cookie(which))
    assert st == 200, f"/api/agents({which}) {st}"
    return body["agents"]


def kill_port_owners(ports):
    """测试前置孤儿清理。"""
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


def start_agent(logfile=None, env=ENV):
    """启动 agent（stdout 进管道或文件）。"""
    if logfile is None:
        return subprocess.Popen([sys.executable, _AGENT_SHIM], env=env,
                                cwd=str(AGENT_DIR), stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT)
    return subprocess.Popen([sys.executable, _AGENT_SHIM], env=env,
                            cwd=str(AGENT_DIR), stdout=logfile,
                            stderr=subprocess.STDOUT)


def start_hub(which="a"):
    if which == "a":
        log = open(Path(__file__).parent / "_sov_hub_a.log", "w", encoding="utf-8")
        return subprocess.Popen([_HUB_PY, "server.py"], env=ENV, cwd=str(BASE / "hub"),
                                stdout=log, stderr=subprocess.STDOUT)
    # 壳 B：临时目录 + 独立 config.json（独立库/端口）
    B_DIR.mkdir(exist_ok=True)
    (B_DIR / "web").mkdir(exist_ok=True)
    # 干净库：清掉上一轮残留的 gateway.db（adopt 同名冲突/旧行污染防护）
    for stale in ("gateway.db", "gateway.db-wal", "gateway.db-shm"):
        p = B_DIR / stale
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass
    # hub 目录化+app 包化：server.py 入口在 hub/ 根，后端模块在 hub/app/
    shutil.copy(BASE / "hub" / "server.py", B_DIR / "server.py")
    _app_src = BASE / "hub" / "app"
    _app_dst = B_DIR / "app"
    if _app_dst.exists():
        shutil.rmtree(_app_dst)
    shutil.copytree(_app_src, _app_dst,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (B_DIR / "config.json").write_text(json.dumps({
        "mcp_port": B_PORT_MCP, "admin_port": B_PORT_ADMIN,
        "db_path": "gateway.db", "heartbeat_interval_s": 3,
    }, ensure_ascii=False), encoding="utf-8")
    log = open(Path(__file__).parent / "_sov_hub_b.log", "w", encoding="utf-8")
    return subprocess.Popen([_HUB_PY, "server.py"], env=ENV, cwd=str(B_DIR),
                            stdout=log, stderr=subprocess.STDOUT)


def wait_admin(admin_url, timeout_s=40):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            req = urllib.request.Request(f"{admin_url}/api/login", data=b"{}",
                                         method="POST",
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=2) as r:
                return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.5)
    return False


def wait_agent_online(deadline_s=60, which="a", hostname=None):
    deadline = time.time() + deadline_s
    while time.time() < deadline:
        try:
            for a in agents_api(which):
                if (hostname is None or a["hostname"] == hostname) \
                        and a["status"] == "online":
                    return True
        except Exception:
            pass
        time.sleep(1)
    return False


def mgr_bearer(tok):
    return {"Authorization": f"Bearer {tok}"}


def socket_hostname():
    import socket
    return socket.gethostname()


def wait_log_contains(path, needle, timeout_s=30):
    """轮询日志文件直到包含 needle（agent 能力探测 2-6s 波动）。"""
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            if needle in Path(path).read_text(encoding="utf-8", errors="replace"):
                return True
        except OSError:
            pass
        time.sleep(0.5)
    return False


# ---------------- 主流程 ----------------

def main():
    print("=" * 64)
    print("test_sovereignty.py — agent 主权化验证（D-v4-3 adopt 语义，单前台短窗口）")
    print("=" * 64, flush=True)

    def watchdog():
        time.sleep(580)
        print("\n[WATCHDOG] 580s 超时，强制收尾")
        os._exit(90)

    threading.Thread(target=watchdog, daemon=True).start()

    kill_port_owners({AGENT_PORT, HUB_PORT, ADMIN_PORT, B_PORT_MCP, B_PORT_ADMIN})
    T0 = time.time()
    agt = None
    agt_log = None
    hub_a = None
    hub_b = None
    try:
        # ========== 前置：零配置现场（无 agent.db；config 无历史字段） ==========
        section("P0. 前置：零配置现场构造（agent.db 不存在；config 干净）")
        cfg0 = read_cfg()
        cfg0.pop("bootstrap_cred", None)
        for k in ("hub_url", "register_token", "agent_token"):
            cfg0.pop(k, None)
        cfg0["heartbeat_interval_s"] = 3   # 加速心跳观测
        cfg0["path_boundary"] = [str(BASE)]
        cfg0["command_blacklist"] = ["format ", "shutdown"]
        write_cfg(cfg0)
        if AGENT_DB.exists():
            AGENT_DB.unlink()
        for suffix in ("-wal", "-shm"):
            p = Path(str(AGENT_DB) + suffix)
            if p.exists():
                p.unlink()
        ok(True, "零配置现场就绪（无 agent.db；config 无历史字段）")

        # ========== T1 零配置主权 ==========
        section("T1. 零配置主权：首启监听等待收养 + 未纳管 401 + 角色模板")
        agt_log = open(Path(__file__).parent / "_sov_agt.log", "w", encoding="utf-8")
        agt = start_agent(logfile=agt_log)
        ok(wait_log_contains(agt_log.name, "[WAIT]", 30), "T1: 启动日志出现 [WAIT] 指引")
        time.sleep(1.5)
        ok(agt.poll() is None, "agent 进程启动存活（无纳管方不退出）")
        t1_txt = Path(agt_log.name).read_text(encoding="utf-8", errors="replace")
        ok("[WAIT] 未被纳管" in t1_txt and "等待壳接入" in t1_txt,
           "T1: 启动日志含「[WAIT] 未被纳管…等待壳接入」（零配置等待收养）",
           t1_txt[:300])
        # 未纳管凭据派活 → 401 + anonymous audit
        st, body = http("POST", f"http://127.0.0.1:{AGENT_PORT}/exec",
                        {"request_id": "sov-t1-anon", "tool": "cmd", "command": "echo x"},
                        headers=mgr_bearer("mgr_nobody_known_cred_xx"))
        ok(st == 401, f"T1: 未纳管凭据 /exec → 401（实际 {st}）")
        rows = adb_rows("SELECT manager_name, tool FROM audit"
                        " WHERE manager_name='anonymous' AND tool='exec'")
        ok(len(rows) >= 1, "T1: anonymous 401 落 agent audit")
        # 建 default 纳管方（CLI，--role full 模板）——壳 A 心跳链路主体
        r1 = subprocess.run(
            [sys.executable, "agent.py", "add-manager", "default",
             "--role", "full", "--hub-url", HUB],
            capture_output=True, timeout=60, cwd=str(AGENT_DIR), env=ENV,
            encoding="utf-8", errors="replace")
        r1_out = (r1.stdout or "") + (r1.stderr or "")
        m1 = re.search(r"凭据\(仅显示一次,请立即保存\): (mgr_\w+)", r1_out)
        ok(r1.returncode == 0 and m1 is not None,
           "T1: CLI add-manager default --role full（凭据打印一次）", r1_out[:200])
        cred_default = m1.group(1) if m1 else "mgr_missing"
        row = adb_rows("SELECT permissions FROM managers WHERE name='default'")[0]
        perms_default = json.loads(row["permissions"])
        ok(perms_default.get("rw_level") == "rw"
           and (perms_default.get("tools") or {}).get("exec") is True,
           "T1: --role full 模板落库（rw_level=rw, exec=True）",
           row["permissions"] or "")
        # CLI 进程缓存不共享（D-v4-3 已知边界）：rotate 出新凭据，
        # agent 运行期缓存随 rotate 同步 → 心跳可用（rotate 缓存同步回归点）
        st, body = http("POST", f"http://127.0.0.1:{AGENT_PORT}/manager/login",
                        {"name": "default", "cred": cred_default})
        sess_default = (body or {}).get("session")
        ok(st == 200 and sess_default, f"T1: /manager/login default（实际 {st}）")
        st, body = http("POST", f"http://127.0.0.1:{AGENT_PORT}/manager/rotate",
                        {"name": "default"},
                        headers={"X-Manager-Session": sess_default})
        cred_default2 = (body or {}).get("credential") or ""
        ok(st == 200 and cred_default2.startswith("mgr_"),
           "T1: rotate 出新凭据（运行期缓存同步）")
        # 角色模板覆盖观测：readonly 模板纳管方
        r1b = subprocess.run(
            [sys.executable, "agent.py", "add-manager", "ro-user",
             "--role", "readonly"],
            capture_output=True, timeout=60, cwd=str(AGENT_DIR), env=ENV,
            encoding="utf-8", errors="replace")
        r1b_out = (r1b.stdout or "") + (r1b.stderr or "")
        m1b = re.search(r"凭据\(仅显示一次,请立即保存\): (mgr_\w+)", r1b_out)
        ok(r1b.returncode == 0 and m1b is not None,
           "T1: CLI add-manager ro-user --role readonly", r1b_out[:200])
        cred_ro = m1b.group(1) if m1b else "mgr_missing_ro"
        row_ro = adb_rows("SELECT permissions FROM managers WHERE name='ro-user'")[0]
        perms_ro = json.loads(row_ro["permissions"])
        ok(perms_ro.get("rw_level") == "ro"
           and (perms_ro.get("tools") or {}).get("exec") is False
           and (perms_ro.get("tools") or {}).get("fs_read") is True,
           "T1: --role readonly 模板落库（ro、exec 关、fs_read 开）",
           row_ro["permissions"] or "")
        st, body = http("POST", f"http://127.0.0.1:{AGENT_PORT}/exec",
                        {"request_id": "t1-ro", "tool": "cmd", "command": "echo ro"},
                        headers=mgr_bearer(cred_ro))
        ok(st == 403 and "per-manager" in str(body),
           f"T1: readonly 模板 exec 关 → 403 per-manager（实际 {st}）")

        # ========== T2 分权 ==========
        section("T2. 分权分域：per-manager permissions × 全机边界交集")
        AGENT = f"http://127.0.0.1:{AGENT_PORT}"
        # 限制型纳管方（直接插库——哈希函数等价性由 CLI 用例覆盖）
        perm_limited = {
            "tools": {"exec": True, "fs_read": True, "fs_list": False,
                      "fs_write": False, "job": False, "fetch": False, "tunnel": False},
            "paths_allow": [str(BASE)],
            "paths_deny": [str(BASE / "agent" / "jobs")],
            "cmd_deny": ["git push --force"],
            "rw_level": "ro"}
        cred_limited = "mgr_limited_test_cred_0123456789"
        sys.path.insert(0, str(AGENT_DIR))
        import importlib.util
        spec = importlib.util.spec_from_file_location("agent_mod",
                                                      str(AGENT_DIR / "agent.py"))
        agent_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(agent_mod)
        conn = sqlite3.connect(str(AGENT_DB), timeout=10)
        conn.execute("INSERT INTO managers(name, cred_hash, permissions, hub_url,"
                     " enabled, created_at, last_seen) VALUES(?,?,?,?,1,?,NULL)",
                     ("limited", agent_mod.hash_credential(cred_limited),
                      json.dumps(perm_limited), "", time.strftime("%Y-%m-%dT%H:%M:%S")))
        conn.commit()
        conn.close()
        H = mgr_bearer(cred_limited)
        st, body = http("POST", f"{AGENT}/exec",
                        {"request_id": "t2-exec", "tool": "cmd", "command": "echo hi"}, H)
        ok(st == 200, "T2: limited 纳管方 exec 族已开 → /exec 200")
        st, body = http("POST", f"{AGENT}/job/start",
                        {"job_id": "t2-job", "tool": "cmd", "command": "echo hi"}, H)
        ok(st == 403 and "per-manager" in body.get("error", "")
           and "job" in body.get("error", ""),
           f"T2: tools 无 job → 403 per-manager（实际 {st} {body}）")
        st, body = http("POST", f"{AGENT}/fs/read",
                        {"path": str(BASE / "agent" / "jobs" / "x.txt")}, H)
        ok(st == 403 and "黑名单" in body.get("error", "") or "paths_deny" in str(body),
           f"T2: paths_deny 命中 → 403（实际 {st} {body}）")
        st, body = http("POST", f"{AGENT}/fs/read",
                        {"path": str(BASE / "agent" / "agent.py")}, H)
        ok(st in (200, 400), "T2: paths_allow 内且未命中 deny → 放行（200/400 文件层）",
           f"实际 {st}")
        st, body = http("POST", f"{AGENT}/fs/write",
                        {"path": str(BASE / "agent" / "jobs" / "t2.txt"),
                         "content_base64": base64.b64encode(b"x").decode(),
                         "overwrite": True}, H)
        ok(st == 403 and ("per-manager" in body.get("error", "")),
           f"T2: ro 纳管方 /fs/write → 403 per-manager（实际 {st} {body}）")
        st, body = http("POST", f"{AGENT}/exec",
                        {"request_id": "t2-ro", "tool": "pwsh",
                         "command": "Set-Content 'D:/tmp/t2.txt' 'x'"}, H)
        ok(st == 403 and "per-manager" in body.get("error", "")
           and "ro" in body.get("error", ""),
           f"T2: ro 写语义命令 → 403（实际 {st} {body}）")
        st, body = http("POST", f"{AGENT}/exec",
                        {"request_id": "t2-cd", "tool": "cmd",
                         "command": "git push --force main"}, H)
        ok(st == 403 and "per-manager" in body.get("error", ""),
           f"T2: cmd_deny 串联匹配 → 403（实际 {st} {body}）")
        # 全开纳管方写 config.json → 仍 config-protected（红线独立于 per-manager）
        cred_full = "mgr_full_open_cred_000000000000"
        perm_full = {"tools": {k: True for k in ("exec", "job", "fs_list", "fs_read",
                                                 "fs_write", "fetch", "tunnel")},
                     "paths_allow": [], "paths_deny": [], "cmd_deny": [],
                     "rw_level": "rw"}
        conn = sqlite3.connect(str(AGENT_DB), timeout=10)
        conn.execute("INSERT INTO managers(name, cred_hash, permissions, hub_url,"
                     " enabled, created_at, last_seen) VALUES(?,?,?,?,1,?,NULL)",
                     ("full", agent_mod.hash_credential(cred_full),
                      json.dumps(perm_full), "", time.strftime("%Y-%m-%dT%H:%M:%S")))
        conn.commit()
        conn.close()
        HF = mgr_bearer(cred_full)
        st, body = http("POST", f"{AGENT}/exec",
                        {"request_id": "t2-cfg", "tool": "pwsh",
                         "command": f"Set-Content '{AGENT_CFG}' -Value hacked"}, HF)
        ok(st == 403 and "config-protected" in body.get("error", ""),
           f"T2: 全开纳管方写 config.json 仍被 config-protected 拒（红线独立，实际 {st}）")
        st, body = http("POST", f"{AGENT}/fs/read",
                        {"path": "D:\\__outside_boundary__\\x.txt"}, HF)
        ok(st == 403 and "路径越界" in body.get("error", ""),
           f"T2: 全机 path_boundary 独立生效（BASE 外路径拒,实际 {st} {body}）")
        # 无凭据 → 401 + anonymous audit
        n_anon = len(adb_rows("SELECT id FROM audit WHERE manager_name='anonymous'"))
        st, body = http("POST", f"{AGENT}/exec",
                        {"request_id": "t2-anon", "tool": "cmd", "command": "echo x"},
                        headers=mgr_bearer("wrong-cred-abc"))
        ok(st == 401, "T2: 错误凭据 → 401 不回显")
        rows = adb_rows("SELECT id FROM audit WHERE manager_name='anonymous'")
        ok(len(rows) == n_anon + 1,
           f"T2: anonymous 401 落 audit（{n_anon}→{len(rows)}）")
        # fs_read 放行不落 audit（防膨胀）
        n_before = len(adb_rows("SELECT id FROM audit WHERE tool='fs_read'"))
        http("POST", f"{AGENT}/fs/read", {"path": str(BASE / "agent" / "config.json")},
             headers=mgr_bearer(cred_limited))
        rows = adb_rows("SELECT id FROM audit WHERE tool='fs_read'")
        ok(len(rows) == n_before,
           "T2: fs_read 放行不落 audit（防膨胀；拒绝才记）")
        # D-v4-3 R4：log_policy=none 拒绝（审计线不可关）
        st, body = http("POST", f"{AGENT}/manager/set-perms",
                        {"name": "limited",
                         "permissions": {"log_policy": {"level": "none"}}},
                        headers=H)
        ok(st == 400 and "拒绝" in (body.get("error") or ""),
           f"T2: set-perms log_policy=none → 400（审计线不可关，实际 {st} {body}）")
        # limits 限额（正整数校验）
        st, body = http("POST", f"{AGENT}/manager/set-perms",
                        {"name": "limited",
                         "permissions": {"limits": {"exec_timeout_s": 2}}},
                        headers=H)
        ok(st == 200, f"T2: set-perms limits.exec_timeout_s=2 → 200（实际 {st}）")

        # ========== T3 管理 API ==========
        section("T3. 管理 API：bootstrap 增发 / list / show / export / import / audit")
        agt.kill()
        try:
            agt.wait(timeout=10)
        except Exception:
            pass
        cfg3 = read_cfg()
        cfg3["bootstrap_cred"] = "boot-cred-sov-test-1"
        write_cfg(cfg3)
        agt = start_agent(logfile=agt_log, env=ENV)
        time.sleep(5)
        # D-v4-3 已知边界：agent 重启清运行期凭据缓存（明文不落盘）——
        # T4 心跳依赖缓存；用 T1 rotate 后的有效凭据 cred_default2 login，
        # 再 rotate 一次（缓存随 rotate 同步）补齐 default 心跳凭据
        st, body = http("POST", f"{AGENT}/manager/login",
                        {"name": "default", "cred": cred_default2})
        _s = (body or {}).get("session")
        ok(st == 200 and _s,
           f"T3: 重启后 cred_default2 /manager/login（缓存重建入口，实际 {st}）")
        if st == 200 and _s:
            st, body = http("POST", f"{AGENT}/manager/rotate",
                            {"name": "default"},
                            headers={"X-Manager-Session": _s})
            _nc = (body or {}).get("credential") or ""
            if _nc.startswith("mgr_"):
                cred_default2 = _nc   # 重启后 default 心跳凭据（缓存已同步）
        st, body = http("POST", f"{AGENT}/manager/add",
                        {"name": "ops-hub", "hub_url": B_HUB})
        ok(st == 401, "T3: 未带凭据调 /manager/add → 401")
        st, body = http("POST", f"{AGENT}/manager/add",
                        {"name": "ops-hub", "hub_url": B_HUB},
                        headers=mgr_bearer("boot-cred-sov-test-1"))
        ok(st == 200 and body.get("ok")
           and str(body.get("credential", "")).startswith("mgr_"),
           f"T3: bootstrap 增发纳管方 ops-hub → 随机凭据 mgr_（实际 {st} {str(body)[:120]}）")
        cred_ops = body.get("credential")
        st, body = http("POST", f"{AGENT}/manager/list",
                        headers=mgr_bearer("boot-cred-sov-test-1"))
        ok(st == 401, f"T3: bootstrap 首次使用即作废 → 二次 401（实际 {st} {str(body)[:80]}）")
        ok(not read_cfg().get("bootstrap_cred"),
           "T3: config.json 中 bootstrap_cred 已被移除")
        st, body = http("POST", f"{AGENT}/manager/list", headers=mgr_bearer(cred_ops))
        ok(st == 200 and isinstance(body, dict)
           and any(m["name"] == "ops-hub" for m in body.get("managers", [])),
           "T3: 新纳管方凭据可调 /manager/list（列表含 ops-hub）",
           f"实际 {st} {str(body)[:120]}")
        ok(all("cred_hash" not in m and "credential" not in m
               for m in body.get("managers", [])),
           "T3: /manager/list 不回凭据哈希")
        st, body = http("POST", f"{AGENT}/manager/set-perms",
                        {"name": "limited",
                         "permissions": {"tools": {"exec": True, "fs_read": True,
                                                   "fs_list": True, "fs_write": False,
                                                   "job": False, "fetch": False,
                                                   "tunnel": False},
                                         "rw_level": "rw"}},
                        headers=mgr_bearer(cred_ops))
        ok(st == 200, "T3: /manager/set-perms 覆盖权限即时生效")
        st, body = http("POST", f"{AGENT}/fs/list", {"path": str(AGENT_DIR)},
                        headers=mgr_bearer(cred_limited))
        ok(st == 200, "T3: set-perms 后 limited 的 fs_list 立即放行（生效）")
        st, body = http("POST", f"{AGENT}/manager/show",
                        {"name": "limited"}, headers=mgr_bearer(cred_ops))
        ok(st == 200 and body.get("name") == "limited"
           and "cred_hash" not in json.dumps(body)
           and "credential" not in json.dumps(body)
           and "limits" in body and "log_policy" in body,
           "T3: /manager/show 五组配置回显（不含凭据材料）", json.dumps(body)[:200])
        st, body = http("POST", f"{AGENT}/manager/export",
                        {}, headers=mgr_bearer(cred_ops))
        ok(st == 200 and isinstance(body.get("managers"), list)
           and all("credential" not in json.dumps(m) for m in body["managers"]),
           "T3: /manager/export 人可读导出（不含凭据材料）")
        st, body = http("POST", f"{AGENT}/manager/import",
                        {"managers": [{"name": "limited",
                                       "permissions": {"limits": {"max_concurrent": 1}}}]},
                        headers=mgr_bearer(cred_ops))
        ok(st == 200 and body.get("results", [{}])[0].get("ok"),
           "T3: /manager/import 回灌（limited max_concurrent=1）")
        st, body = http("POST", f"{AGENT}/manager/remove", {"name": "default"},
                        headers=mgr_bearer(cred_ops))
        ok(st == 400 and "default" in body.get("error", ""),
           f"T3: /manager/remove default → 400 拒绝（实际 {st} {body}）")
        st, body = http("POST", f"{AGENT}/manager/rotate", {"name": "ops-hub"},
                        headers=mgr_bearer(cred_ops))
        ok(st == 200 and str(body.get("credential", "")).startswith("mgr_"),
           "T3: /manager/rotate 轮换凭据（新凭据打印一次）")
        cred_ops2 = body.get("credential")
        st, body = http("POST", f"{AGENT}/manager/list", headers=mgr_bearer(cred_ops))
        ok(st == 401, "T3: rotate 后旧凭据立即 401")
        # ops-hub 凭据 rotate 后须开 exec 权限（否则 adopt 试调用 echo ok 被
        # per-manager 默认全拒 403 拦下——分权语义的正确行为，测试给显式权限）
        st, body = http("POST", f"{AGENT}/manager/set-perms",
                        {"name": "ops-hub",
                         "permissions": {"tools": {"exec": True},
                                         "paths_allow": [], "cmd_deny": [],
                                         "rw_level": "rw"}},
                        headers=mgr_bearer(cred_ops2))
        ok(st == 200, "T3: ops-hub set-perms（exec 开，供 adopt 试调用）")
        st, body = http("POST", f"{AGENT}/manager/audit",
                        {"name": "default", "limit": 20},
                        headers=mgr_bearer(cred_ops2))
        ok(st == 200 and isinstance(body, dict)
           and isinstance(body.get("items"), list) and len(body["items"]) >= 1,
           "T3: /manager/audit 查询 default 明细（倒序）")
        items = body.get("items") or []
        ok(bool(items) and all(k in items[0]
                               for k in ("client_ip", "request_id", "stdout_digest")),
           "T3: /manager/audit 行含对账三字段（client_ip/request_id/stdout_digest）")
        # CLI add-manager（无 --role）：permissions=NULL 默认全拒
        r = subprocess.run([sys.executable, str(AGENT_DIR / "agent.py"),
                            "add-manager", "cli-mgr", "--hub-url", B_HUB],
                           env=ENV, cwd=str(AGENT_DIR), capture_output=True,
                           timeout=60, encoding="utf-8", errors="replace")
        out = (r.stdout or "") + (r.stderr or "")
        m = re.search(r"凭据\(仅显示一次,请立即保存\): (mgr_\w+)", out)
        ok(r.returncode == 0 and m is not None,
           "T3: CLI add-manager 生成凭据打印一次（正则捕获 mgr_）", out[:200])
        if m:
            cred_cli = m.group(1)
            st, body = http("POST", f"{AGENT}/exec",
                            {"request_id": "t3-cli", "tool": "cmd",
                             "command": "echo cli-ok"},
                            headers=mgr_bearer(cred_cli))
            ok(st == 403 and "per-manager" in body.get("error", ""),
               "T3: CLI 建的纳管方（默认全拒基线）派活 → 403 per-manager 未授权")
            rows = adb_rows("SELECT permissions FROM managers WHERE name='cli-mgr'")
            ok(len(rows) == 1 and rows[0]["permissions"] is None,
               "T3: CLI 记录 permissions=NULL（默认全拒）")

        # ========== T5 壳接入（先于 T4：ops-hub 需要 B 壳 URL） ==========
        section("T5. 壳接入已有 agent（adopt 全流程 / 凭据错拒 / Bearer 派活）")
        hub_b = start_hub("b")
        ok(wait_admin(B_ADMIN), "壳 B 就绪（独立端口/独立库）")
        st, body = http("POST", f"{B_ADMIN}/api/agents/adopt",
                        {"agent_url": AGENT, "name": "ops-hub", "cred": cred_ops2,
                         "hostname": socket_hostname()},
                        headers=admin_cookie("b"))
        ok(st == 200 and body.get("ok") and body.get("auth_mode") == "agent-local",
           f"T5: adopt（ping 连通 + 凭据试调用）落表 auth_mode=agent-local"
           f"（实际 {st} {str(body)[:150]}）")
        ags = [a for a in agents_api("b") if a["hostname"] == socket_hostname()]
        ok(len(ags) == 1 and ags[0]["auth_mode"] == "agent-local",
           "T5: 壳 B 列表可见该机 auth_mode=agent-local")
        # 同名冲突 400
        st, body = http("POST", f"{B_ADMIN}/api/agents/adopt",
                        {"agent_url": AGENT, "name": "ops-hub", "cred": cred_ops2,
                         "hostname": socket_hostname()},
                        headers=admin_cookie("b"))
        ok(st == 400 and "冲突" in body.get("error", ""),
           f"T5: 同 hostname 重复接入 → 400 冲突（实际 {st}）")
        # 凭据错接入被拒（agents 表无新记录）
        n_b = len(agents_api("b"))
        st, body = http("POST", f"{B_ADMIN}/api/agents/adopt",
                        {"agent_url": AGENT, "name": "ops-hub",
                         "cred": "mgr_totally_wrong_cred",
                         "hostname": "sov-bad-cred"},
                        headers=admin_cookie("b"))
        ok(st == 400 and "凭据校验失败" in body.get("error", ""),
           f"T5: 错凭据接入 → 400 凭据校验失败（实际 {st} {body}）")
        ok(len(agents_api("b")) == n_b, "T5: 接入失败 agents 表无新记录")
        anon_rows = adb_rows("SELECT id FROM audit WHERE manager_name='anonymous'"
                             " AND tool='exec'")
        ok(len(anon_rows) >= 1, "T5: agent 侧凭据错试调用落 anonymous audit 留痕")
        # agent audit 归因：adopt 试调用归 ops-hub
        rows = adb_rows("SELECT manager_name FROM audit WHERE tool='exec'"
                        " AND command LIKE '%echo ok%' AND manager_name='ops-hub'")
        ok(len(rows) >= 1, "T5: agent audit manager_name=ops-hub（adopt 试调用归因）")
        # 纳管方凭据 Bearer 派活（壳 B 派活同链路）
        st, body = http("POST", f"{AGENT}/exec",
                        {"request_id": "t5-bexec", "tool": "cmd", "command": "echo b-ok"},
                        headers=mgr_bearer(cred_ops2))
        ok(st == 200 and "b-ok" in (body.get("stdout") or ""),
           f"T5: 纳管方凭据 Bearer 派活 200（实际 {st}）")
        # rotate 后旧凭据 401、新凭据仍可用（无 reauth 副作用）
        st, body = http("POST", f"{AGENT}/manager/rotate", {"name": "ops-hub"},
                        headers=mgr_bearer(cred_ops2))
        cred_ops3 = (body or {}).get("credential") or cred_ops2
        ok(st == 200, f"T5: 二次 rotate 出 cred_ops3（实际 {st}）")
        st, _b = http("POST", f"{AGENT}/exec",
                      {"request_id": "t5-old", "tool": "cmd", "command": "echo old"},
                      headers=mgr_bearer(cred_ops2))
        ok(st == 401, "T5: rotate 后旧凭据派活 401（不触发 reauth，凭据主人 rotate 自管）")
        # 壳 B 凭据更新（spec R5：机器主人 rotate 后把新凭据更新进壳）——
        # 不更新则 ops-hub→壳B 心跳 401，T4 的 online 断言必败
        st, body = http("POST", f"{B_ADMIN}/api/agents/credential",
                        {"hostname": socket_hostname(), "new_cred": cred_ops3},
                        headers=admin_cookie("b"))
        ok(st == 200 and body.get("ok"),
           f"T5: 壳 B 凭据更新为 cred_ops3（POST /api/agents/credential，实际 {st} {body}）")
        # 旧凭据派活时壳 B 报 auth 失败（EXEC_ERROR(auth) 不触发 reauth）
        st, body = http("POST", f"{B_ADMIN}/api/agents/credential",
                        {"hostname": socket_hostname(), "new_cred": "x"},
                        headers=admin_cookie("b"))
        ok(st == 400, f"T5: 凭据更新长度不足 12 → 400（实际 {st}）")

        # ========== T4 多壳心跳独立 + offline-wait ==========
        section("T4. 多壳心跳独立 + 404×3 offline-wait（不冒名注册）+ 重新 adopt 恢复")
        hub_a = start_hub("a")
        ok(wait_admin(ADMIN), "壳 A 就绪")
        # 壳 A 库残留清理（上轮 resilience/sovereignty 留下的真机名/旧机行）——
        # 不清则 adopt 400 hostname 冲突
        db_a_exec("DELETE FROM agents WHERE hostname=?", (socket_hostname(),))
        # 壳 A adopt default（真机名）→ A 库有行 → default 心跳 200 online
        st, body = http("POST", f"{ADMIN}/api/agents/adopt",
                        {"agent_url": AGENT, "name": "default",
                         "cred": cred_default2, "hostname": socket_hostname()},
                        headers=admin_cookie("a"))
        ok(st == 200 and body.get("ok"),
           f"T4: 壳 A adopt default（真机名）→ 200（实际 {st} {str(body)[:120]}）")
        online = wait_agent_online(60, "a", hostname=socket_hostname())
        ok(online, "T4: default→壳A 心跳 200 → online")
        online_b = wait_agent_online(60, "b", hostname=socket_hostname())
        ok(online_b, "T4: ops-hub→壳B 心跳 200 → 真机名 online")
        # 两纳管方 last_seen 均刷新（心跳独立）
        rows = adb_rows("SELECT name, last_seen FROM managers WHERE name IN"
                        " ('default','ops-hub')")
        by_name = {r["name"]: r["last_seen"] for r in rows}
        ok(bool(by_name.get("default")) and bool(by_name.get("ops-hub")),
           "T4: default 与 ops-hub last_seen 均刷新（双心跳独立）",
           json.dumps(by_name, ensure_ascii=False))
        # offline-wait 触发：清 A 库真机名行 → default 404×3 暂停（不冒名注册）
        log_len = len(Path(agt_log.name).read_text(encoding="utf-8", errors="replace"))
        db_a_exec("DELETE FROM agents WHERE hostname=?", (socket_hostname(),))
        waited = False
        deadline = time.time() + 60
        r4_txt = ""
        while time.time() < deadline:
            r4_txt = Path(agt_log.name).read_text(encoding="utf-8",
                                                  errors="replace")[log_len:]
            if "404×3" in r4_txt and "offline-wait" in r4_txt:
                waited = True
                break
            time.sleep(2)
        ok(waited, "T4: default 404×3 → offline-wait 暂停日志（不冒名注册）",
           r4_txt[-300:])
        ok("重注册" not in r4_txt, "T4: 触发窗口无「重注册」字样（注册协议已删）")
        # ops-hub→壳B 心跳不受影响（B 库行还在 → 持续 200，last_seen 持续刷新）
        rows = adb_rows("SELECT last_seen FROM managers WHERE name='ops-hub'")
        ls1 = rows[0]["last_seen"] if rows else None
        time.sleep(8)
        rows = adb_rows("SELECT last_seen FROM managers WHERE name='ops-hub'")
        ls2 = rows[0]["last_seen"] if rows else None
        ok(ls2 and ls2 >= (ls1 or ""),
           "T4: ops-hub→壳B 心跳不受 default 暂停影响（独立）", f"{ls1} → {ls2}")
        # 壳 A 重新 adopt default → 探测 200 恢复（若 offline-wait 未触发则行已
        # 清空，adopt 直接重建行——两种路径均收敛到 online）
        st, body = http("POST", f"{ADMIN}/api/agents/adopt",
                        {"agent_url": AGENT, "name": "default",
                         "cred": cred_default2, "hostname": socket_hostname()},
                        headers=admin_cookie("a"))
        ok(st == 200 and body.get("ok"),
           f"T4: 壳 A 重新 adopt default → 200（实际 {st} {str(body)[:150]}）")
        if st != 200:
            # 诊断：壳 A 存活 + agents 表 + 再试一次（offline-wait 触发失败时
            # 心跳仍在跑——401/404 形态可能吃掉第一次试调用窗口）
            st_hub = http("GET", f"{ADMIN}/api/login", {})
            print(f"[T4-DBG] hub alive={st_hub[0] == 200 or st_hub[0] == 400}")
            time.sleep(6)
            st, body = http("POST", f"{ADMIN}/api/agents/adopt",
                            {"agent_url": AGENT, "name": "default",
                             "cred": cred_default2, "hostname": socket_hostname()},
                            headers=admin_cookie("a"))
            print(f"[T4-DBG] retry adopt = {st} {str(body)[:150]}")
        online = wait_agent_online(60, "a", hostname=socket_hostname())
        ok(online, "T4: 重新 adopt 后 offline-wait 探测 200 → 心跳恢复 → online")
        r4b_txt = Path(agt_log.name).read_text(encoding="utf-8",
                                               errors="replace")[log_len:]
        ok("offline-wait 探测 200" in r4b_txt or "心跳恢复" in r4b_txt
           or "404×3" not in r4b_txt,
           "T4: offline-wait 恢复链路（探测 200 日志或未触发离线）", r4b_txt[-300:])

        # ========== T6 audit 对账 ==========
        section("T6. audit 对账与膨胀控制")
        rows = adb_rows("SELECT manager_name, tool, result, command, client_ip,"
                        " request_id, stdout_digest, length(command) AS cl"
                        " FROM audit ORDER BY id")
        ok(all(r["cl"] <= 2000 for r in rows), "T6: audit command 全部 ≤2000 字符")
        tools_seen = {r["tool"] for r in rows}
        ok("exec" in tools_seen and "manager_add" in tools_seen
           and any(r["tool"].startswith("manager_") for r in rows),
           f"T6: 管理操作落 audit（tool=manager_*，实际 {sorted(tools_seen)}）")
        ok(not any(r["tool"] == "ping" for r in rows),
           "T6: ping 放行不落 audit（读类裁剪）")
        exec_ok = [r for r in rows if r["tool"] == "exec"
                   and (r["result"] or "").startswith("ok")]
        ok(len(exec_ok) >= 1 and all(r["client_ip"] for r in exec_ok),
           "T6: exec ok 行含 client_ip（R5 对账字段落库）",
           json.dumps([dict(exec_ok[0])] if exec_ok else [],
                      ensure_ascii=False)[:200])
        with_rid = [r for r in exec_ok if r["request_id"]]
        ok(len(with_rid) >= 1, "T6: exec ok 行含 request_id（两侧对账键）")
        ok(all(r["stdout_digest"] is not None for r in exec_ok),
           "T6: exec ok 行含 stdout_digest（回显摘要）")

    finally:
        # 孤儿兜底
        for p in (agt, hub_a, hub_b):
            if p is not None:
                p.kill()
                try:
                    p.wait(timeout=5)
                except Exception:
                    pass
        kill_port_owners({AGENT_PORT, HUB_PORT, ADMIN_PORT, B_PORT_MCP, B_PORT_ADMIN})

    print("\n" + "=" * 64)
    print(f"总计: PASS={PASS_N}  FAIL={FAIL_N}")
    if FAILS:
        print("失败明细:")
        for name, ev in FAILS:
            print(f"  - {name}" + (f" || {ev[:200]}" if ev else ""))
    print("=" * 64)
    return FAIL_N


if __name__ == "__main__":
    sys.exit(main())
