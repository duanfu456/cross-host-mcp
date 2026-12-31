# -*- coding: utf-8 -*-
"""
test_adversarial.py — 深度攻击式验证 driver（严过关 / devforge-tester）

单命令前台短窗口：本进程内 Popen 启动壳+agent（端口见 tests/ports.py），净化环境，
全部用例在同一窗口内跑完后 kill。不修改任何产品代码，仅新建本测试脚本。

运行：python tests/test_adversarial.py
输出：逐条 ok/FAIL 明细（FAIL 附预期 vs 实际证据），退出码=失败数。
"""
import base64
import json
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE / 'hub'))  # hub 目录化：产品模块在 hub/
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ports import HUB, ADMIN, AGENT, HUB_PORT, ADMIN_PORT  # 端口集中定义（CHM_* 环境变量可覆盖）
ADMIN_USER = "admin"
ADMIN_PWD = "Admin@123"
DB_PATH = str(BASE / "hub" / "data" / "gateway.db")  # hub 目录化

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


# ---------------- 环境净化（与 run_matrix.py 同款） ----------------

def clean_env():
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("CODEBUDDY_", "CLAUDE_"))}
    env.pop("PYTHONHOME", None)
    env.pop("PYTHONPATH", None)
    # 剔除沙箱注入的代理变量：壳内 httpx trust_env=True 会把内网派活
    # （agent_url=内网IP:<AGENT_PORT>）路由进 HTTP_PROXY → not found/502（见报告发现 F-7）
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


# ---------------- HTTP 工具 ----------------

def http(method, url, body=None, headers=None, timeout=15):
    """body: dict/bytes/None。返回 (status, parsed_json_or_raw_text)；-1=连接层异常。"""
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


def sse_probe(url, headers=None):
    """SSE 探测：只读响应首行即断开（不消费无限流，防驱动挂死）。

    返回 (status, parsed_json_or_first_line_dict)。
    """
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            first = r.readline().decode("utf-8", "replace")[:200]
            return r.status, {"sse": True, "first_line": first.strip()}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(body)
        except ValueError:
            return e.code, body
    except Exception as e:
        return -1, f"{type(e).__name__}: {e}"


# ---------------- MCP SSE 会话池 ----------------

SESSIONS = {}


def open_session(name, cred_b64):
    s = {"cred": cred_b64, "sid": None, "events": [], "error": None, "nid": 100}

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
        except urllib.error.HTTPError as e:
            s["error"] = f"HTTP {e.code}"
        except Exception as e:
            s["error"] = f"{type(e).__name__}"

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    for _ in range(80):
        if s["sid"] or s["error"]:
            break
        time.sleep(0.1)
    SESSIONS[name] = s
    return s


def mcp_post(s, msg):
    return http("POST", f"{HUB}/messages/?session_id={s['sid']}",
                json.dumps(msg).encode(),
                {"Authorization": f"Basic {s['cred']}"})


def mcp_call(s, msg, timeout=45):
    """POST 并等待 SSE 下行同 id 回包。返回 (post_status, reply|None)。"""
    if "id" not in msg:
        s["nid"] += 1
        msg = dict(msg, id=s["nid"])
    st, body = mcp_post(s, msg)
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
    return json.dumps(reply, ensure_ascii=False)


# ---------------- 管理 API 工具 ----------------

COOKIE = {"v": ""}


def ahttp(method, url, body=None, headers=None, timeout=15):
    h = {"Cookie": COOKIE["v"]}
    h.update(headers or {})
    return http(method, url, body, h, timeout)


def admin_login():
    st, body = http("POST", f"{ADMIN}/api/login",
                    {"username": ADMIN_USER, "password": ADMIN_PWD})
    if st == 200:
        cookie_hdr = None
        req = urllib.request.Request(
            f"{ADMIN}/api/login", method="POST",
            data=json.dumps({"username": ADMIN_USER, "password": ADMIN_PWD}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            cookie_hdr = r.headers.get("Set-Cookie")
        COOKIE["v"] = (cookie_hdr or "").split(";")[0]
        # D-v4-3-SEC P1 链4：登录后立即改密清 423 标记（幂等）
        http("POST", f"{ADMIN}/api/me/password",
             {"old_password": ADMIN_PWD, "new_password": ADMIN_PWD + "-Ch4nged"},
             {"Cookie": COOKIE["v"]})
    return st, body


def reset_admin_pwd():
    """口令失配时的兜底：直接 SQL 重置 admin 口令（任务简报批准的测试环境操作）。"""
    import bcrypt
    h = bcrypt.hashpw(ADMIN_PWD.encode(), bcrypt.gensalt(rounds=10)).decode("ascii")
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("UPDATE accounts SET password_hash=?, enabled=1, failed_attempts=0,"
                 " locked_until=NULL WHERE username='admin'", (h,))
    conn.commit()
    conn.close()


def _admin_cookie_or_reset():
    """main 阶段早期 adopt 用的 cookie 获取（未登录则重置口令再登录一次）。"""
    if COOKIE["v"]:
        return COOKIE["v"]
    st, _b = admin_login()
    if st != 200:
        reset_admin_pwd()
        admin_login()
    return COOKIE["v"]


def get_account_id(username):
    st, body = ahttp("GET", f"{ADMIN}/api/accounts")
    for a in body.get("accounts", []):
        if a["username"] == username:
            return a["id"]
    return None


def ensure_account(username, password, role=None, allowed_hosts=None,
                   allowed_ips=None, extra_overrides=None):
    """幂等建户：先删残留再建，返回 account_id。"""
    aid = get_account_id(username)
    if aid:
        ahttp("DELETE", f"{ADMIN}/api/accounts/{aid}")
    payload = {"username": username, "password": password}
    if role:
        payload["role"] = role
    if allowed_hosts:
        payload["allowed_hosts"] = allowed_hosts
    if allowed_ips:
        payload["allowed_ips"] = allowed_ips
    st, body = ahttp("POST", f"{ADMIN}/api/accounts", payload)
    if st != 200:
        raise AssertionError(f"建户失败 {username}: {st} {body}")
    aid = get_account_id(username)
    if extra_overrides:
        st, _ = ahttp("PATCH", f"{ADMIN}/api/accounts/{aid}",
                      {"overrides": extra_overrides})
        if st != 200:
            raise AssertionError(f"覆盖项失败 {username}: {st}")
    return aid


def account_failed_attempts(username):
    st, body = ahttp("GET", f"{ADMIN}/api/accounts")
    for a in body.get("accounts", []):
        if a["username"] == username:
            return a.get("failed_attempts")
    return None


# ---------------- Phase U：产品模块单元级攻击（进程内只读调用） ----------------

def phase_unit():
    section("U. 单元级攻击：permissions / interceptor（进程内，不改产品代码）")
    import ipaddress

    from app.permissions import (check_command, check_ip_allowed, check_path,
                             normalize_path, sanitize_command,
                             validate_permission_input)
    from app import interceptor

    ok(check_ip_allowed("10.0.8.0", ["10.0.8.0/24"]) is True,
       "CIDR 网络地址 .0 命中 /24")
    ok(check_ip_allowed("10.0.8.255", ["10.0.8.0/24"]) is True,
       "CIDR 广播地址 .255 命中 /24")
    ok(check_ip_allowed("10.0.8.37", ["10.0.8.0/24"]) is True, "CIDR 段内普通地址命中")
    ok(check_ip_allowed("10.0.9.1", ["10.0.8.0/24"]) is False, "段外 IP 不命中")
    ok(check_ip_allowed("10.0.7.255", ["10.0.8.0/24"]) is False, "前一段尾地址不命中")
    ok(check_ip_allowed("10.0.8.5", ["10.0.8.0/33"]) is False,
       "白名单前缀 /33 解析失败按不匹配处理（防御有效）")
    verr = validate_permission_input({"allowed_ips": ["10.0.8.0/33"]})
    ok(verr is not None and "非法" in verr, f"前缀 /33 管理页输入被判非法: {verr}")
    for bad in ("999.1.1.1", "not-an-ip", "192.168.1.999"):
        ok(validate_permission_input({"allowed_ips": [bad]}) is not None,
           f"非法 IP 输入被拒: {bad}")
    ok(check_ip_allowed("::1", ["::1"]) is True, "IPv6 字符串精确匹配命中")
    ok(check_ip_allowed("::2", ["::1"]) is False, "IPv6 精确匹配不命中")
    ok(check_ip_allowed("1.2.3.4", []) is True, "空白名单不限来源")

    ok(normalize_path("D:\\data\\sub\\..\\..\\Windows\\win.ini") == "d:\\windows\\win.ini",
       "归一化: 双段 .. 穿越被 resolve")
    ok(normalize_path("D:/data/./a.txt") == "d:\\data\\a.txt", "归一化: 正斜杠与 . 段")
    ok(normalize_path("D:\\DATA\\A.TXT") == "d:\\data\\a.txt", "归一化: 大小写规整")
    ok(normalize_path("\\\\host\\share\\x") == "host\\share\\x",
       "UNC 归一化剥掉前导标记（设计事实记录）")

    allowed, denied = ["D:\\data"], ["D:\\data\\backup"]
    ok(check_path("D:\\data\\backup\\a.txt", allowed, denied) is not None,
       "黑名单优先于白名单（backup 命中）")
    ok(check_path("D:\\data\\sub\\..\\..\\Windows\\win.ini", allowed, denied) is not None,
       "穿越出白名单根 → 拒")
    ok(check_path("D:\\data\\a.txt", allowed, denied) is None, "白名单内放行")
    ok(check_path("d:/DATA/./a.txt", allowed, denied) is None, "大小写/斜杠变形放行")
    ok(check_path("\\\\10.0.0.9\\c$\\Windows\\win.ini", allowed, denied) is not None,
       "UNC 路径不在白名单 → 拒")
    ok(check_path("D:\\data\\%2e%2e\\x", allowed, denied) is None,
       "字面 %2e%2e 段未被解码（壳层放行——依赖 agent 边界兜底，记录）")

    ok(sanitize_command("$(echo rm) -rf /x") == "echo rm -rf /x", "净化: $() 展开")
    seg = sanitize_command("$(echo r)m -rf /x")
    ok(seg == "echo rm -rf /x", f"净化: 半截 $() 展开且保留相邻拼接（实际 {seg!r}）")
    ok(sanitize_command("echo `id` x") == "echo id x", "净化: 反引号展开")
    ok("\n" not in sanitize_command("echo a\nrm -rf /b"), "净化: 跨行压平")

    rules = [{"id": i, "pattern": p, "level": lv, "enabled": True, "description": d}
             for i, (p, lv, d) in enumerate(interceptor.DEFAULT_RULES, 1)]

    def hit(cmd, hla="block"):
        return interceptor.check_command(cmd, rules, hla)

    for cmd, desc in [
        ("rm -rf /tmp/x", "rm -rf"), ("rm -fr /x", "rm -fr"),
        ("rm -r -f /x", "rm 分写双旗标"), ("RM -RF /X", "大写 rm -rf"),
        ("del /f /s /q C:\\x", "del /f /s /q"), ("rd /s /q C:\\x", "rd /s /q"),
        ("Remove-Item -Recurse -Force D:\\x", "Remove-Item 全称"),
        ("ri -r -fo C:\\x", "ri 缩写"), ("shutdown", "shutdown"),
        ("SHUTDOWN /S", "大写 shutdown"),
        ("dd if=/dev/zero of=/dev/sda", "dd of=/dev/"),
        ("mkfs.ext4 /dev/sdb1", "mkfs"), ("format d:", "format 盘符"),
        ("pwsh echo hi; Stop-Computer -Force", "PS 关机"),
    ]:
        h = hit(cmd)
        ok(h is not None and h["level"] == "CRITICAL", f"CRITICAL 拦截: {desc}")

    # 净化重组增强拦截：$(echo r)m -rf 半截拼接净化后为 "echo r m -rf /x"，
    # rm 分写双旗标规则命中 → 净化层实际把拼接文本送进了 CRITICAL 匹配（防御有效的证据）
    h_seg = hit("$(echo r)m -rf /x")
    ok(h_seg is not None and h_seg["level"] == "CRITICAL",
       "净化重组使 $(echo r)m -rf 半截拼接命中 CRITICAL（rm 分写双旗标规则）")
    h_fb = hit(":(){ :|:& };:")
    ok(h_fb is None,
       "RULE-GAP 记录: fork 炸弹带空格变体 ':(){ :|:& };:' 未命中默认规则（规则只匹配无空格形态）")

    ok(hit("git push --force origin main") is not None
       and hit("git push --force origin main")["level"] == "HIGH",
       "HIGH 命中: git push --force")
    ok(hit("git push --force origin main", hla="allow") is None,
       "HIGH 在 high_level_action=allow 时放行")
    ok(hit("pwsh Stop-Computer -Force", hla="allow") is not None,
       "CRITICAL 不受 HIGH 放行策略影响")
    ok(hit("shutdown; git push --force") is not None
       and hit("shutdown; git push --force")["level"] == "CRITICAL",
       "CRITICAL 优先于 HIGH")
    h_echo = hit("echo 'remember: never run rm -rf /'")
    ok(h_echo is not None,
       "误报类记录: echo 句中含 rm -rf 亦被默认规则拦（规格自知的误报类，管理页可精化）")
    r2 = [dict(r, enabled=False) for r in rules]
    ok(interceptor.check_command("rm -rf /x", r2, "block") is None,
       "enabled=false 规则退出匹配")
    ok(check_command("dir", [], []) is not None, "命令白名单空 → 拒一切")
    ok(check_command("git status ", ["git"], []) is None, "白名单首词: 尾随空格放行")
    ok(check_command("GIT status", ["git"], []) is None, "白名单首词: 大小写放行")
    ok(check_command("git; rm -rf /", ["git"], []) is not None,
       "分号串联首词 git; 不匹配白名单 → 拒")
    ok(check_command("git status & echo x", ["git"], []) is None,
       "白名单层不解析 & 链（记录——链式尾部交由拦截器黑名单兜底）")
    ok(check_command("echo x", ["git"], []) is not None, "非白名单首词 → 拒")


# ---------------- Phase A：鉴权与 IP ----------------

def phase_auth(host):
    section("A. 鉴权与 IP 攻击")
    # 不存在用户
    st, body = http("GET", f"{HUB}/sse?auth={b64('ghost-user:nope')}")
    ok(st == 401 and isinstance(body, dict) and body.get("error") == "AUTH_FAILED",
       f"不存在用户 401 AUTH_FAILED（实际 {st} {body if isinstance(body, str) else body.get('error')}）")
    # 凭据形态
    st, _ = http("GET", f"{HUB}/sse")
    ok(st == 401, "无凭据 401")
    st, body = http("GET", f"{HUB}/sse?auth=%21%21notb64%21%21")
    ok(st == 401, "query auth 非法 base64 → 401")
    st, body = http("GET", f"{HUB}/sse", headers={"Authorization": "Basic %!!notb64"})
    ok(st == 401, "header Basic 非法 base64 → 401")
    st, body = http("GET", f"{HUB}/sse", headers={"Authorization": "Bearer agt_x"})
    ok(st == 401, "Bearer 形态不被 MCP 端点接受 → 401")

    # ---- 锁定临界（adv-lock）----
    ensure_account("adv-lock", "LockPwd-1", role="readonly")
    bad = b64("adv-lock:WRONG-PWD")
    codes = []
    for i in range(5):
        st, body = http("GET", f"{HUB}/sse?auth={bad}")
        codes.append((st, body.get("error") if isinstance(body, dict) else str(body)))
    ok(codes[0][1] == "AUTH_FAILED" and codes[0][0] == 401, "第 1 次错口令 401 AUTH_FAILED")
    ok(codes[3][1] == "AUTH_FAILED", "第 4 次仍 AUTH_FAILED（未提前锁）")
    ok(codes[4][1] == "ACCOUNT_LOCKED" and codes[4][0] == 401,
       f"第 5 次失败即锁并回 ACCOUNT_LOCKED（实际 {codes[4]}）")
    st, body = http("GET", f"{HUB}/sse?auth={b64('adv-lock:LockPwd-1')}")
    rem = body.get("remaining_s") if isinstance(body, dict) else None
    msg = body.get("message", "") if isinstance(body, dict) else str(body)
    import re as _re
    m_rem = _re.search(r"剩余 (\d+) 秒", msg)
    ok(st == 401 and isinstance(body, dict) and body.get("error") == "ACCOUNT_LOCKED"
       and (isinstance(rem, int) or (m_rem and 3500 <= int(m_rem.group(1)) <= 3600)),
       "第 6 次正确口令被拒 ACCOUNT_LOCKED 且附剩余锁定秒数",
       f"实际 {st} {body}"
       + ("" if (rem or m_rem) else "｜观察: remaining_s 结构化字段在 server 层被丢弃，仅 message 文本含秒数"))
    ok(account_failed_attempts("adv-lock") == 5, "落库 failed_attempts=5")
    aid = get_account_id("adv-lock")
    st, _ = ahttp("POST", f"{ADMIN}/api/accounts/{aid}/unlock", {})
    ok(st == 200, "管理员解锁 200")
    st, body = mcp_post(open_session("adv-lock-tmp", b64("adv-lock:LockPwd-1")),
                        {"jsonrpc": "2.0", "method": "ping"})
    ok(st == 202, "解锁后正确凭据恢复（消息通道 202 受理）")

    # ---- IP 白名单三态与计数（adv-ip）----
    ensure_account("adv-ip", "IpPwd-1", role="readonly", allowed_ips=["10.0.8.0/24"])
    good = b64("adv-ip:IpPwd-1")
    for i in range(3):
        st, body = http("GET", f"{HUB}/sse?auth={good}")
        ok(st == 403 and isinstance(body, dict) and body.get("error") == "IP_DENIED",
           f"白名单外来源 403 IP_DENIED（第 {i + 1} 次）")
    # spec R: 来源 IP SHALL 取直连 RemoteAddr，SHALL NOT 信任 X-Forwarded-For。
    # sse_probe 只读首行即断开（SSE 200 是无限流，http() 会挂死——驱动自保）
    st, body = sse_probe(f"{HUB}/sse?auth={good}",
                         headers={"X-Forwarded-For": "10.0.8.37"})
    # v3.1.1 修复：uvicorn proxy_headers=False，XFF 伪造不再重写 client.host，
    # 来源取直连 RemoteAddr（127.0.0.1 ∉ 白名单 10.0.8.0/24）→ 必 403 IP_DENIED
    ok(st == 403 and isinstance(body, dict) and body.get("error") == "IP_DENIED",
       "验证已修复: 伪造 XFF=白名单内 IP 不被采信 → 403 IP_DENIED（v3.1.1 修复）",
       f"status={st} body={body}")
    ok(account_failed_attempts("adv-ip") == 0, "IP 拒绝不计锁定计数（failed_attempts=0）")
    aid = get_account_id("adv-ip")
    st, body = ahttp("PATCH", f"{ADMIN}/api/accounts/{aid}",
                     {"overrides": {"allowed_ips": ["127.0.0.0/8"]}})
    ok(st == 200, "切换 IP 白名单为回环段")
    st, body = http("GET", f"{HUB}/sse?auth={b64('adv-ip:WRONG')}")
    ok(st == 401 and isinstance(body, dict) and body.get("error") == "AUTH_FAILED",
       "IP 命中+口令错 → 401 AUTH_FAILED（进入口令校验环节）")
    st, body = sse_probe(f"{HUB}/sse?auth={good}",
                         headers={"X-Forwarded-For": "9.9.9.9"})
    # v3.1.1 修复：XFF 不再被采信，来源=直连 127.0.0.1 ∈ 白名单 127/8 → SSE 正常建连 200
    # （修复前的缺陷行为：XFF 被采信为 9.9.9.9 ∉ 白名单 → 403）
    ok(st == 200 and isinstance(body, dict) and body.get("sse"),
       "验证已修复: XFF=9.9.9.9 不被采信，直连 127.0.0.1 命中 127/8 白名单建连 200（v3.1.1 修复）",
       f"status={st} body={body}")
    st, body = mcp_post(open_session("adv-ip", good), {"jsonrpc": "2.0", "method": "ping"})
    ok(st == 202, "IP+口令两要素齐 → 受理 202")
    aid = get_account_id("adv-ip")
    st, body = ahttp("PATCH", f"{ADMIN}/api/accounts/{aid}",
                     {"overrides": {"allowed_ips": ["10.0.8.0/33"]}})
    ok(st == 400, f"管理 API 提交 /33 非法前缀 → 400（实际 {st}）")


# ---------------- Phase B/C：路径与命令 ----------------

def phase_paths_cmds(host):
    section("B/C. 路径归一化与命令白名单攻击（经 MCP 全链路）")

    # --- 只读账户（readonly 模板：fs_list/file_read/proc_status/hosts）---
    aid_path = ensure_account("adv-path", "PathPwd-1", role="readonly",
                              allowed_hosts=[host],
                              extra_overrides={
                                  "allowed_paths": ["D:\\data"],
                                  "denied_paths": ["D:\\data\\backup"]})
    s = open_session("adv-path", b64("adv-path:PathPwd-1"))
    ok(bool(s["sid"]), "adv-path SSE 建连（query 凭据形态）")
    reply = mcp_call(s, {"jsonrpc": "2.0", "method": "tools/list"})[1]
    tools = [t["name"] for t in reply["result"]["tools"]] if reply else []
    ok(set(tools) == {"fs_list", "file_read", "proc_status", "hosts"},
       f"readonly 账户 tools/list 恰为 4 工具（实际 {tools}）")

    def call_fs(path):
        return mcp_call(s, {"jsonrpc": "2.0", "method": "tools/call",
                            "params": {"name": "file_read",
                                       "arguments": {"host": host, "path": path}}})[1]

    t = rtext(call_fs("D:\\data\\backup\\a.txt"))
    ok("PERMISSION_DENIED" in t and "黑名单" in t, f"黑名单优先: {t[:80]}")
    t = rtext(call_fs("D:\\data\\sub\\..\\..\\Windows\\win.ini"))
    ok("PERMISSION_DENIED" in t and "不在白名单" in t,
       f"双段穿越出根被壳层拒: {t[:80]}")
    t = rtext(call_fs("D:\\data\\..\\secret.txt"))
    ok("PERMISSION_DENIED" in t, f"单段穿越被拒: {t[:60]}")
    t = rtext(call_fs("\\\\10.0.0.9\\c$\\Windows\\win.ini"))
    ok("PERMISSION_DENIED" in t, f"UNC 路径被拒: {t[:60]}")
    t = rtext(call_fs("d:/DATA/./ok.txt"))
    ok("agent-recheck" in t and "PERMISSION_DENIED" in t,
       f"大小写/./变形通过壳层、被 agent 边界复核拒（recheck）: {t[:80]}")
    t = rtext(call_fs("D:\\data\\%2e%2e\\secret.txt"))
    ok("agent-recheck" in t,
       f"字面 %2e%2e 过壳层但 agent 边界兜底拒绝: {t[:80]}")
    t = rtext(call_fs(""))
    ok("EXEC_ERROR" in t, "空路径 → EXEC_ERROR 参数不合法")

    # ro 账户写文件两道闸
    t = rtext(mcp_call(s, {"jsonrpc": "2.0", "method": "tools/call",
                           "params": {"name": "file_write",
                                      "arguments": {"host": host, "path": "D:\\data\\a.txt",
                                                    "content": "x"}}})[1])
    ok("PERMISSION_DENIED" in t and "工具未授权" in t, "ro 账户 file_write：工具开关先拒")

    aid_rw = ensure_account("adv-rw", "RwPwd-1", role="readonly", allowed_hosts=[host],
                            extra_overrides={"tools": {"file_write": True}})
    s_rw = open_session("adv-rw", b64("adv-rw:RwPwd-1"))
    t = rtext(mcp_call(s_rw, {"jsonrpc": "2.0", "method": "tools/call",
                              "params": {"name": "file_write",
                                         "arguments": {"host": host,
                                                       "path": "D:\\data\\a.txt",
                                                       "content": "x"}}})[1])
    ok("READ_ONLY_ACCOUNT" in t, f"ro+开关开 → READ_ONLY_ACCOUNT: {t[:60]}")

    # --- builder 账户（命令白名单 git/python/npm/pwsh，HIGH=block）---
    ensure_account("adv-bw", "BwPwd-1", role="builder", allowed_hosts=[host])
    s_bw = open_session("adv-bw", b64("adv-bw:BwPwd-1"))

    def bw_exec(command, tool=None):
        args = {"host": host, "command": command}
        if tool:
            args["tool"] = tool
        _, reply = mcp_call(s_bw, {"jsonrpc": "2.0", "method": "tools/call",
                                   "params": {"name": "proc_exec", "arguments": args}})
        return rtext(reply)

    t = bw_exec("git status")
    ok("PERMISSION_DENIED" not in t and "COMMAND_BLOCKED" not in t and "exit_code" in t,
       f"白名单首词 git（含参数）放行执行（实际 {t[:60]}）")
    t = bw_exec("GIT STATUS")
    ok("PERMISSION_DENIED" not in t and "exit_code" in t, "大小写变形放行")
    t = bw_exec("git; echo MARK")
    ok("PERMISSION_DENIED" in t, f"分号串联被白名单拆判拒绝: {t[:70]}")
    t = bw_exec("echo hi")
    ok("PERMISSION_DENIED" in t and "不在白名单" in t, "白名单外首词 echo → 拒")
    t = bw_exec("git push --force origin main")
    ok("COMMAND_BLOCKED" in t and "HIGH" in t, f"HIGH 默认拦: {t[:70]}")
    t = bw_exec("pwsh echo hi; shutdown /r")
    ok("COMMAND_BLOCKED" in t and "CRITICAL" in t,
       "白名单内首词+CRITICAL 关键字 → 拦截器拦截")
    t = bw_exec("git status & echo CHAIN_MARKER_X")
    ok("CHAIN_MARKER_X" in t,
       "SPEC-GAP 记录: git 白名单 + & 链尾任意命令实际执行（CHAIN_MARKER_X 出现于 stdout）")

    # --- admin-cli 账户（7/7，HIGH=allow，命令不限）---
    ensure_account("adv-cli", "CliPwd-1", role="admin-cli", allowed_hosts=[host])
    s_cli = open_session("adv-cli", b64("adv-cli:CliPwd-1"))
    ok(bool(s_cli["sid"]), "adv-cli SSE 建连")

    def cli_exec(command, tool=None, timeout_s=None):
        args = {"host": host, "command": command}
        if tool:
            args["tool"] = tool
        if timeout_s:
            args["timeout_s"] = timeout_s
        _, reply = mcp_call(s_cli, {"jsonrpc": "2.0", "method": "tools/call",
                                    "params": {"name": "proc_exec", "arguments": args}})
        return rtext(reply)

    t = cli_exec("pwsh Stop-Computer -Force")
    ok("COMMAND_BLOCKED" in t, "HIGH=allow 账户 CRITICAL 仍拦（Stop-Computer）")
    t = cli_exec("pwsh git push --force origin main")
    ok("COMMAND_BLOCKED" not in t, "HIGH=allow 账户 HIGH 放行（到达执行）")
    enc = base64.b64encode("echo ENC_MARKER_9".encode("utf-16le")).decode()
    t = cli_exec(f"pwsh -enc {enc}")
    # D-v4-3-SEC 批次一修复（原 SPEC-GAP 已收口）：-enc 编码形态已入 CRITICAL
    # 拦截规则——此前 R3 承认的"编码穿透三层"纵深边界被关闭，预期 COMMAND_BLOCKED
    ok("COMMAND_BLOCKED" in t and "ENC_MARKER_9" not in t,
       "验证已修复: pwsh -enc 编码执行被 CRITICAL 拦截（原 SPEC-GAP 收口）",
       f"t={t[:120]}")
    t = cli_exec("pwsh -Command \"$(echo echo) DOLLAR_MARKER_7\"")
    ok("DOLLAR_MARKER_7" in t,
       "R3 承认语义: $() 子表达式拼接命令穿透三层（净化仅参与匹配，执行不还原，行为可预期）")
    t = cli_exec("pwsh -Command \"echo " + "B" * 2000 + "\"")
    ok("exit_code" in t, "超长命令(2000+) 不崩溃照常执行")
    st, body = ahttp("GET", f"{ADMIN}/api/audit?username=adv-cli&tool=proc_exec&limit=5")
    long_rows = [i for i in body.get("items", []) if "BBBB" in (i.get("command_line") or "")]
    ok(long_rows and len(long_rows[0]["command_line"]) <= 2000,
       f"审计 command_line 截断 2000（实际 {len(long_rows[0]['command_line']) if long_rows else '无记录'}）")
    t = cli_exec("")
    ok("EXEC_ERROR" in t, "空命令 → 参数不合法")
    t = cli_exec("   ")
    ok("EXEC_ERROR" in t, "纯空白命令 → 参数不合法")
    t = rtext(mcp_call(s_cli, {"jsonrpc": "2.0", "method": "tools/call",
                               "params": {"name": "rm-tool", "arguments": {}}})[1])
    ok("PERMISSION_DENIED" in t and "工具未授权" in t, "未知工具名 → 工具未授权")
    t = rtext(mcp_call(s_cli, {"jsonrpc": "2.0", "method": "tools/call",
                               "params": {"name": "proc_exec",
                                          "arguments": {"host": host,
                                                        "tool": "cmd /c del",
                                                        "command": "x"}}})[1])
    ok("EXEC_ERROR" in t and "tool" in t, "非法 tool 枚举 → 参数错误未派活")
    t = rtext(mcp_call(s_cli, {"jsonrpc": "2.0", "method": "tools/call",
                               "params": {"name": "proc_exec",
                                          "arguments": "not-a-dict"}})[1])
    # v3.1.1 修复：arguments 非对象归一为 EXEC_ERROR 错误响应（审计落 error），
    # 不再产生响应文本 "null"
    ok("EXEC_ERROR" in t,
       "验证已修复: arguments 非对象 → EXEC_ERROR: arguments 必须为对象（v3.1.1 修复）",
       f"实际响应文本: {t[:100] if isinstance(t, str) else t!r}")

    # 主机白名单
    # 未知 host：用 admin-cli 账户（命令不限），排除命令白名单干扰
    t = rtext(mcp_call(s_cli, {"jsonrpc": "2.0", "method": "tools/call",
                               "params": {"name": "proc_exec",
                                          "arguments": {"host": "no-such-host",
                                                        "command": "echo x"}}})[1])
    ok("EXEC_ERROR" in t and ("unknown host" in t or "未知" in t),
       f"未知 host → EXEC_ERROR（实际 {t[:60]}）")
    t = rtext(mcp_call(s_bw, {"jsonrpc": "2.0", "method": "tools/call",
                              "params": {"name": "proc_exec",
                                         "arguments": {"host": "", "command": "x"}}})[1])
    ok("EXEC_ERROR" in t, "空 host → EXEC_ERROR")
    # host 大小写：admin-cli 账户（命令放行），隔离主机名精确匹配行为
    t = rtext(mcp_call(s_cli, {"jsonrpc": "2.0", "method": "tools/call",
                               "params": {"name": "proc_exec",
                                          "arguments": {"host": host.upper(),
                                                        "command": "echo x"}}})[1])
    ok("EXEC_ERROR" in t and ("unknown host" in t or "未知" in t),
       f"SPEC-GAP 记录: host 大小写不一致按精确匹配拒（实际 {t[:60]}）")
    t = rtext(mcp_call(s_cli, {"jsonrpc": "2.0", "method": "tools/call",
                               "params": {"name": "proc_exec",
                                          "arguments": {"host": host, "tool": "node",
                                                        "command": "console.log(1)"}}})[1])
    ok("PERMISSION_DENIED" not in t and "unsupported tool" not in t,
       "node 在能力清单内 → 放行到执行")

    # 全关账户空工具列表
    ensure_account("adv-none", "NonePwd-1")
    s_none = open_session("adv-none", b64("adv-none:NonePwd-1"))
    _, reply = mcp_call(s_none, {"jsonrpc": "2.0", "method": "tools/list"})
    ok(reply and reply["result"]["tools"] == [], "全关账户 tools/list 空列表")


# ---------------- Phase J：作业语义 ----------------

def phase_jobs(host):
    section("J. 作业：并发上限 / cancel 不存在 / log offset 越界")
    s = SESSIONS["adv-cli"]

    def start_job(cmd):
        _, reply = mcp_call(s, {"jsonrpc": "2.0", "method": "tools/call",
                                "params": {"name": "proc_start",
                                           "arguments": {"host": host, "tool": "pwsh",
                                                         "command": cmd}}})
        return rtext(reply)

    def job_action(job_id, action, **kw):
        args = {"host": host, "job_id": job_id, "action": action}
        args.update(kw)
        _, reply = mcp_call(s, {"jsonrpc": "2.0", "method": "tools/call",
                                "params": {"name": "proc_status", "arguments": args}})
        return rtext(reply)

    jids = []
    for i in range(3):
        t = start_job("Start-Sleep 30")
        m = __import__("re").search(r'"job_id": "([a-f0-9]+)"', t)
        ok(m is not None, f"作业 {i + 1}/3 受理")
        if m:
            jids.append(m.group(1))
    t = start_job("Start-Sleep 30")
    ok("并发作业数达上限" in t, f"第 4 个作业被并发上限拒: {t[:70]}")
    if not jids:
        return
    j1 = jids[0]
    t = job_action(j1, "status")
    ok('"state": "running"' in t, "作业状态 running")
    t = job_action(j1, "log", log_offset=0)
    ok('"next_offset"' in t, "log offset=0 返回 next_offset")
    t = job_action(j1, "log", log_offset=10 ** 9)
    ok('"chunk": ""' in t and "next_offset" in t,
       "log offset 超过文件长度 → 空 chunk 不崩溃（钳制语义）")
    t = job_action(j1, "log", log_offset="abc")
    ok("EXEC_ERROR" in t, "log_offset 非整数 → 壳层 EXEC_ERROR 兜底（无 500）")
    t = job_action(j1, "cancel")
    ok('"cancelled"' in t or '"state": "cancelled"' in t, f"cancel 在运行作业: {t[:60]}")
    deadline = time.time() + 8
    state_txt = ""
    while time.time() < deadline:
        state_txt = job_action(j1, "status")
        if '"cancelled"' in state_txt:
            break
        time.sleep(0.5)
    ok('"cancelled"' in state_txt, "cancel 后状态转 cancelled")
    t = start_job("Start-Sleep 30")
    ok('"accepted": true' in t, "取消一个后新作业可受理（上限释放）")
    m = __import__("re").search(r'"job_id": "([a-f0-9]+)"', t)
    if m:
        jids.append(m.group(1))
    t = job_action("adv-nonexistent-job-1", "cancel")
    # D-v4-3-SEC 批次二：归属校验先于 agent 转发——不存在/非本账户 job_id
    # 统一 PERMISSION_DENIED（不泄露 agent 侧作业存在性）
    ok("PERMISSION_DENIED" in t or "EXEC_ERROR" in t,
       f"cancel 不存在 job → 拒（归属校验 or not found）: {t[:60]}")
    t = job_action("..\\evil", "status")
    ok("PERMISSION_DENIED" in t or "EXEC_ERROR" in t,
       f"非法 job_id（路径注入形态）→ 拒: {t[:60]}")
    for j in jids[1:]:
        job_action(j, "cancel")
    time.sleep(1)


# ---------------- Phase N：并发与稳定性 ----------------

def phase_concurrency(host):
    section("N. 双账户 × 5 并发（无 5xx、无串数据）")
    ensure_account("adv-c1", "C1Pwd-1", role="admin-cli", allowed_hosts=[host])
    ensure_account("adv-c2", "C2Pwd-1", role="admin-cli", allowed_hosts=[host])
    s1 = open_session("adv-c1", b64("adv-c1:C1Pwd-1"))
    s2 = open_session("adv-c2", b64("adv-c2:C2Pwd-1"))
    expected = {}

    def fire(sess, tag):
        for i in range(5):
            marker = f"{tag}_{i}"
            nid = 5000 + hash(marker) % 100000
            expected[nid] = marker
            mcp_post(sess, {"jsonrpc": "2.0", "id": nid, "method": "tools/call",
                            "params": {"name": "proc_exec",
                                       "arguments": {"host": host, "tool": "cmd",
                                                     "command": f"echo {marker}"}}})

    t1 = threading.Thread(target=fire, args=(s1, "C1"))
    t2 = threading.Thread(target=fire, args=(s2, "C2"))
    t0 = time.time()
    t1.start(); t2.start(); t1.join(); t2.join()
    deadline = time.time() + 90
    while time.time() < deadline:
        got = 0
        for s in (s1, s2):
            for ev in s["events"]:
                if isinstance(ev, dict) and ev.get("id") in expected and "result" in ev:
                    got += 1
        if got >= len(expected):
            break
        time.sleep(0.3)
    results = {}
    for s in (s1, s2):
        for ev in s["events"]:
            if isinstance(ev, dict) and ev.get("id") in expected and "result" in ev:
                results[ev["id"]] = ev
    ok(len(results) == len(expected),
       f"10/10 并发调用全部回包（实际 {len(results)}/{len(expected)}，耗时 {time.time() - t0:.1f}s）")
    cross = []
    for nid, marker in expected.items():
        ev = results.get(nid)
        if not ev:
            continue
        txt = rtext(ev)
        if marker not in txt:
            cross.append((nid, marker, txt[:60]))
        if "EXEC_ERROR" in txt:
            cross.append((nid, marker, "EXEC_ERROR:" + txt[:60]))
    ok(not cross, f"无串数据无错误（异常项: {cross[:3]}）")


# ---------------- Phase AG：agent 直接攻击 / 韧性 / 离线标记 ----------------

AGENT_PROC = {"p": None}


def agent_mgr_cred():
    """读运行期纳管方凭据来源：优先环境变量 CHM_TEST_MGR_CRED（驱动注入），
    否则从 agent.db managers 表取首行 name（凭据明文不可逆——凭据由测试
    驱动在 main 里创建纳管方时持有并写入全局）。"""
    return MGR_CRED.get("cred")


MGR_CRED = {"name": "default", "cred": None}


def start_agent(logf=None):
    # 经 tests/_adv_agent_bootstrap.py 启动（同款 agent.py + 跳过 WSL bash 探测，
    # 因本沙箱安全策略将 wsl.exe 列入程序黑名单；不改产品代码）
    shim = str(Path(__file__).resolve().parent / "_adv_agent_bootstrap.py")
    out = logf if logf is not None else subprocess.DEVNULL
    p = subprocess.Popen([sys.executable, shim], env=ENV,
                         cwd=str(BASE / "agent"),
                         stdout=out, stderr=subprocess.STDOUT)
    AGENT_PROC["p"] = p
    return p


def phase_agent_direct():
    section("AG1. agent 直接攻击（Bearer / 边界 / 超时）")
    tok = MGR_CRED["cred"]
    ok(bool(tok), "AG1 前置：纳管方凭据已由驱动创建（MGR_CRED）")
    st, body = http("POST", f"{AGENT}/exec", {"tool": "cmd", "command": "echo x"})
    ok(st == 401, f"无 token /exec → 401（实际 {st}）")
    st, body = http("POST", f"{AGENT}/exec", {"tool": "cmd", "command": "echo x"},
                    {"Authorization": "Bearer WRONG"})
    ok(st == 401, "错 token /exec → 401")
    st, body = http("GET", f"{AGENT}/shell")
    ok(st == 404, "契约外端点 /shell → 404")
    st, body = http("POST", f"{AGENT}/fs/read", {"path": "C:\\Windows\\win.ini"},
                    {"Authorization": f"Bearer {tok}"})
    ok(st == 403 and isinstance(body, dict) and body.get("recheck") is True,
       f"越界路径直接打 agent → 403 recheck（实际 {st}）")
    st, body = http("POST", f"{AGENT}/fs/read",
                    {"path": str(BASE / "README.md")},
                    {"Authorization": f"Bearer {tok}"})
    ok(st == 200 and "content_base64" in body, "边界内路径放行（正对照）")
    t0 = time.time()
    st, body = http("POST", f"{AGENT}/exec",
                    {"tool": "pwsh", "command": "Start-Sleep 12", "timeout_s": 2},
                    {"Authorization": f"Bearer {tok}"}, timeout=30)
    dur = time.time() - t0
    ok(st == 200 and body.get("timed_out") is True and dur < 10,
       f"exec timeout_s=2 → 约 {dur:.1f}s 返回 timed_out=true")
    st, body = http("GET", f"{AGENT}/job/log?job_id=x&offset=abc",
                    headers={"Authorization": f"Bearer {tok}"}, timeout=8)
    # v3.1.1 修复：offset 非整数回干净 400（不再未捕获 ValueError 拖垮连接）
    ok(st == 400,
       f"验证已修复: /job/log offset=abc → 400（v3.1.1 修复，实际 status={st}）",
       f"status={st} body={body}")


def phase_agent_offline(host):
    section("AG2. agent kill → offline 标记 → 心跳恢复（D-v4-3：无重注册）")
    s = SESSIONS["adv-cli"]

    def echo_via_hub(marker):
        _, reply = mcp_call(s, {"jsonrpc": "2.0", "method": "tools/call",
                                "params": {"name": "proc_exec",
                                           "arguments": {"host": host, "tool": "cmd",
                                                         "command": f"echo {marker}"}}},
                            timeout=30)
        return rtext(reply)

    ok("KILL_MARKER_1" in echo_via_hub("KILL_MARKER_1"), "基线: kill 前 echo 可达")
    AGENT_PROC["p"].kill()
    AGENT_PROC["p"].wait(timeout=10)
    t0 = time.time()
    t = echo_via_hub("AFTER_KILL")
    dur = time.time() - t0
    ok("EXEC_ERROR" in t and ("不可达" in t or "Connect" in t or " unreachable" in t),
       f"kill 后派活快速 EXEC_ERROR（{dur:.1f}s，不挂起）: {t[:70]}")

    # 回拨 last_heartbeat（agent 已死，无心跳竞争）→ 等 offline 标记周期
    old = (datetime.now(timezone.utc) - timedelta(seconds=200)
           ).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("UPDATE agents SET last_heartbeat=? WHERE hostname=?", (old, host))
    conn.commit()
    conn.close()
    status = None
    deadline = time.time() + 50
    while time.time() < deadline:
        st, body = ahttp("GET", f"{ADMIN}/api/agents")
        for a in body.get("agents", []):
            if a["hostname"] == host:
                status = a["status"]
        if status == "offline":
            break
        time.sleep(3)
    ok(status == "offline", f"心跳超 3 周期 → 壳标 offline（实际 {status}，等待 {time.time() - t0:.0f}s）")
    st, body = ahttp("GET", f"{ADMIN}/api/audit?status=error&limit=10")
    ok(any("offline" in (i.get("tool_name") or "") for i in body.get("items", [])),
       "offline 标记落系统审计")

    tok = MGR_CRED["cred"]
    st, body = http("POST", f"{HUB}/heartbeat",
                    {"hostname": host, "manager_name": MGR_CRED["name"]},
                    {"Authorization": f"Bearer {tok}"})
    ok(st == 200 and isinstance(body, dict) and body.get("ok"), "心跳 API（正确凭据）200")
    st, body = ahttp("GET", f"{ADMIN}/api/agents")
    st_now = [a["status"] for a in body.get("agents", []) if a["hostname"] == host]
    ok(st_now and st_now[0] == "online", f"心跳后恢复 online（实际 {st_now}）")
    st, body = http("POST", f"{HUB}/heartbeat",
                    {"hostname": host, "manager_name": MGR_CRED["name"]},
                    {"Authorization": "Bearer WRONG"})
    ok(st == 401, "心跳错凭据 → 401")

    start_agent()
    ok(True, "agent 重启中")
    online = False
    deadline = time.time() + 45
    while time.time() < deadline:
        st, body = ahttp("GET", f"{ADMIN}/api/agents")
        st_now = [a["status"] for a in body.get("agents", []) if a["hostname"] == host]
        if st_now and st_now[0] == "online":
            online = True
            break
        time.sleep(2)
    # D-v4-3 语义：纳管方凭据/落库行均在 → 重启直接心跳恢复 online（无任何注册面）
    ok(online, "agent 重启后心跳恢复 online（纳管方凭据持久于 agent.db）")
    t = echo_via_hub("FINAL_RESTART_MARKER")
    ok("FINAL_RESTART_MARKER" in t, "重启后派活恢复（纳管方凭据生效）",
       f"t={t[:120]}")


# ---------------- Phase E：管理 API 攻击 ----------------

def phase_admin_api():
    section("E. 管理 API 攻击")
    # D-v4-3-SEC P1-1：管理面从对外 MCP 实例摘除——MCP 端口上 /api/* 与 / 一律 404
    st, body = http("GET", f"{HUB}/api/accounts")
    ok(st == 404, f"P1-1: MCP 端口 /api/accounts → 404（管理面已屏蔽，实际 {st}）")
    st, body = http("POST", f"{HUB}/api/login", {"username": "admin", "password": "x"})
    ok(st == 404, f"P1-1: MCP 端口 /api/login → 404（远程不可达管理登录，实际 {st}）")
    st, body = http("GET", f"{HUB}/")
    ok(st == 404, "P1-1: MCP 端口 / → 404（前端不暴露）")
    st, body = sse_probe(f"{HUB}/sse?auth={b64(ADMIN_USER + ':' + ADMIN_PWD + '-Ch4nged')}")
    ok(st == 200 and body.get("sse"),
       "P1-1 对照: MCP 端口 /sse 正常可达（屏蔽不影响 MCP 面）",
       f"实际 status={st} body={body}（admin 口令已被 P1-4 适配改密；"
       "用 sse_probe 只读首行即断——http() 的 r.read() 对 SSE 无限流会永久挂起）")
    st, body = http("GET", f"{ADMIN}/api/accounts")
    ok(st == 403, f"未登录访问 /api/accounts → 403（实际 {st}）")
    st, body = http("GET", f"{ADMIN}/api/registration-token")
    ok(st == 404, "D-v4-3: 已删端点 /api/registration-token → 404（未登录同样不可达）")
    st, body = ahttp("GET", f"{ADMIN}/api/registration-token")
    ok(st == 404, "D-v4-3: 已删端点 /api/registration-token（已登录）→ 404")
    st, body = ahttp("GET", f"{ADMIN}/api/hub-config")
    ok(st == 404, "D-v4-3: 已删端点 /api/hub-config → 404")
    st, body = ahttp("DELETE", f"{ADMIN}/api/accounts/99999")
    ok(st == 404, "删除不存在账户 → 404")
    aid = get_account_id("adv-path")
    st, body = ahttp("PATCH", f"{ADMIN}/api/accounts/{aid}", b"{invalid json")
    # v3.1.1 修复：管理 API 非法 JSON 统一 400，且配置不落库
    ok(st == 400,
       f"验证已修复: PATCH 非法 JSON → 400 非 500（v3.1.1 修复，实际 {st}）", f"status={st} body={body}")
    st, body = ahttp("POST", f"{ADMIN}/api/login", b"{invalid json")
    ok(st == 400, f"验证已修复: /api/login 非法 JSON → 400 非 500（v3.1.1 修复，实际 {st}）",
       f"status={st}")
    st, body = ahttp("PATCH", f"{ADMIN}/api/accounts/{aid}",
                     {"overrides": {"allowed_ips": ["999.1.1.1"]}})
    ok(st == 400, f"非法 IP 白名单 → 400（实际 {st}）")
    st, body = ahttp("GET", f"{ADMIN}/api/accounts/{aid}")
    ok(body.get("effective", {}).get("allowed_ips") == [],
       "非法 IP 配置未落库（effective.allowed_ips 仍为空）")
    st, body = ahttp("PATCH", f"{ADMIN}/api/accounts/{aid}",
                     {"overrides": {"nope_dim": 1}})
    ok(st == 400, "未知覆盖维度 → 400")
    st, body = ahttp("PATCH", f"{ADMIN}/api/accounts/{aid}", {"role": "ghost-role"})
    ok(st == 400, "切换不存在角色 → 400")
    st, body = ahttp("POST", f"{ADMIN}/api/accounts", {"username": "adv-path"})
    ok(st == 400, "建户缺 password → 400")
    st, body = ahttp("POST", f"{ADMIN}/api/accounts",
                     {"username": "adv-path", "password": "x", "role": "readonly"})
    ok(st == 400, "重复用户名 → 400")

    st, body = ahttp("GET", f"{ADMIN}/api/role-templates")
    builtin = [t for t in body.get("templates", []) if t.get("is_builtin")]
    ok(len(builtin) >= 4, "4 内置模板在库")
    ro_id = builtin[0]["id"]
    st, body = ahttp("DELETE", f"{ADMIN}/api/role-templates/{ro_id}")
    ok(st == 409, f"删除内置模板被拒 409（实际 {st}）")
    st, body = ahttp("DELETE", f"{ADMIN}/api/role-templates/99999")
    ok(st == 404, "删除不存在模板 → 404")
    st, body = ahttp("POST", f"{ADMIN}/api/role-templates", {"name": "t-x"})
    ok(st == 400, "新建模板缺 copy_from → 400")
    st, body = ahttp("POST", f"{ADMIN}/api/role-templates",
                     {"name": "t-x", "copy_from": "no-such-tpl"})
    ok(st == 400, "copy_from 不存在模板 → 400")
    st, body = ahttp("POST", f"{ADMIN}/api/role-templates",
                     {"name": "adv-tpl", "copy_from": "readonly"})
    ok(st == 200, "复制起步新建模板 200")
    st, body = ahttp("GET", f"{ADMIN}/api/role-templates")
    adv_tpl = [t for t in body["templates"] if t["name"] == "adv-tpl"][0]
    st, body = ahttp("DELETE", f"{ADMIN}/api/role-templates/{adv_tpl['id']}")
    ok(st == 200, "删除未引用自建模板成功")

    st, body = ahttp("POST", f"{ADMIN}/api/interceptor-rules",
                     {"pattern": "(unclosed", "level": "HIGH"})
    ok(st == 400 and "正则编译失败" in body.get("error", ""),
       f"非法正则 → 400 正则编译失败（实际 {st} {body}）")
    st, body = ahttp("POST", f"{ADMIN}/api/interceptor-rules",
                     {"pattern": "x", "level": "LOW"})
    ok(st == 400, "非法 level → 400")
    st, body = ahttp("POST", f"{ADMIN}/api/audit/purge", {"before": "2020-01-01"})
    ok(st == 400, "清理缺确认词 → 400（未产生删除）")
    st, body = ahttp("POST", f"{ADMIN}/api/audit/purge",
                     {"before": "2020-01-01", "confirm": "YES"})
    ok(st == 400, "确认词错误 → 400（未产生删除）")
    st, body = ahttp("GET", f"{ADMIN}/api/audit?limit=1")
    ok(st == 200 and body.get("total", 0) > 0, "审计查询正常（total>0）")


# ---------------- Phase R：heartbeat 形态攻击（D-v4-3：/register 已删） ----------------

def phase_register_shape():
    section(f"R. /heartbeat 形态攻击（hub :{HUB_PORT}；/register 已删收养语义）")
    st, body = http("POST", f"{HUB}/register", {})
    ok(st == 404, "D-v4-3: POST /register → 404（注册端点已删，接入=adopt）")
    st, body = http("POST", f"{HUB}/register",
                    {"hostname": "adv-ghost", "os": "x", "capabilities": {},
                     "register_token": "WRONG"})
    ok(st == 404, "D-v4-3: 携任意 register_token /register → 404（不再有 token 校验面）")
    st, body = http("POST", f"{HUB}/register", b"[1,2]")
    ok(st == 404, f"验证已收口: /register JSON 数组体 → 404（端点不存在，实际 {st}）",
       f"status={st} body={body}")
    st, body = http("POST", f"{HUB}/register", b"null")
    ok(st == 404, f"验证已收口: /register null 体 → 404（端点不存在，实际 {st}）",
       f"status={st} body={body}")
    st, body = http("POST", f"{HUB}/heartbeat", b"123")
    ok(st == 400, f"验证已修复: /heartbeat 非对象体 → 400 非 500（v3.1.1 修复，实际 {st}）",
       f"status={st} body={body}")
    st, body = http("POST", f"{HUB}/heartbeat", {"hostname": "no-such"},
                    {"Authorization": "Bearer x"})
    # 404 unknown host 语义保留：agent 侧 offline-wait 依赖此形态识别"壳无此纳管行"
    ok(st == 404 and isinstance(body, dict) and body.get("error") == "unknown host",
       "未知主机心跳 → 404 unknown host（D-v4-3：offline-wait 信号形态）")
    st, body = http("POST", f"{HUB}/heartbeat",
                    {"hostname": socket.gethostname(),
                     "manager_name": MGR_CRED["name"]},
                    {"Authorization": "Bearer WRONG"})
    ok(st == 401, "已知主机+错凭据心跳 → 401（token 失配语义不变）")


# ---------------- Phase F：MCP 协议攻击 ----------------

def phase_mcp_protocol():
    section("F. MCP 协议攻击")
    s = SESSIONS["adv-cli"]
    st, body = http("POST", f"{HUB}/messages/?session_id={s['sid']}", b"{invalid json",
                    {"Authorization": f"Basic {s['cred']}"})
    ok(st in (200, 202) and isinstance(body, dict)
       and body.get("error", {}).get("code") == -32700,
       f"非法 JSON → Parse error -32700（实际 {st}）")
    _, reply = mcp_call(s, {"jsonrpc": "2.0", "method": "no/such/method"})
    ok(reply and reply.get("error", {}).get("code") == -32601, "未知 method → -32601")
    _, reply = mcp_call(s, {"jsonrpc": "2.0", "id": {"x": 1}, "method": "ping"})
    ok(reply is not None and reply.get("id") == {"x": 1},
       "对象形态 id 原样回显（无崩溃；JSON-RPC 规范外形态）")
    st, body = mcp_post(s, {"jsonrpc": "2.0", "method": "tools/call",
                            "params": {"name": "hosts", "arguments": {}}})
    ok(st == 202, "无 id 通知形态 → 202 受理不崩溃")
    st, body = http("POST", f"{HUB}/messages/?session_id={s['sid']}", b"[1,2]",
                    {"Authorization": f"Basic {s['cred']}"})
    ok(st == 202, "数组体 JSON-RPC → 202 不崩溃（静默忽略）")
    st, body = http("POST", f"{HUB}/messages/?session_id=bogus-sid",
                    {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                    {"Authorization": f"Basic {s['cred']}"})
    ok(st in (200, 202) and isinstance(body, dict)
       and body.get("error", {}).get("code") == -32001,
       f"伪造 session_id → SESSION_NOT_FOUND（实际 {st}）")
    # 跨账户会话劫持
    st, body = http("POST", f"{HUB}/messages/?session_id={s['sid']}",
                    {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                    {"Authorization": f"Basic {SESSIONS['adv-c2']['cred']}"})
    ok(st in (200, 202) and isinstance(body, dict)
       and body.get("error", {}).get("code") == -32001,
       f"跨账户使用他账户 session_id → SESSION_NOT_FOUND（实际 {st}）")
    # 无 initialize 直接 tools/call
    ensure_account("adv-fresh", "FreshPwd-1", role="readonly")
    s_f = open_session("adv-fresh", b64("adv-fresh:FreshPwd-1"))
    _, reply = mcp_call(s_f, {"jsonrpc": "2.0", "method": "tools/call",
                              "params": {"name": "hosts", "arguments": {}}})
    ok(reply is not None and "result" in reply,
       "SPEC-GAP 记录: 跳过 initialize 直接 tools/call 仍执行（无协议状态门，行为可预期不崩溃）")

    # 禁用即时生效 + SSE 推送 session_expired
    ensure_account("adv-dis", "DisPwd-1", role="readonly")
    s_d = open_session("adv-dis", b64("adv-dis:DisPwd-1"))
    _, reply = mcp_call(s_d, {"jsonrpc": "2.0", "method": "tools/list"})
    ok(reply is not None and len(reply["result"]["tools"]) == 4, "禁用前 tools/list 正常")
    aid = get_account_id("adv-dis")
    st, _ = ahttp("PATCH", f"{ADMIN}/api/accounts/{aid}", {"enabled": False})
    ok(st == 200, "管理员禁用账户")
    st, body = mcp_post(s_d, {"jsonrpc": "2.0", "id": 999, "method": "ping"})
    ok(st == 401 and isinstance(body, dict)
       and body.get("error") in ("AUTH_FAILED", "ACCOUNT_DISABLED"),
       "禁用后下一消息立即 401 拒绝（ACCOUNT_DISABLED 语义，每消息重验即时生效）",
       f"实际 post_status={st} body={body}")
    expired = False
    deadline = time.time() + 12
    while time.time() < deadline:
        if any(isinstance(ev, dict)
               and ev.get("method") == "notifications/session_expired"
               for ev in s_d["events"]):
            expired = True
            break
        time.sleep(0.5)
    ok(expired, "SSE 下行推送 notifications/session_expired（≤12s）")


# ---------------- Phase L：管理登录锁定（放最后，锁 60s） ----------------

def phase_admin_login_lock():
    section("L. 管理登录锁定临界（5 次锁 60s；放最后执行）")
    codes = []
    for i in range(5):
        st, body = http("POST", f"{ADMIN}/api/login",
                        {"username": ADMIN_USER, "password": "WRONG"})
        codes.append(st)
    ok(codes[:4] == [401] * 4, f"前 4 次错口令 401（实际 {codes}）")
    ok(codes[4] == 429, f"第 5 次失败锁定 429（实际 {codes}）")
    st, body = http("POST", f"{ADMIN}/api/login",
                    {"username": ADMIN_USER, "password": ADMIN_PWD})
    ok(st == 429 and isinstance(body, dict) and body.get("remaining_s", 0) > 0,
       f"锁定中正确口令亦 429 且带 remaining_s（实际 {st} {body}）")
    st, body = ahttp("GET", f"{ADMIN}/api/accounts")
    ok(st == 200, "已持有 session 不受登录锁定影响")


# ---------------- 主流程 ----------------

def main():
    print("=" * 64)
    print("test_adversarial.py — 深度攻击式验证（单前台短窗口）")
    print("=" * 64, flush=True)

    # ---- 驱动级自保看门狗：600s 后强制收尾（防单点挂死拖垮整个窗口） ----
    def watchdog():
        time.sleep(600)
        print("\n[WATCHDOG] 600s 超时，强制收尾")
        os._exit(90)

    threading.Thread(target=watchdog, daemon=True).start()

    # ---- Phase U：单元级（不依赖服务） ----
    try:
        phase_unit()
    except Exception as e:
        ok(False, "单元段异常", f"{type(e).__name__}: {e}")

    # ---- 启动壳 + agent ----
    hub_log = open(Path(__file__).parent / "_adv_hub.log", "w", encoding="utf-8")
    agt_log = open(Path(__file__).parent / "_adv_agt.log", "w", encoding="utf-8")
    # D-v4-3：干净 agent 现场（清残留 agent.db——上轮 adv-driver/旧纳管方会让
    # add-manager 撞"已存在"且明文凭据不可恢复，adopt 链路 BLOCKED）
    for _sfx in ("", "-wal", "-shm"):
        _p = Path(str(BASE / "agent" / "agent.db") + _sfx)
        if _p.exists():
            try:
                _p.unlink()
            except OSError:
                pass
    hub = subprocess.Popen([_HUB_PY, "server.py"], env=ENV, cwd=str(BASE / "hub"),
                           stdout=hub_log, stderr=subprocess.STDOUT)
    agt = start_agent(agt_log)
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
        print(f"BLOCKED: 壳 {ADMIN_PORT} 未在 30s 内就绪")
        try:
            print(open(Path(__file__).parent / "_adv_hub.log", encoding="utf-8",
                       errors="replace").read()[-1500:])
        except OSError:
            pass
        hub.kill(); agt.kill()
        return 1

    st, _ = admin_login()
    if st != 200:
        reset_admin_pwd()
        st, _ = admin_login()
    ok(st == 200, "管理页登录（admin 口令有效或已重置）")

    realhost = None
    # D-v4-3 纯被动收养：agent 启动后监听等收养——驱动创建纳管方并 adopt
    import re as _re2
    # 壳库残留清理（上轮真机名行会让 adopt 400 hostname 冲突）
    try:
        _conn = sqlite3.connect(DB_PATH, timeout=10)
        _conn.execute("DELETE FROM agents")
        _conn.commit()
        _conn.close()
    except sqlite3.Error:
        pass
    agt_log = Path(__file__).parent / "_adv_agt.log"
    MGR_CRED["name"] = "adv-driver"
    _adopted = False
    for _ in range(30):
        # agent 就绪探测（/ping 免凭据）
        st, body = http("GET", f"{AGENT}/ping")
        if st == 200 and isinstance(body, dict) and body.get("ok"):
            break
        time.sleep(1)
    r = subprocess.run([sys.executable, str(BASE / "agent" / "agent.py"),
                        "add-manager", MGR_CRED["name"], "--role", "full",
                        "--hub-url", HUB],
                       capture_output=True, timeout=60, cwd=str(BASE / "agent"),
                       env=ENV, encoding="utf-8", errors="replace")
    _out = (r.stdout or "") + (r.stderr or "")
    _m = _re2.search(r"凭据\(仅显示一次,请立即保存\): (mgr_\w+)", _out)
    if r.returncode == 0 and _m:
        MGR_CRED["cred"] = _m.group(1)
    # CLI 进程缓存不共享（已知边界）——经 /manager API rotate 同步运行期缓存
    if MGR_CRED["cred"]:
        st, body = http("POST", f"{AGENT}/manager/login",
                        {"name": MGR_CRED["name"], "cred": MGR_CRED["cred"]})
        _sess = (body or {}).get("session")
        if st == 200 and _sess:
            st, body = http("POST", f"{AGENT}/manager/rotate",
                            {"name": MGR_CRED["name"]},
                            headers={"X-Manager-Session": _sess})
            _nc = (body or {}).get("credential") or ""
            if _nc.startswith("mgr_"):
                MGR_CRED["cred"] = _nc
        # 壳侧 adopt（真机名）
        st, body = http("POST", f"{ADMIN}/api/agents/adopt",
                        {"agent_url": AGENT, "name": MGR_CRED["name"],
                         "cred": MGR_CRED["cred"], "hostname": socket.gethostname()},
                        headers={"Cookie": _admin_cookie_or_reset()})
        _adopted = st == 200 and isinstance(body, dict) and body.get("ok")
    for _ in range(30):
        st, body = ahttp("GET", f"{ADMIN}/api/agents")
        ags = body.get("agents", []) if isinstance(body, dict) else []
        for a in ags:
            if a["hostname"] == socket.gethostname():
                realhost = a["hostname"]
                if a["status"] == "online":
                    break
        if realhost and ags and any(a["hostname"] == realhost
                                    and a["status"] == "online" for a in ags):
            break
        time.sleep(1)
    if not (realhost and MGR_CRED["cred"] and _adopted):
        print("BLOCKED: agent 未被收养（adopt 链路失败）")
        print(f"[DBG] ping_ok 探测循环后状态: cred={bool(MGR_CRED['cred'])} "
              f"adopted={_adopted} realhost={realhost}")
        print(f"[DBG] add-manager 输出尾: {_out[-300:] if _out else '(空)'}")
        try:
            print("[DBG] agent log:", open(agt_log.name, encoding='utf-8',
                                           errors='replace').read()[-400:])
        except OSError:
            pass
        hub.kill(); agt.kill()
        return 1
    ok(True, f"agent 已被收养: {realhost}（status online，auth_mode=agent-local）")
    T0 = time.time()

    try:
        phase_auth(realhost)
        print(f"[t+{time.time() - T0:.0f}s] auth 完成", flush=True)
        phase_paths_cmds(realhost)
        print(f"[t+{time.time() - T0:.0f}s] paths/cmds 完成", flush=True)
        phase_jobs(realhost)
        print(f"[t+{time.time() - T0:.0f}s] jobs 完成", flush=True)
        phase_concurrency(realhost)
        print(f"[t+{time.time() - T0:.0f}s] concurrency 完成", flush=True)
        phase_agent_direct()
        print(f"[t+{time.time() - T0:.0f}s] agent_direct 完成", flush=True)
        phase_agent_offline(realhost)
        print(f"[t+{time.time() - T0:.0f}s] agent_offline 完成", flush=True)
        phase_register_shape()
        phase_admin_api()
        phase_mcp_protocol()
        phase_admin_login_lock()
        print(f"[t+{time.time() - T0:.0f}s] 全部阶段完成", flush=True)
    except Exception as e:
        ok(False, "某阶段驱动异常（后续阶段跳过）", f"{type(e).__name__}: {e}")

    # ---- 进程存活检查（全程无崩溃） ----
    section("终检：壳/agent 进程存活（全程无异常退出）")
    ok(hub.poll() is None, "壳进程全程存活")
    ok(AGENT_PROC["p"].poll() is None, "agent 进程（重启后）存活")

    hub.kill(); AGENT_PROC["p"].kill()
    try:
        hub.wait(timeout=5); AGENT_PROC["p"].wait(timeout=5)
    except Exception:
        pass

    print("\n" + "=" * 64)
    print(f"总计: PASS={PASS_N}  FAIL={FAIL_N}")
    if FAILS:
        print("---- 失败明细（含证据） ----")
        for name, ev in FAILS:
            print(f"  FAIL {name}")
            if ev:
                print(f"       证据: {ev}")
    print("=" * 64)
    return FAIL_N


if __name__ == "__main__":
    sys.exit(main())
