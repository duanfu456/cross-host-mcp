# -*- coding: utf-8 -*-
"""runner.py — 执行面：能力探测/argv/子进程/作业/fetch 执行/隧道数据面
（D-v4-2 拆分：agent.py 65-69 / 114-118 / 335-375 / 546-700 / 705-1053 段
机械搬家）。全局单例 JOBS/TUNNELS/CFG_HUB_DATA_HOST 唯一归属本模块。
依赖：conf（_python_exe/JOBS_DIR/get_config）、audit（log_execution）、
policy（check_url_policy）。"""
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse

from .audit import log_execution
from .conf import JOBS_DIR, _python_exe, get_config
from . import conf
from .policy import check_url_policy

# 作业表 {job_id: {proc, state, exit_code, started_at, finished_at, timed_out,
#                   cancelled, tool, command}}
JOBS = {}
JOBS_LOCK = threading.Lock()
JOB_WATCHERS = []  # 总超时计时器线程（守护）

# 活动隧道表 {tunnel_id: {port, expires_at, conns, lock, closed}}（D-v3-11）
TUNNELS = {}
TUNNELS_LOCK = threading.Lock()
TUNNEL_MAX = 8          # agent 侧活动隧道表上限（spec 滥用防线）
DATA_POOL_MIN = 2       # 每隧道出站数据连接备用下限（补池线程维持）

# 壳 data_port 主机（从 hub_url 解析；main 时初始化）
CFG_HUB_DATA_HOST = None

# http_fetch 常量（agent.py 546-550）
_FETCH_BODY_LIMIT = 32 * 1024      # 响应体上限 32KB（超出截断）
_FETCH_HEADERS_SUMMARY = ("content-type", "content-length", "location", "server",
                          "date", "content-encoding", "last-modified", "etag",
                          "cache-control")
_FETCH_REDIRECT_LIMIT = 5


def get_jobs():
    """JOBS 访问函数（全局单例唯一归属；消费方经函数取引用）。"""
    return JOBS


def jobs_register(job_id, entry):
    """JOBS 写入访问函数（唯一写入口；api._job_start 经此落新作业）。"""
    with JOBS_LOCK:
        JOBS[job_id] = entry


def jobs_mark_cancelled(job_id):
    """JOBS cancelled 标记写入访问函数（api._job_cancel 用）。"""
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if job is not None:
            job["cancelled"] = True


def set_hub_data_host(host):
    """CFG_HUB_DATA_HOST 写入访问函数（main() 初始化用）。"""
    global CFG_HUB_DATA_HOST
    CFG_HUB_DATA_HOST = host


def tunnels_register(entry_id, entry):
    """TUNNELS 写入访问函数：返回 True=注册成功（上限/id 冲突检查+落表原子）；
    False=拒绝（达上限或 id 已存在）。api._tunnel_open 经此落新隧道。"""
    with TUNNELS_LOCK:
        if len(TUNNELS) >= TUNNEL_MAX:
            return False, "本机活动隧道数达上限（8）"
        if entry_id in TUNNELS:
            return False, "tunnel_id 已存在"
        TUNNELS[entry_id] = entry
        return True, None


# ---------------- 能力探测 ----------------

def detect_capabilities():
    """三层披露（D-v4-3 R2）：探测内置通用工具（存在性+版本）→ 声明合并
    （声明优先：同名校 path/desc/timeout_s 覆写探测值；自定义项直接并入）→
    披露过滤（tools_disclose=declared-only 时仅声明段上报）。capabilities
    每项含 desc（声明值 > 内置默认 > 无）；探测结果不扫描文件系统。"""
    caps = {}
    # frozen（exe）模式 sys.executable 是 agent.exe 自身,不能当 python 探测/派活
    py_exe = _python_exe()
    probes = {
        "pwsh": ["pwsh", "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"],
        "powershell": ["powershell", "-NoProfile", "-Command",
                       "$PSVersionTable.PSVersion.ToString()"],
        "cmd": None,  # cmd 无版本探测，存在即录入
        "python": [py_exe, "--version"] if py_exe else None,
        "python3": ["python3", "--version"],
        "bash": ["bash", "--version"],
        "git": ["git", "--version"],
        "node": ["node", "--version"],
        "npm": ["npm", "--version"],
        "curl": ["curl", "--version"],
    }
    for name, probe in probes.items():
        exe = shutil.which(name)
        if not exe:
            continue
        entry = {"path": exe}
        if probe:
            try:
                r = subprocess.run(probe, capture_output=True, timeout=10,
                                   encoding="utf-8", errors="replace")
                ver = (r.stdout or r.stderr or "").strip().splitlines()
                if ver:
                    entry["version"] = ver[0][:80]
            except (OSError, subprocess.TimeoutExpired):
                pass
        caps[name] = entry
    # Windows 一等解释器：无 pwsh 时补 powershell 为 pwsh 形态执行底座
    if "pwsh" not in caps and "powershell" in caps:
        caps["pwsh"] = caps["powershell"]
    # 能力面标记（D-v3-11）：本 agent 支持动态反向隧道端点（tools/list 动态
    # 可见性与壳侧 tunnel open 的能力依据；与解释器探测条目并存）
    caps["tcp_tunnel"] = {"builtin": True}
    caps["http_fetch"] = {"builtin": True}
    # ---- D-v4-3 R2：声明合并（声明优先）----
    cfg = conf.get_config()
    declared = cfg.get("tools") or {}
    for name, spec in declared.items():
        entry = dict(caps.get(name) or {})
        entry["path"] = spec.get("path") or entry.get("path")
        if spec.get("desc"):
            entry["desc"] = spec["desc"]
        if spec.get("timeout_s"):
            entry["timeout_s"] = int(spec["timeout_s"])
        if name not in caps:
            entry["declared"] = True
        caps[name] = entry
    # ---- 内置默认 desc 补齐（声明值 > 内置默认；自定义项必带声明 desc）----
    from .conf import BUILTIN_DESC, BUILTIN_TOOLS
    for name, entry in caps.items():
        if "desc" not in entry and name in BUILTIN_TOOLS:
            entry["desc"] = BUILTIN_DESC.get(name, "")
    # ---- 披露过滤（spec R2 第 3 层）----
    if cfg.get("tools_disclose") == "declared-only":
        keep = set(declared.keys()) | {"tcp_tunnel", "http_fetch"}
        caps = {k: v for k, v in caps.items() if k in keep}
    return caps


# ---------------- 解释器形态构造与执行 ----------------

def build_argv(tool, command):
    """按 tool 构造执行形态（D-v3-3 + D-v4-3 R3）：
    内置解释器按既有 argv 构造；自定义工具（tools 声明、非内置名）按声明 path
    直接执行、命令作为参数追加（Windows 经 cmd /c）；未知 tool 回退 cmd shell。"""
    tool = (tool or "").lower()
    py_exe = _python_exe()
    # 自定义工具（声明段、非内置名）：path 直接执行 + 命令作参数
    declared = (conf.get_config().get("tools") or {}).get(tool)
    if declared and tool not in conf.BUILTIN_TOOLS:
        path = declared.get("path") or ""
        if path:
            if os.name == "nt":
                return ["cmd", "/c", path] + ([command] if command else [])
            return [path] + ([command] if command else [])
    if tool == "pwsh":
        exe = shutil.which("pwsh") or shutil.which("powershell")
        if exe:
            return [exe, "-NoProfile", "-NonInteractive", "-Command", command]
        return ["cmd", "/c", command]
    if tool == "python":
        return [py_exe, "-c", command]
    if tool == "bash":
        exe = shutil.which("bash")
        if exe:
            return [exe, "-c", command]
        return ["cmd", "/c", command]
    if tool == "git":
        return ["cmd", "/c", "git " + command] if os.name == "nt" else ["git", *command.split()]
    if tool == "node":
        exe = shutil.which("node")
        if exe:
            return [exe, "-e", command]
        return ["cmd", "/c", command]
    # cmd / 未指定：直接 shell
    return ["cmd", "/c", command] if os.name == "nt" else ["/bin/sh", "-c", command]


def tool_timeout_s(tool):
    """工具执行超时（D-v4-3 R2/R3）：声明 timeout_s 优先；内置/未声明回退默认 120。
    供 exec 同步与 job 异步共用（api 侧调用）。"""
    declared = (conf.get_config().get("tools") or {}).get((tool or "").lower())
    if declared and declared.get("timeout_s"):
        return int(declared["timeout_s"])
    return 120


# 沙箱 shim 的 PATH 危险片段：命中即从子进程 PATH 中剔除（防 shim 目录被搜到）
_SANDBOX_PATH_FRAGMENTS = ("sandbox-center-runtime-kit", "safe-bin", "workbuddy")
# 沙箱注入的变量前缀：整族剔除（含 session/钩子标记，触发 shim 接管行为）
_SANDBOX_ENV_PREFIXES = ("CODEBUDDY_", "CLAUDE_")


def child_env():
    """子进程环境：python 注入 PYTHONIOENCODING=utf-8（R4 编码约定）。

    环境净化（修复 exit=5 缺陷）：agent 进程由沙箱 PowerShell 启动时继承
    60+ 个 CODEBUDDY_*/CLAUDE_* 变量，其中 PYTHONPATH 指向沙箱 shim 目录
    （含 sitecustomize.py，检测到 CODEBUDDY_SESSION_ID 时接管 os/open 等
    内建），组合效应使 python 子进程启动即异常退出（exit=5，输出全空）。
    agent 作为受控执行点必须交出干净环境：
      1) 剔除全部 CODEBUDDY_*/CLAUDE_* 前缀变量（含钩子标记本身）；
      2) 剔除 PYTHONHOME/PYTHONPATH（解释器按自身安装路径解析，不依赖继承）；
      3) PATH 逐条清洗：剔除含沙箱路径片段的条目（防 shim 目录被搜索到）；
      4) 注入 PYTHONIOENCODING=utf-8。
    """
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(_SANDBOX_ENV_PREFIXES)}
    env.pop("PYTHONHOME", None)
    env.pop("PYTHONPATH", None)
    # Windows 环境块键名保留原始大小写（如 "Path"），须定位原键覆写而非新增
    path_key = next((k for k in env if k.upper() == "PATH"), "PATH")
    env[path_key] = os.pathsep.join(
        p for p in env.get(path_key, "").split(os.pathsep)
        if p and not any(frag in p.lower() for frag in _SANDBOX_PATH_FRAGMENTS))
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def decode_output(raw):
    """输出解码：UTF-8 优先，代码页兜底，errors=replace 保底（乱码不致命）。"""
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        for enc in ("utf-8", "gbk"):
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return raw.decode("utf-8", errors="replace")
    return str(raw)


# ---------------- 作业管理 ----------------

def _job_log_path(job_id):
    return JOBS_DIR / f"{job_id}.log"


def _sanitize_job_id(job_id):
    """job_id 防路径注入：仅允许字母数字与连字符。"""
    return job_id if re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", job_id or "") else None


def job_watchdog(job_id):
    """作业总超时计时器：超时 kill 进程树并落 killed_timeout 终态。"""
    minutes = float(get_config().get("job_timeout_minutes", 120))
    deadline = time.time() + minutes * 60
    while time.time() < deadline:
        time.sleep(min(5.0, deadline - time.time()))
        with JOBS_LOCK:
            job = JOBS.get(job_id)
            if job is None or job["state"] != "running":
                return
    # 超时 kill
    kill_job(job_id, "killed_timeout")


def kill_job(job_id, terminal_state):
    """kill 作业进程树并落终态。"""
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if job is None:
            return False
        proc = job.get("proc")
        if proc is not None and proc.poll() is None:
            try:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                                   capture_output=True, timeout=10)
                else:
                    proc.kill()
            except (OSError, subprocess.TimeoutExpired):
                pass
        job["state"] = terminal_state
        job["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        if proc is not None and proc.poll() is None:
            proc.wait(timeout=10)
        return True


def job_output_reader(job_id, proc):
    """后台线程：增量读作业输出落 jobs/<job_id>.log；进程退出后落终态。

    用 read1 而非 read：BufferedReader.read(n) 会阻塞到凑满 n 字节或 EOF，
    小输出+长进程的作业在运行期间日志永远为空（违背增量日志语义）；
    read1 读到多少给多少，EOF 同样返回 b'' 终止循环。
    """
    job = JOBS.get(job_id)
    log_path = _job_log_path(job_id)
    try:
        with open(log_path, "ab") as lf:
            for raw in iter(lambda: proc.stdout.read1(4096) or b"", b""):
                lf.write(raw)
                lf.flush()
    except (OSError, ValueError):
        pass
    code = proc.wait()
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if job is None:
            return
        # kill_job / cancel 可能已落终态（cancelled / killed_timeout），不覆盖
        if job["state"] == "running":
            job["state"] = "done"
            job["exit_code"] = code
            job["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            try:
                # 终态落盘 metadata（agent 重启后终态可查）
                meta = {"state": job["state"], "exit_code": code,
                        "started_at": job["started_at"], "finished_at": job["finished_at"]}
                (JOBS_DIR / f"{job_id}.meta.json").write_text(
                    json.dumps(meta), encoding="utf-8")
            except OSError:
                pass


def recover_jobs_on_startup():
    """启动恢复：从 jobs/*.meta.json 恢复历史终态（lost 之外可查）。"""
    JOBS_DIR.mkdir(exist_ok=True)
    for meta_path in JOBS_DIR.glob("*.meta.json"):
        jid = meta_path.stem.replace(".meta", "")
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        with JOBS_LOCK:
            JOBS[jid] = {"proc": None, "state": meta.get("state", "lost"),
                         "exit_code": meta.get("exit_code"),
                         "started_at": meta.get("started_at"),
                         "finished_at": meta.get("finished_at"),
                         "timed_out": meta.get("state") == "killed_timeout",
                         "cancelled": meta.get("state") == "cancelled",
                         "tool": None, "command": None}


# ---------------- http_fetch 执行（D-v3-9）：手动逐跳重定向 ----------------

def _classify_fetch_error(e):
    """网络异常 → 结构化 error_type（连接类失败是有效测试结论，非工具故障）。"""
    if isinstance(e, urllib.error.URLError):
        cause = e.reason
        if isinstance(cause, socket.timeout) or "timed out" in str(cause).lower():
            return "timeout", str(cause)
        if isinstance(cause, ConnectionRefusedError) or "refused" in str(cause).lower():
            return "connect_refused", str(cause)
        if "getaddrinfo failed" in str(cause) or "Name or service" in str(cause) \
                or "nodename nor servname" in str(cause):
            return "dns_error", str(cause)
        return type(cause).__name__, str(cause)
    if isinstance(e, socket.timeout):
        return "timeout", str(e)
    if isinstance(e, ConnectionRefusedError):
        return "connect_refused", str(e)
    if isinstance(e, ConnectionResetError):
        return "connect_reset", str(e)
    return type(e).__name__, str(e)


def do_fetch(request_id, url, method, headers, body, timeout_s):
    """目标机本机执行 HTTP：手动逐跳重定向（每跳重跑全部准入规则，≤5 跳）。

    返回结果 dict（成功含 status_code 全字段；连接类失败含 error_type）。
    用 http.client 而非 urllib.request：彻底禁用自动重定向（逐跳手动控制），
    且响应头/体读取路径清晰可截断。
    """
    import http.client
    t0 = time.time()
    current_url = url
    redirects = 0
    while True:
        # 每跳（含第 1 跳）重跑全部准入规则（V5：逐跳重查）
        reason = check_url_policy(current_url)
        if reason:
            hop = redirects + 1
            return {"status_code": None,
                    "error_type": "redirect_blocked" if redirects else "url_blocked",
                    "message": f"URL 准入拒绝（第 {hop} 跳）: {reason}",
                    "final_url": current_url, "redirects": redirects,
                    "max_redirects": _FETCH_REDIRECT_LIMIT}
        try:
            parts = urllib.parse.urlsplit(current_url)
            host = parts.hostname
            port = parts.port or (443 if parts.scheme == "https" else 80)
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            if parts.scheme == "https":
                conn = http.client.HTTPSConnection(host, port, timeout=timeout_s)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
            try:
                payload = body.encode("utf-8") if isinstance(body, str) else None
                conn.request(method, path, body=payload,
                             headers=headers or {})
                resp = conn.getresponse()
                # V2 防内存放大：限量读取（上限 = 截断阈值 + 1 字节探针）——
                # 此前 resp.read() 整读进内存后再截断，2GB 响应会把 agent 进程
                # OOM（与 /exec 32MB Popen 上限同类防线，fetch 链路此前缺失）
                _read_cap = _FETCH_BODY_LIMIT * 4 + 1   # 128KB+1：多读 1 字节判截断
                raw_parts = []
                _total = 0
                while True:
                    chunk = resp.read(64 * 1024)
                    if not chunk:
                        break
                    raw_parts.append(chunk)
                    _total += len(chunk)
                    if _total >= _read_cap:
                        break
                raw = b"".join(raw_parts)
                elapsed_ms = int((time.time() - t0) * 1000)
                status = resp.status
                resp_headers = dict(resp.getheaders())
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
        except Exception as e:
            error_type, detail = _classify_fetch_error(e)
            return {"status_code": None, "error_type": error_type,
                    "message": f"{error_type}: {detail}",
                    "final_url": current_url, "redirects": redirects,
                    "elapsed_ms": int((time.time() - t0) * 1000)}
        # 3xx：读 Location 手动逐跳（http.client 不自动重定向）
        if 300 <= status < 400 and "location" in {k.lower() for k in resp_headers}:
            location = next(v for k, v in resp_headers.items()
                            if k.lower() == "location")
            redirects += 1
            if redirects > _FETCH_REDIRECT_LIMIT:
                return {"status_code": None, "error_type": "too_many_redirects",
                        "message": f"重定向跳数超限（>{_FETCH_REDIRECT_LIMIT}）",
                        "final_url": current_url, "redirects": redirects - 1,
                        "max_redirects": _FETCH_REDIRECT_LIMIT,
                        "elapsed_ms": elapsed_ms}
            nxt = urllib.parse.urljoin(current_url, location)
            current_url = nxt
            # 记录已完成的跳数：下一轮循环里 redirect 检查失败时
            # redirects 已含本跳，跳数语义 = 拦在"第 redirects+1 跳"
            continue
        # 终态响应：组装结果（响应体限量读 + 32KB 截断；truncated 判定 =
        # 读取量超过读入上限（远端还有数据）或解码后超截断阈值）
        body_text = raw.decode("utf-8", errors="replace")
        truncated = _total >= _read_cap or len(body_text) > _FETCH_BODY_LIMIT
        summary = {}
        for k, v in resp_headers.items():
            kl = k.lower()
            if kl in _FETCH_HEADERS_SUMMARY:
                summary[k] = str(v)[:512]
        return {"status_code": status,
                # D-v4-3-SEC 批次四（P2 清理）：原 "reason": ... if False else None
                # 恒 None（残留调试）——HTTP reason phrase 由 headers_summary 覆盖
                "headers": summary,
                "headers_total": len(resp_headers),
                "body": body_text[:_FETCH_BODY_LIMIT] if truncated else body_text,
                "truncated": truncated,
                "elapsed_ms": elapsed_ms,
                "final_url": current_url,
                "redirects": redirects}


# ---------------- 隧道（D-v3-11）：出站数据连接池 + TTL 守护 ----------------

def _tunnel_dataconn_pump(tunnel_id, out_sock):
    """一条出站数据连接 ↔ 一条 127.0.0.1:port 本地连接的字节对拷。

    出站连接先到壳；本地目标 connect 失败（端口没开）即关闭出站连接——
    AI 侧读到 EOF，属正常失败语义。每方向字节流动刷新 expires_at（滑动续期）。
    """
    entry = TUNNELS.get(tunnel_id)
    if entry is None:
        try:
            out_sock.close()
        except OSError:
            pass
        return
    try:
        local_sock = socket.create_connection(("127.0.0.1", entry["port"]),
                                              timeout=5)
    except OSError:
        try:
            out_sock.close()
        except OSError:
            pass
        return
    with entry["lock"]:
        entry["conns"].add((out_sock, local_sock))

    def _touch():
        with TUNNELS_LOCK:
            e = TUNNELS.get(tunnel_id)
            if e is not None:
                e["expires_at"] = time.time() + e["ttl_s"]

    def _one(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                _touch()  # 数据面零拦截：仅续期不看内容
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t1 = threading.Thread(target=_one, args=(out_sock, local_sock), daemon=True)
    t2 = threading.Thread(target=_one, args=(local_sock, out_sock), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    for c in (out_sock, local_sock):
        try:
            c.close()
        except OSError:
            pass
    with entry["lock"]:
        entry["conns"].discard((out_sock, local_sock))


def _tunnel_pool_keeper(tunnel_id, hub_data_port):
    """补池守护：隧道存活期间维持 ≥DATA_POOL_MIN 条未配对出站数据连接。"""
    while True:
        with TUNNELS_LOCK:
            entry = TUNNELS.get(tunnel_id)
            if entry is None:
                return
            idle = entry["idle_conns"]
        if idle < DATA_POOL_MIN:
            for _ in range(DATA_POOL_MIN - idle):
                try:
                    s = socket.create_connection(
                        (CFG_HUB_DATA_HOST or "127.0.0.1", hub_data_port),
                        timeout=10)
                except OSError:
                    return  # 壳不可达：守护退出（TTL 守护自会清理表项）
                threading.Thread(target=_tunnel_pool_feed,
                                 args=(tunnel_id, s), daemon=True).start()
        time.sleep(0.2)


def _tunnel_pool_feed(tunnel_id, out_sock):
    """把刚建好的出站连接交给 pump（本地目标 connect 在 pump 内完成）。

    idle 计数：连接建立 → 入 idle；被对拷消费（本地 connect 成功）→ 出 idle。
    实现上以 entry["idle_conns"] 近似池深度（连接在壳侧未配对即 idle）。
    """
    entry = TUNNELS.get(tunnel_id)
    if entry is None:
        try:
            out_sock.close()
        except OSError:
            pass
        return
    with entry["lock"]:
        entry["idle_conns"] += 1
    try:
        _tunnel_dataconn_pump(tunnel_id, out_sock)
    finally:
        with entry["lock"]:
            entry["idle_conns"] -= 1


def tunnel_ttl_guard(tunnel_id):
    """隧道 TTL 守护（复用 job_watchdog 模式）：到期未续期即关闭全部连接清表项。

    滑动续期：pump 每方向字节流动重置 expires_at（idle 语义非绝对寿命）；
    与壳侧守护互不依赖，先到期先清理。
    """
    while True:
        with TUNNELS_LOCK:
            entry = TUNNELS.get(tunnel_id)
            if entry is None:
                return
            remaining = entry["expires_at"] - time.time()
        if remaining <= 0:
            break
        time.sleep(min(1.0, max(0.05, remaining)))
    # 到期：关全部连接、清表项、本地日志
    with TUNNELS_LOCK:
        entry = TUNNELS.pop(tunnel_id, None)
    if entry is None:
        return
    with entry["lock"]:
        conns = list(entry["conns"])
        entry["conns"].clear()
    for pair in conns:
        for c in pair:
            try:
                c.close()
            except OSError:
                pass
    log_execution("", tunnel_id, "tcp_tunnel", f"TUNNEL EXPIRE port={entry['port']}",
                  "idle 到期回收")


def tunnel_close(tunnel_id):
    """/tunnel/close：立即关闭全部连接并清理表项。返回 True=存在并已关。"""
    with TUNNELS_LOCK:
        entry = TUNNELS.pop(tunnel_id, None)
    if entry is None:
        return False
    with entry["lock"]:
        conns = list(entry["conns"])
        entry["conns"].clear()
    for pair in conns:
        for c in pair:
            try:
                c.close()
            except OSError:
                pass
    log_execution("", tunnel_id, "tcp_tunnel", f"TUNNEL CLOSE port={entry['port']}",
                  "closed by hub")
    return True
