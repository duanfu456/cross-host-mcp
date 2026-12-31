# -*- coding: utf-8 -*-
"""api.py — AgentHandler 全部端点 + manager 会话（D-v4-2 拆分：agent.py
1056-1871 / 1873-1959 段机械搬家）。全局单例 _MGR_SESSIONS 唯一归属本模块。
依赖：conf/store/cred/policy/audit/runner（分层允许的全部下位模块）。"""
import base64
import json
import platform
import secrets
import socket
import subprocess
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from . import AGENT_VERSION
from .audit import audit_record, log_execution
from .conf import (JOBS_DIR, LOGS_DIR, get_config, _persist_config,
                   find_user_template)
from .conf import consume_bootstrap_cred, ops_config_values
from .cred import (hash_credential, new_manager_credential, verify_credential,
                   get_manager_credential, cache_manager_credential)
from .policy import (check_command_blacklist, check_manager, check_mgr_cmd,
                     check_mgr_path, check_mgr_rw_write, check_mgr_tool,
                     check_path_boundary, check_token, check_url_policy,
                     cmd_write_semantic, command_writes_config,
                     normalized_config_target, _bearer_token,
                     apply_ops_config, check_path_boundary_relaxed,
                     _recheck_reason)
from .runner import (JOBS, JOBS_LOCK, JOB_WATCHERS, TUNNELS, TUNNELS_LOCK,
                     TUNNEL_MAX, build_argv, child_env, decode_output,
                     detect_capabilities, do_fetch, job_output_reader,
                     job_watchdog, kill_job, _job_log_path, _sanitize_job_id,
                     tunnel_close, tunnel_ttl_guard, _tunnel_pool_keeper,
                     jobs_register, jobs_mark_cancelled, tunnels_register,
                     set_hub_data_host, tool_timeout_s)
from .store import (adb_ex, adb_q, _MGR_TOOL_FAMILIES, manager_permissions,
                    default_permissions_denied, summarize_mgr_perms)

# ---------------- /manager/* 本地管理 API（v4 D-v4-1 R2）----------------

# 一次性会话（内存 dict + 过期；15 分钟，仅 /manager/* API 面）
_MGR_SESSIONS = {}          # {sid: {name, expires_at}}
_MGR_SESSION_TTL = 15 * 60

# D-v4-3-SEC P1 链3：/manager/login 失败锁定 {name: [count, locked_until_ts]}
# 与 Bearer 鉴权 401 退避 {client_ip: [count, throttle_until_ts]}（内存态，重启清零）
_MGR_LOGIN_FAILS = {}
_MGR_AUTH_FAILS = {}

_MGR_PERMS_KEYS = {"tools", "paths_allow", "paths_deny", "cmd_deny", "rw_level",
                   "limits", "log_policy"}


def mgr_session_put(name):
    sid = secrets.token_hex(16)
    _MGR_SESSIONS[sid] = {"name": name, "expires_at": time.time() + _MGR_SESSION_TTL}
    return sid


def mgr_session_get(sid):
    """会话校验：过期即清除返回 None（重新登录）。"""
    sess = _MGR_SESSIONS.get(sid or "")
    if not sess:
        return None
    if time.time() > sess["expires_at"]:
        _MGR_SESSIONS.pop(sid, None)
        return None
    return sess["name"]


def validate_mgr_permissions(perms):
    """/manager/set-perms 输入校验（spec R3 字段集 + D-v4-3 R4 limits/log_policy）。
    返回 None=合法；str=原因。"""
    if not isinstance(perms, dict):
        return "permissions 必须为 JSON 对象"
    unknown = set(perms) - _MGR_PERMS_KEYS
    if unknown:
        return f"未知 permissions 字段: {', '.join(sorted(unknown))}"
    tools = perms.get("tools")
    if tools is not None:
        if not isinstance(tools, dict):
            return "tools 必须为对象"
        for k, v in tools.items():
            if k not in _MGR_TOOL_FAMILIES:
                return f"未知端点族: {k}（仅 {'/'.join(_MGR_TOOL_FAMILIES)}）"
            if not isinstance(v, bool):
                return f"tools.{k} 必须为布尔值"
    for key in ("paths_allow", "paths_deny", "cmd_deny"):
        val = perms.get(key)
        if val is None:
            continue
        if not isinstance(val, list) or any(not isinstance(x, str) or not x.strip()
                                            for x in val):
            return f"{key} 必须为非空字符串数组"
    rw = perms.get("rw_level")
    if rw is not None and rw not in ("ro", "rw"):
        return f"rw_level 非法: {rw}（仅 ro/rw）"
    # D-v4-3 R4：limits 限额（正整数；只能收紧——放宽全局值的校验在应用侧比对）
    limits = perms.get("limits")
    if limits is not None:
        if not isinstance(limits, dict):
            return "limits 必须为对象"
        for k, v in limits.items():
            if k not in ("exec_timeout_s", "job_timeout_min", "max_concurrent"):
                return f"未知 limits 字段: {k}（仅 exec_timeout_s/job_timeout_min/max_concurrent）"
            if not isinstance(v, int) or v <= 0:
                return f"limits.{k} 必须为正整数"
    # D-v4-3 R4：log_policy 日志策略（none 仅限机器主人 root 角色凭据——
    # 机器主人审计线不可被纳管方自我关闭；add/set-perms 携带 none → 拒绝）
    lp = perms.get("log_policy")
    if lp is not None:
        if not isinstance(lp, dict):
            return "log_policy 必须为对象"
        level = lp.get("level")
        if level is not None and level not in ("all", "fail-only", "none"):
            return f"log_policy.level 非法: {level}（仅 all/fail-only/none）"
        detail = lp.get("detail")
        if detail is not None and detail not in ("full", "summary"):
            return f"log_policy.detail 非法: {detail}（仅 full/summary）"
        if level == "none":
            return "log_policy.level=none 拒绝：审计线不可关闭（机器主人溯源依赖）"
    return None


def mgr_manager_add(name, permissions=None, hub_url=None, fixed_cred=None,
                    template_source=None):
    """/manager/add 核心：生成随机凭据、哈希落库。返回 (ok, cred|None, err)。

    D-v4-4：fixed_cred 非空时用该凭据（users/ 模板 k——预置凭据模式）；
    template_source 记录模板来源文件名（null=CLI 随机）。"""
    if not name or not str(name).strip() or len(str(name)) > 64:
        return False, None, "name 必填（≤64 字符）"
    if adb_q("SELECT name FROM managers WHERE name=?", (name,)):
        return False, None, "name 已存在"
    if permissions is not None:
        verr = validate_mgr_permissions(permissions)
        if verr:
            return False, None, verr
    cred = fixed_cred or new_manager_credential()
    okc = adb_ex("INSERT INTO managers(name, cred_hash, permissions, hub_url, enabled,"
                 " created_at, last_seen, template_source) VALUES(?,?,?,?,1,?,NULL,?)",
                 (name, hash_credential(cred),
                  json.dumps(permissions, ensure_ascii=False) if permissions else None,
                  hub_url or "", time.strftime("%Y-%m-%dT%H:%M:%S"),
                  template_source))
    if not okc:
        return False, None, "agent.db 写入失败"
    return True, cred, None


def mgr_role_template(role):
    """角色模板映射（D-v4-3 R4）：readonly / ops / full → 预设 permissions。
    未知角色返回 None。模板是预设基线，set-perms 可继续微调。
    归属 api.py（shim re-export 源头；cli 自此导入，依赖分层不反向）。"""
    full_tools = {"exec": True, "fs_read": True, "fs_list": True,
                  "fs_write": True, "job": True, "fetch": True, "tunnel": True}
    if role == "readonly":
        return {"tools": {"exec": False, "fs_read": True, "fs_list": True,
                          "fs_write": False, "job": False, "fetch": False,
                          "tunnel": False},
                "paths_allow": [], "paths_deny": [], "cmd_deny": [],
                "rw_level": "ro"}
    if role == "ops":
        return {"tools": {"exec": True, "fs_read": True, "fs_list": True,
                          "fs_write": False, "job": True, "fetch": False,
                          "tunnel": False},
                "paths_allow": [], "paths_deny": [], "cmd_deny": [],
                "rw_level": "rw"}
    if role == "full":
        return {"tools": dict(full_tools), "paths_allow": [], "paths_deny": [],
                "cmd_deny": [], "rw_level": "rw"}
    return None


# ---------------- HTTP Handler ----------------

class AgentHandler(BaseHTTPRequestHandler):
    server_version = f"mcp-agent/{AGENT_VERSION}"
    protocol_version = "HTTP/1.1"

    # ---- 基础 ----

    def log_message(self, fmt, *args):  # 静默默认访问日志（本地 executions.log 已留痕）
        pass

    def _client_ip(self):
        return self.client_address[0] if self.client_address else "-"

    def _send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > 64 * 1024 * 1024:
            return None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None

    def _authed(self):
        """v4 鉴权：哈希比对 managers 表。通过则解出纳管方身份挂 self._mgr_*，
        供各端点 per-manager 复核与 audit 归因。D-v4-3：迁移特例已删——
        permissions=None 即默认全拒基线，无任何直通口子。"""
        name, perms, _mode = check_manager(self.headers)
        if name is None:
            return False
        self._mgr_name = name
        self._mgr_perms = perms
        self._mgr_default = False
        # D-v4-3 R5 对账字段：request_id 提示（client_ip 由 _audit 现调方法取；
        # 此处禁止 self._client_ip = ... 覆盖同名方法——曾致 'str' not callable）
        try:
            payload_hint = getattr(self, "_last_request_id", "") or ""
        except Exception:
            payload_hint = ""
        self._req_id_hint = payload_hint
        return True

    def _capture_request_id(self, payload):
        """从请求体捕获 request_id 挂实例（audit 对账键；读体后调用）。"""
        if isinstance(payload, dict):
            self._last_request_id = str(payload.get("request_id") or "")[:64]

    def _audit(self, tool, command, result, duration_ms=None, stdout_digest=""):
        """纳管方审计统一入口（D-v4-3 R5）：自动带 client_ip/request_id。
        client_ip 现调 _client_ip() 方法（self._client_ip 曾被误覆盖为字符串——
        属性/方法同名冲突修复后恒为方法，恒可调用）。"""
        audit_record(self._mgr_name or "anonymous", tool, command, result,
                     duration_ms,
                     client_ip=(self._client_ip()
                                if callable(getattr(self, "_client_ip", None))
                                else getattr(self, "_client_ip", "")),
                     request_id=getattr(self, "_last_request_id", ""),
                     stdout_digest=stdout_digest)

    def _mgr_touch(self, name):
        """纳管方 last_seen 刷新（派活/心跳成功时）。"""
        adb_ex("UPDATE managers SET last_seen=? WHERE name=?",
               (time.strftime("%Y-%m-%dT%H:%M:%S"), name))

    def _mgr_family(self, family):
        """执行类端点统一入口：tool 族开关 → 审计行；返回 (name, family) 供拒绝时归因。"""
        return self._mgr_name, family

    def _mgr_403(self, family, reason, command=""):
        """per-manager 拒绝统一回包：403 {recheck:true} + audit denied 留痕。"""
        self._audit(family, command, f"denied {reason}")
        return self._send_json(403, {"recheck": True, "error": reason})

    def _check_exec_allowed(self, family, command="", path=None):
        """执行端点 per-manager 复核链（spec R3 + tasks 10.4 顺序）：
        ① tool 族开关 → ② 全机黑名单 → ③ per-manager cmd_deny/ro 写形态 →
        ④ config-protected（全机红线，独立于 per-manager）→ ⑤ 全机路径 →
        ⑥ per-manager 双层路径。返回 None=通过；dict=403 payload。"""
        reason = check_mgr_tool(self._mgr_perms, family, self._mgr_default)
        if reason:
            return reason
        hit = check_command_blacklist(command)
        if hit:
            return f"命中本机命令黑名单: {hit}"
        if family in ("exec", "job"):
            reason = check_mgr_cmd(self._mgr_perms, command, self._mgr_default)
            if reason:
                return reason
        if family in ("fs_write",):
            reason = check_mgr_rw_write(self._mgr_perms, self._mgr_default)
            if reason:
                return reason
        if family in ("fetch", "tunnel", "exec", "job") and command_writes_config(command):
            return "config-protected: agent 配置文件禁止经工具修改"
        if path is not None:
            reason = check_path_boundary(path)
            if reason:
                return reason
            reason = check_mgr_path(self._mgr_perms, path, self._mgr_default)
            if reason:
                return reason
        return None

    # ---- 路由 ----

    def _deny401(self, tool, command=""):
        """无凭据/凭据错：401 不回显 + audit anonymous 留痕（spec R1）。"""
        audit_record("anonymous", tool, command, "denied unauthorized")
        return self._send_json(401, {"error": "unauthorized"})

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/ping":
            return self._ping()
        if path == "/job/status" or path == "/job/log":
            if not self._authed():
                return self._deny401("job" if path == "/job/status" else "job_log",
                                     self.path)
            from urllib.parse import parse_qs, urlparse
            qs = parse_qs(urlparse(self.path).query)
            job_id = _sanitize_job_id((qs.get("job_id") or [""])[0])
            if not job_id:
                audit_record(self._mgr_name, "job", self.path,
                             "denied job_id 非法")
                return self._send_json(400, {"error": "job_id 非法"})
            reason = check_mgr_tool(self._mgr_perms, "job", self._mgr_default)
            if reason:
                return self._mgr_403("job", reason, self.path)
            if path == "/job/status":
                return self._job_status(job_id)
            try:
                offset = int((qs.get("offset") or ["0"])[0] or 0)
            except ValueError:
                # offset 非整数：回干净 400，不抛未捕获 ValueError 拖垮连接
                return self._send_json(400, {"error": "offset 非法"})
            return self._job_log(job_id, max(0, offset))
        return self._send_json(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/manager/login":
            return self._manager_login()
        if path.startswith("/manager/"):
            return self._manager_api(path)
        if path == "/exec":
            if not self._authed():
                return self._deny401("exec")
            return self._exec()
        if path == "/job/start":
            if not self._authed():
                return self._deny401("job")
            return self._job_start()
        if path == "/job/cancel":
            if not self._authed():
                return self._deny401("job")
            return self._job_cancel()
        if path == "/fs/list":
            if not self._authed():
                return self._deny401("fs_list")
            return self._fs_list()
        if path == "/fs/read":
            if not self._authed():
                return self._deny401("fs_read")
            return self._fs_read()
        if path == "/fs/write":
            if not self._authed():
                return self._deny401("fs_write")
            return self._fs_write()
        if path == "/ops-config":
            if not self._authed():
                return self._deny401("ops_config")
            return self._ops_config()
        if path == "/fetch":
            if not self._authed():
                return self._deny401("fetch")
            return self._fetch()
        if path == "/tunnel/open":
            if not self._authed():
                return self._deny401("tunnel")
            return self._tunnel_open()
        if path == "/tunnel/close":
            if not self._authed():
                return self._deny401("tunnel")
            return self._tunnel_close()
        return self._send_json(404, {"error": "not found"})

    # ---- /ping ----

    def _ping(self):
        # D-v4-3 R1：reauth 重注册通道已随注册协议删除——/ping 仅探测存活。
        # 壳重启后 token 缓存丢失的场景不存在（agent-local 凭据由壳持久化落库，
        # 壳侧审计/派活凭据不受壳重启影响；hub-issued 模式已废）。
        # D-v4-3-SEC 批次三（P2-5）：/ping 免凭据——剥离 hostname/os 回显，
        # 仅保留 ok/version（防 LAN 侦察经 9701 直接枚举主机身份）。
        self._send_json(200, {"ok": True, "version": AGENT_VERSION})

    # ---- /exec 同步执行 ----

    def _clamp_user_limit(self, key, value):
        """用户级限额钳制（D-v4-3 R4）：limits 中该键只能比传入值更严（取 min）。
        未配置 limits → 原值。全局上限在调用方已先行钳制。"""
        perms = self._mgr_perms or {}
        lim = (perms.get("limits") or {}).get(key)
        if isinstance(lim, int) and lim > 0:
            return min(value, lim)
        return value

    def _exec(self):
        payload = self._read_json()
        self._capture_request_id(payload)
        if not isinstance(payload, dict):
            return self._send_json(400, {"error": "请求体非法"})
        request_id = str(payload.get("request_id") or "")[:64]
        tool = payload.get("tool")
        command = payload.get("command") or ""
        # D-v4-3 R3：工具超时声明优先（自定义工具 timeout_s）+ R4 用户级限额钳制
        timeout_s = payload.get("timeout_s") or tool_timeout_s(tool)
        try:
            timeout_s = max(1, min(int(timeout_s), 120))
        except (TypeError, ValueError):
            timeout_s = 120
        timeout_s = self._clamp_user_limit("exec_timeout_s", timeout_s)

        # ① per-manager tool 族开关（spec R3；拒绝层标注 per-manager）
        reason = check_mgr_tool(self._mgr_perms, "exec", self._mgr_default)
        if reason:
            return self._mgr_403("exec", reason, command)
        # ② 全机命令黑名单复核（agent-recheck 全机层）
        hit = check_command_blacklist(command)
        if hit:
            self._audit("exec", command, f"denied 命中本机黑名单: {hit}")
            log_execution(self._client_ip(), request_id, tool, command,
                          f"REJECTED 黑名单命中: {hit}")
            return self._send_json(403, {"recheck": True,
                                         "error": f"命中本机命令黑名单: {hit}"})
        # ③ per-manager cmd_deny 串联 + ro 写形态（两份黑名单都过才放行）
        reason = check_mgr_cmd(self._mgr_perms, command, self._mgr_default)
        if reason:
            return self._mgr_403("exec", reason, command)
        # ④ config-protected 复核（D-v3-12 全机红线，独立于 per-manager）
        if command_writes_config(command):
            self._audit("exec", command, "denied config-protected")
            log_execution(self._client_ip(), request_id, tool, command,
                          "REJECTED config-protected")
            return self._send_json(403, {"recheck": True,
                                         "error": "config-protected: agent 配置文件禁止经工具修改"})
        # ⑤⑥ cwd 边界：全机白名单 × per-manager 双层路径
        cwd = payload.get("cwd")
        if cwd:
            reason = check_path_boundary(cwd)
            if reason:
                self._audit("exec", command, f"denied {reason}")
                log_execution(self._client_ip(), request_id, tool, command,
                              f"REJECTED {reason}")
                return self._send_json(403, {"recheck": True, "error": reason})
            reason = check_mgr_path(self._mgr_perms, cwd, self._mgr_default)
            if reason:
                return self._mgr_403("exec", reason, command)

        argv = build_argv(tool, command)
        t0 = time.time()
        timed_out = False
        # D-v4-3-SEC 批次二（P1-5）：/exec 输出上限——此前 subprocess.run
        # capture_output 全量进内存后才截断，`print('A'*10**10)` 类命令可把
        # agent 进程 OOM。改 Popen + 增量读 + 32MB 硬上限（读到位即 kill）。
        EXEC_OUTPUT_CAP = 32 * 1024 * 1024
        proc = None
        try:
            proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, env=child_env())
            out_parts, err_parts = [], []
            out_size = err_size = 0

            def _drain(pipe, sink, size_ref):
                nonlocal out_size, err_size
                cap = EXEC_OUTPUT_CAP
                while True:
                    chunk = pipe.read(65536)
                    if not chunk:
                        break
                    cur = out_size if size_ref == "o" else err_size
                    if cur < cap:
                        keep = min(len(chunk), cap - cur)
                        sink.append(chunk[:keep])
                        if size_ref == "o":
                            out_size += keep
                        else:
                            err_size += keep
                    if cur + len(chunk) > cap:
                        proc.kill()   # 超限即杀（输出方失控）
                        break

            tout = threading.Thread(target=_drain, args=(proc.stdout, out_parts, "o"),
                                    daemon=True)
            terr = threading.Thread(target=_drain, args=(proc.stderr, err_parts, "e"),
                                    daemon=True)
            tout.start(); terr.start()
            try:
                proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                proc.kill()
                proc.wait(timeout=10)
            tout.join(timeout=5); terr.join(timeout=5)
            stdout = decode_output(b"".join(out_parts))
            stderr = decode_output(b"".join(err_parts))
            if timed_out:
                stderr += "\n[agent] 执行超时被 kill"
            if out_size >= EXEC_OUTPUT_CAP or err_size >= EXEC_OUTPUT_CAP:
                stderr += "\n[agent] 输出超过 32MB 上限被截断（进程已终止）"
            exit_code = proc.returncode
        except OSError as e:
            stdout, stderr, exit_code = "", f"[agent] 启动失败: {e}", -1
        duration_ms = int((time.time() - t0) * 1000)
        desc = f"exit={exit_code} timeout={timed_out} {duration_ms}ms"
        log_execution(self._client_ip(), request_id, tool, command, desc)
        self._audit("exec", command,
                    f"ok exit={exit_code}{' timeout' if timed_out else ''}",
                    duration_ms, stdout_digest=stdout[:200])
        self._mgr_touch(self._mgr_name)
        self._send_json(200, {"exit_code": exit_code,
                              "stdout": stdout[-512 * 1024:],
                              "stderr": stderr[-256 * 1024:],
                              "truncated": len(stdout) > 512 * 1024,
                              "timed_out": timed_out,
                              "duration_ms": duration_ms,
                              "request_id": request_id})

    # ---- /job/start ----

    def _job_start(self):
        payload = self._read_json()
        if not isinstance(payload, dict):
            return self._send_json(400, {"error": "请求体非法"})
        job_id = _sanitize_job_id(str(payload.get("job_id") or ""))
        tool = payload.get("tool")
        command = payload.get("command") or ""
        if not job_id:
            audit_record(self._mgr_name, "job", self.path, "denied job_id 非法")
            return self._send_json(400, {"error": "job_id 非法"})
        # ① per-manager tool 族开关
        reason = check_mgr_tool(self._mgr_perms, "job", self._mgr_default)
        if reason:
            return self._mgr_403("job", reason, command)
        hit = check_command_blacklist(command)
        if hit:
            audit_record(self._mgr_name, "job", command,
                         f"denied 命中本机黑名单: {hit}")
            log_execution(self._client_ip(), job_id, tool, command,
                          f"REJECTED 黑名单命中: {hit}")
            return self._send_json(403, {"recheck": True,
                                         "error": f"命中本机命令黑名单: {hit}"})
        # ③ per-manager cmd_deny 串联 + ro 写形态
        reason = check_mgr_cmd(self._mgr_perms, command, self._mgr_default)
        if reason:
            return self._mgr_403("job", reason, command)
        # ④ config-protected 复核（D-v3-12）：异步作业同样禁止写 agent config.json
        if command_writes_config(command):
            audit_record(self._mgr_name, "job", command, "denied config-protected")
            log_execution(self._client_ip(), job_id, tool, command,
                          "REJECTED config-protected")
            return self._send_json(403, {"recheck": True,
                                         "error": "config-protected: agent 配置文件禁止经工具修改"})
        cwd = payload.get("cwd")
        if cwd:
            reason = check_path_boundary(cwd)
            if reason:
                audit_record(self._mgr_name, "job", command, f"denied {reason}")
                log_execution(self._client_ip(), job_id, tool, command,
                              f"REJECTED {reason}")
                return self._send_json(403, {"recheck": True, "error": reason})
            reason = check_mgr_path(self._mgr_perms, cwd, self._mgr_default)
            if reason:
                return self._mgr_403("job", reason, command)
        with JOBS_LOCK:
            running = sum(1 for j in JOBS.values() if j["state"] == "running")
            if running >= int(get_config().get("max_concurrent_jobs", 3)):
                return self._send_json(200, {"accepted": False, "job_id": job_id,
                                             "error": "并发作业数达上限"})
            if job_id in JOBS and JOBS[job_id]["state"] == "running":
                return self._send_json(200, {"accepted": False, "job_id": job_id,
                                             "error": "job_id 已存在且在运行"})
        JOBS_DIR.mkdir(exist_ok=True)
        argv = build_argv(tool, command)
        try:
            proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, env=child_env())
        except OSError as e:
            log_execution(self._client_ip(), job_id, tool, command,
                          f"ERROR 启动失败: {e}")
            return self._send_json(200, {"accepted": False, "job_id": job_id,
                                         "error": f"启动失败: {e}"})
        jobs_register(job_id, {"proc": proc, "state": "running", "exit_code": None,
                               "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                               "finished_at": None, "timed_out": False,
                               "cancelled": False, "tool": tool, "command": command})
        threading.Thread(target=job_output_reader, args=(job_id, proc),
                         daemon=True).start()
        w = threading.Thread(target=job_watchdog, args=(job_id,), daemon=True)
        w.start()
        JOB_WATCHERS.append(w)
        log_execution(self._client_ip(), job_id, tool, command, "JOB START")
        audit_record(self._mgr_name, "job", command, "ok job_start")
        self._mgr_touch(self._mgr_name)
        self._send_json(200, {"accepted": True, "job_id": job_id})

    # ---- /job/status ----

    def _job_status(self, job_id):
        with JOBS_LOCK:
            job = JOBS.get(job_id)
            if job is None:
                return self._send_json(404, {"error": "job not found",
                                             "state": "lost"})
            self._send_json(200, {
                "state": job["state"], "exit_code": job["exit_code"],
                "started_at": job["started_at"], "finished_at": job["finished_at"],
                "timed_out": job["timed_out"], "cancelled": job["cancelled"]})

    # ---- /job/log 增量 ----

    def _job_log(self, job_id, offset):
        log_path = _job_log_path(job_id)
        with JOBS_LOCK:
            job = JOBS.get(job_id)
            state = job["state"] if job else "lost"
        try:
            size = log_path.stat().st_size if log_path.exists() else 0
        except OSError:
            size = 0
        # 超大 offset 选钳制语义（与既有实现一致）：钳到文件长度 → 返回空增量 + 当前 offset，不回 400
        offset = max(0, min(offset, size))
        chunk = b""
        if size > offset:
            with open(log_path, "rb") as f:
                f.seek(offset)
                chunk = f.read(min(size - offset, 512 * 1024))
        done = state in ("done", "killed_timeout", "cancelled", "lost")
        self._send_json(200, {"chunk": decode_output(chunk), "next_offset": offset + len(chunk),
                              "done": done, "state": state})

    # ---- /job/cancel ----

    def _job_cancel(self):
        payload = self._read_json()
        job_id = _sanitize_job_id(str((payload or {}).get("job_id") or ""))
        if not job_id:
            return self._send_json(400, {"error": "job_id 非法"})
        reason = check_mgr_tool(self._mgr_perms, "job", self._mgr_default)
        if reason:
            return self._mgr_403("job", reason, f"cancel {job_id}")
        with JOBS_LOCK:
            job = JOBS.get(job_id)
            if job is None:
                return self._send_json(404, {"error": "job not found"})
        okc = kill_job(job_id, "cancelled")
        jobs_mark_cancelled(job_id)
        log_execution(self._client_ip(), job_id, "", "", "JOB CANCEL")
        audit_record(self._mgr_name, "job", f"cancel {job_id}",
                     "ok cancelled" if okc else "denied job not running")
        self._send_json(200, {"cancelled": okc, "state": "cancelled"})

    # ---- /fs/* ----

    def _fs_list(self):
        payload = self._read_json()
        path = (payload or {}).get("path") or ""
        # 读类端点：per-manager tool 开关仍拦（拒绝必留痕；放行不落 audit——防膨胀）
        reason = check_mgr_tool(self._mgr_perms, "fs_list", self._mgr_default)
        if reason:
            return self._mgr_403("fs_list", reason, path)
        reason = check_path_boundary(path)
        if reason:
            audit_record(self._mgr_name, "fs_list", path, f"denied {reason}")
            return self._send_json(403, {"recheck": True, "error": reason})
        reason = check_mgr_path(self._mgr_perms, path, self._mgr_default)
        if reason:
            return self._mgr_403("fs_list", reason, path)
        p = Path(path)
        if not p.is_dir():
            return self._send_json(400, {"error": "目录不存在"})
        entries = []
        try:
            for item in sorted(p.iterdir(), key=lambda x: x.name.lower())[:2000]:
                st = item.stat()
                entries.append({"name": item.name,
                                "type": "dir" if item.is_dir() else "file",
                                "size": 0 if item.is_dir() else st.st_size,
                                "mtime": int(st.st_mtime)})
        except OSError as e:
            return self._send_json(400, {"error": f"列目录失败: {e}"})
        self._send_json(200, {"entries": entries})

    def _fs_read(self):
        payload = self._read_json()
        path = (payload or {}).get("path") or ""
        reason = check_mgr_tool(self._mgr_perms, "fs_read", self._mgr_default)
        if reason:
            return self._mgr_403("fs_read", reason, path)
        reason = check_path_boundary(path)
        if reason:
            audit_record(self._mgr_name, "fs_read", path, f"denied {reason}")
            return self._send_json(403, {"recheck": True, "error": reason})
        reason = check_mgr_path(self._mgr_perms, path, self._mgr_default)
        if reason:
            return self._mgr_403("fs_read", reason, path)
        p = Path(path)
        if not p.is_file():
            return self._send_json(400, {"error": "文件不存在"})
        MAX = 1024 * 1024  # 1MB
        try:
            size = p.stat().st_size
            with open(p, "rb") as f:
                data = f.read(MAX)
        except OSError as e:
            return self._send_json(400, {"error": f"读文件失败: {e}"})
        self._send_json(200, {"content_base64": base64.b64encode(data).decode("ascii"),
                              "truncated": size > MAX})

    def _fs_write(self):
        payload = self._read_json()
        path = (payload or {}).get("path") or ""
        overwrite = bool((payload or {}).get("overwrite"))
        content_b64 = (payload or {}).get("content_base64") or ""
        # D-v4-3-SEC 批次二（P1-5）：file_write 显式 10MB 上限（base64 解码前）——
        # 此前仅 64MB 请求体上限兜底，10MB 明确拒绝更利于调用方早期失败。
        if len(content_b64) > 14 * 1024 * 1024:  # 10MB 原文 ≈ 13.7MB base64
            return self._send_json(400, {"error": "内容超过 10MB 上限"
                                         "（file_write 面向配置/小文件，大文件走命令）"})
        # ① per-manager tool 族开关（fs_write）
        reason = check_mgr_tool(self._mgr_perms, "fs_write", self._mgr_default)
        if reason:
            return self._mgr_403("fs_write", reason, path)
        # ② per-manager rw_level=ro 写端点拒绝（spec R3）
        reason = check_mgr_rw_write(self._mgr_perms, self._mgr_default)
        if reason:
            return self._mgr_403("fs_write", reason, path)
        # ③ 全机路径边界
        reason = check_path_boundary(path)
        if reason:
            audit_record(self._mgr_name, "fs_write", path, f"denied {reason}")
            return self._send_json(403, {"recheck": True, "error": reason})
        # ④ per-manager 双层路径（deny 优先）
        reason = check_mgr_path(self._mgr_perms, path, self._mgr_default)
        if reason:
            return self._mgr_403("fs_write", reason, path)
        # ⑤ config-protected（D-v3-12 全机红线）：写方向目标为 agent 自身
        # config.json（含备份变体）拒绝；fs 读不拦（管理员排障查看）
        if normalized_config_target(path):
            audit_record(self._mgr_name, "fs_write", path, "denied config-protected")
            log_execution(self._client_ip(), "", "file_write", path,
                          "REJECTED config-protected")
            return self._send_json(403, {"recheck": True,
                                         "error": "config-protected: agent 配置文件禁止经工具修改"})
        p = Path(path)
        if p.exists() and not overwrite:
            return self._send_json(400, {"error": "EXISTS_NO_OVERWRITE"})
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            data = base64.b64decode(content_b64, validate=True)
            with open(p, "wb") as f:
                f.write(data)
        except (OSError, ValueError) as e:
            return self._send_json(400, {"error": f"写文件失败: {e}"})
        log_execution(self._client_ip(), "", "file_write", path,
                      f"written {len(data)} bytes")
        audit_record(self._mgr_name, "fs_write", path,
                     f"ok written {len(data)} bytes")
        self._mgr_touch(self._mgr_name)
        self._send_json(200, {"written_bytes": len(data)})

    # ---- /ops-config（D-v3-12）：运维层字段热重载（Bearer 与派活同源 token）----

    def _ops_config(self):
        payload = self._read_json()
        if not isinstance(payload, dict) or not payload:
            return self._send_json(400, {"ok": False, "error": "请求体必须为含字段的 JSON 对象"})
        okc, reason = apply_ops_config(payload, self._client_ip())
        if not okc:
            return self._send_json(400, {"ok": False, "error": reason})
        audit_record(self._mgr_name, "ops_config",
                     json.dumps(payload, ensure_ascii=False, sort_keys=True),
                     "ok hot reload")
        self._mgr_touch(self._mgr_name)
        return self._send_json(200, {"ok": True,
                                     "ops": ops_config_values()})

    # ---- /manager/* 本地管理 API（v4 D-v4-1 R2）----
    # 鉴权：bootstrap 凭据（首次使用即作废）或已注册 admin 纳管方凭据（Bearer），
    # 或 /manager/login 一次性会话 token（15 分钟）。

    def _mgr_auth_name(self):
        """管理 API 鉴权：返回操作者纳管方名 或 None（401）。

        D-v4-3-SEC P1 链3 修复：此前对每个请求遍历全部 managers 逐行跑 pbkdf2
        （7 行 ≈ 0.5s CPU）→ 单机 30 并发随机 Bearer 即可免凭据打满 agent CPU
        （鉴权计算放大 DoS）。改为：session 优先（免哈希）；bootstrap 次之；
        Bearer 先按 401 失败次数限速，再仅对「凭据长度合理」的请求做单行直查
        ——managers.name 由 Bearer 无法反推，遍历不可行，故保留遍历但受
        _MGR_AUTH_THROTTLE 退避约束：连续 401 后按失败次数线性加延迟（封顶 4s），
        免凭据 CPU 放大从 0.5s/请求 降至封顶后每请求 4s 串行等待。
        """
        sess = self.headers.get("X-Manager-Session")
        if sess:
            name = mgr_session_get(sess)
            if name:
                return name
            return None
        tok = _bearer_token(self.headers)
        if not tok:
            return None
        if get_config().get("bootstrap_cred") and tok == get_config()["bootstrap_cred"]:
            consume_bootstrap_cred()
            return "__bootstrap__"
        # 401 失败退避（按来源 IP；免凭据打请求同样计 入——无凭据 = 必 401）
        ip = self._client_ip() or "unknown"
        now = time.time()
        st = _MGR_AUTH_FAILS.get(ip, [0, 0.0])
        if st[1] > now:
            return None  # 退避窗口内直接拒绝（不跑 pbkdf2）
        rows = adb_q("SELECT name, cred_hash FROM managers WHERE enabled=1")
        for row in rows:
            if verify_credential(tok, row["cred_hash"]):
                _MGR_AUTH_FAILS.pop(ip, None)
                return row["name"]
        st[0] += 1
        st[1] = now + min(0.05 * st[0], 4.0)  # 线性退避 50ms→4s 封顶
        _MGR_AUTH_FAILS[ip] = st
        return None

    def _manager_login(self):
        """/manager/login——D-v4-3-SEC P1 链3 修复：{name, cred} 形态加失败锁定
        （5 次锁 60s，与壳侧管理页同参数；按 name+来源 IP 双键），防止机器主人
        rotate 自设弱口令（≥12 字符约束下仍可能字典可猜）被在线爆破。
        bootstrap 与 Bearer 形态不受锁定影响（bootstrap 一次性；Bearer 走
        _mgr_auth_name 的退避）。"""
        payload = self._read_json()
        if not isinstance(payload, dict):
            return self._send_json(400, {"error": "请求体非法"})
        # ① bootstrap 凭据（明文 body 字段；首次成功使用即作废）
        boot = payload.get("bootstrap_cred")
        if boot and get_config().get("bootstrap_cred") and boot == get_config()["bootstrap_cred"]:
            consume_bootstrap_cred()
            sid = mgr_session_put("__bootstrap__")
            audit_record("__bootstrap__", "manager_login", "login",
                         "ok bootstrap（已作废，请 /manager/rotate 为 default 改密）")
            return self._send_json(200, {
                "ok": True, "session": sid,
                "notice": "bootstrap 凭据已作废，请为 default 纳管方调用 /manager/rotate 改密"})
        # ② 已注册纳管方凭据（Bearer 或 body {name, cred}）
        name = payload.get("name")
        cred = payload.get("cred")
        if not (name and cred):
            tok = _bearer_token(self.headers)
            if tok:
                rows = adb_q("SELECT name, cred_hash FROM managers WHERE enabled=1")
                for row in rows:
                    if verify_credential(tok, row["cred_hash"]):
                        name, cred = row["name"], tok
                        break
        if name and cred:
            # 失败锁定检查（P1 链3；键=name，防按纳管方逐个爆破）
            now = time.time()
            st = _MGR_LOGIN_FAILS.get(name, [0, 0.0])
            if st[1] > now:
                return self._send_json(429, {
                    "error": "失败次数过多，已锁定",
                    "remaining_s": int(st[1] - now) + 1})
            row = adb_q("SELECT cred_hash, enabled FROM managers WHERE name=?", (name,))
            if row and row[0]["enabled"] and verify_credential(cred, row[0]["cred_hash"]):
                _MGR_LOGIN_FAILS.pop(name, None)
                sid = mgr_session_put(name)
                audit_record(name, "manager_login", "login", "ok")
                return self._send_json(200, {"ok": True, "session": sid})
            st[0] += 1
            if st[0] >= 5:
                st[0] = 0
                st[1] = now + 60
            _MGR_LOGIN_FAILS[name] = st
        audit_record("anonymous", "manager_login", "login", "denied unauthorized")
        return self._send_json(401, {"error": "unauthorized"})

    def _manager_api(self, path):
        op = path[len("/manager/"):]
        operator = self._mgr_auth_name()
        if operator is None:
            audit_record("anonymous", f"manager_{op}", path, "denied unauthorized")
            return self._send_json(401, {"error": "unauthorized"})
        # /manager/* 挂纳管方身份（self._audit/_mgr_touch 依赖；
        # D-v4-3 修复：rotate/remove 调 _audit 时 _mgr_name 未挂曾崩 AttributeError；
        # client_ip 由 _audit 现调 _client_ip() 方法取——禁止属性覆盖同名方法）
        self._mgr_name = operator
        payload = self._read_json()
        if not isinstance(payload, dict):
            payload = {}
        return self._manager_dispatch(op, operator, payload)

    def _manager_dispatch(self, op, operator, payload):
        tool = f"manager_{op}"
        # D-v4-3-SEC 批次五（P1 链8②横向泄露收敛）：list/audit/export 三个
        # 全局视图端点此前对所有纳管方一视同仁——ops/readonly 纳管方可读
        # 全部纳管方的审计与配置（机器主人分权被绕过）。收敛规则：
        #   root（__bootstrap__ 或 default 首纳管方）→ 全量视图（机器主人身份）
        #   其它纳管方 → 仅自身数据（audit 强制 manager_name=自身）
        is_root = operator in ("__bootstrap__", "default")
        if op == "whoami":
            # D-v4-4：hub adopt 双校验数据源——当前凭据对应的组身份
            # （template_source=模板文件名含后缀；k=模板内 k 明文）
            rows = adb_q("SELECT name, template_source FROM managers WHERE name=?",
                         (operator,))
            row = rows[0] if rows else None
            src = row["template_source"] if row else None
            k = None
            if src:
                tpl = find_user_template(src)
                if tpl:
                    k = tpl.get("k")
            return self._send_json(200, {
                "name": operator, "template_source": src, "k": k})

        if op == "list":
            if not is_root:
                rows = adb_q("SELECT name, enabled, hub_url, permissions, last_seen,"
                             " created_at FROM managers WHERE name=?", (operator,))
            else:
                rows = adb_q("SELECT name, enabled, hub_url, permissions, last_seen,"
                             " created_at FROM managers ORDER BY name")
            out = []
            for r in rows:
                perms = manager_permissions(r["name"])
                out.append({"name": r["name"], "enabled": bool(r["enabled"]),
                            "hub_url": r["hub_url"] or "",
                            "last_seen": r["last_seen"], "created_at": r["created_at"],
                            "permissions_summary": summarize_mgr_perms(perms),
                            "unconfigured": perms is None})
            return self._send_json(200, {"managers": out})

        if op == "add":
            name = str(payload.get("name") or "").strip()
            okc, cred, err = mgr_manager_add(name, payload.get("permissions"),
                                             payload.get("hub_url"))
            if not okc:
                audit_record(operator, tool, name, f"denied {err}")
                return self._send_json(400, {"error": err})
            cache_manager_credential(name, cred)  # 心跳明文缓存（与 CLI add-manager 同链路）
            audit_record(operator, tool, name, "ok（凭据已生成打印一次）")
            return self._send_json(200, {
                "ok": True, "name": name, "credential": cred,
                "notice": "凭据仅本次响应返回一次，请立即保存；agent.db 仅存哈希"})

        if op == "set-perms":
            name = str(payload.get("name") or "").strip()
            perms = payload.get("permissions")
            verr = validate_mgr_permissions(perms)
            if verr:
                audit_record(operator, tool, name, f"denied {verr}")
                return self._send_json(400, {"error": verr})
            if not adb_q("SELECT name FROM managers WHERE name=?", (name,)):
                return self._send_json(404, {"error": f"纳管方不存在: {name}"})
            adb_ex("UPDATE managers SET permissions=? WHERE name=?",
                   (json.dumps(perms, ensure_ascii=False), name))
            self._audit(tool, name,
                        "ok set-perms " + json.dumps(perms, ensure_ascii=False))
            return self._send_json(200, {"ok": True, "name": name,
                                         "notice": "权限即时生效"})

        if op in ("enable", "disable"):
            name = str(payload.get("name") or "").strip()
            if not adb_q("SELECT name FROM managers WHERE name=?", (name,)):
                return self._send_json(404, {"error": f"纳管方不存在: {name}"})
            adb_ex("UPDATE managers SET enabled=? WHERE name=?",
                   (1 if op == "enable" else 0, name))
            audit_record(operator, tool, name, f"ok {op}")
            return self._send_json(200, {"ok": True, "name": name,
                                         "enabled": op == "enable"})

        if op == "rotate":
            name = str(payload.get("name") or "").strip()
            row = adb_q("SELECT cred_hash FROM managers WHERE name=?", (name,))
            if not row:
                return self._send_json(404, {"error": f"纳管方不存在: {name}"})
            new_cred = payload.get("new_cred") or new_manager_credential()
            if not isinstance(new_cred, str) or len(new_cred) < 12:
                return self._send_json(400, {"error": "new_cred 长度须 ≥12"})
            adb_ex("UPDATE managers SET cred_hash=? WHERE name=?",
                   (hash_credential(new_cred), name))
            cache_manager_credential(name, new_cred)  # 心跳明文缓存同步新值（否则心跳带旧凭据 401）
            # D-v4-3：凭据同步红线已删——rotate 只改 managers 表（config.json
            # agent_token 已废）；使用方凭旧凭据的请求立即 401。
            self._audit(tool, name, "ok（新凭据打印一次）")
            return self._send_json(200, {"ok": True, "name": name,
                                         "credential": new_cred,
                                         "notice": "旧凭据立即失效；凭据仅本次响应返回一次"})

        if op == "remove":
            name = str(payload.get("name") or "").strip()
            if not adb_q("SELECT name FROM managers WHERE name=?", (name,)):
                return self._send_json(404, {"error": f"纳管方不存在: {name}"})
            if name == "default":
                return self._send_json(400, {"error":
                    "default 纳管方不可删除（首纳管方/自举依赖；disable 即可）"})
            adb_ex("DELETE FROM managers WHERE name=?", (name,))
            cache_manager_credential(name, "")  # 清运行期明文缓存
            self._audit(tool, name, "ok removed")
            return self._send_json(200, {"ok": True, "name": name})

        if op == "audit":
            name = (payload.get("name") or "").strip()
            # 批次五横向泄露收敛：非 root 纳管方强制 manager_name=自身
            #（请求任意 name 一律改写为 operator——不泄露他者审计）
            if not is_root:
                name = operator
            # 批次五修复：limit 非整数此前 ValueError 未捕获（ThreadingHTTPServer
            # 打印堆栈中断连接）——回 400 干净拒绝
            try:
                limit = max(1, min(int(payload.get("limit") or 100), 500))
            except (TypeError, ValueError):
                return self._send_json(400, {"error": "limit 必须为整数"})
            sql = "SELECT id, ts, manager_name, tool, command, result, duration_ms," \
                  " client_ip, request_id, stdout_digest FROM audit WHERE 1=1"
            args = []
            if name:
                sql += " AND manager_name=?"; args.append(name)
            for key, cond in (("from", "ts>=?"), ("to", "ts<=?")):
                if payload.get(key):
                    sql += f" AND {cond}"; args.append(payload[key])
            sql += " ORDER BY id DESC LIMIT ?"
            args.append(limit)
            rows = adb_q(sql, tuple(args))
            return self._send_json(200, {"items": [
                {"id": r["id"], "ts": r["ts"], "manager_name": r["manager_name"],
                 "tool": r["tool"], "command": r["command"], "result": r["result"],
                 "duration_ms": r["duration_ms"], "client_ip": r["client_ip"],
                 "request_id": r["request_id"],
                 "stdout_digest": r["stdout_digest"]} for r in rows]})

        if op == "show":
            # D-v4-3 R4 权限回显：五组配置完整返回，凭据材料（hash/明文）不回
            name = str(payload.get("name") or "").strip()
            rows = adb_q("SELECT name, cred_hash, permissions, hub_url, enabled,"
                         " created_at, last_seen FROM managers WHERE name=?", (name,))
            if not rows:
                return self._send_json(404, {"error": f"纳管方不存在: {name}"})
            row = rows[0]   # adb_q 返回列表（D-v4-3 修复：曾按单行下标访问崩 TypeError）
            perms = manager_permissions(name)
            lp = (perms or {}).get("log_policy") or {}
            lim = (perms or {}).get("limits") or {}
            return self._send_json(200, {
                "name": row["name"], "cred_type": "token",
                "permissions": perms, "limits": lim, "log_policy": lp,
                "hub_url": row["hub_url"] or "", "enabled": bool(row["enabled"]),
                "created_at": row["created_at"], "last_seen": row["last_seen"]})

        if op == "export":
            # D-v4-3 R4 人可读导出（凭据仅类型不含材料）
            # 批次五横向泄露收敛：非 root 仅导出自身
            if is_root:
                rows = adb_q("SELECT name, permissions, hub_url, enabled, created_at,"
                             " last_seen FROM managers ORDER BY name")
            else:
                rows = adb_q("SELECT name, permissions, hub_url, enabled, created_at,"
                             " last_seen FROM managers WHERE name=?", (operator,))
            out = []
            for r in rows:
                perms = manager_permissions(r["name"])
                lp = (perms or {}).get("log_policy") or {}
                lim = (perms or {}).get("limits") or {}
                out.append({"name": r["name"], "permissions": perms,
                            "limits": lim, "log_policy": lp,
                            "hub_url": r["hub_url"] or "",
                            "enabled": bool(r["enabled"]),
                            "created_at": r["created_at"],
                            "last_seen": r["last_seen"],
                            "cred_type": "token"})
            return self._send_json(200, {"managers": out,
                                         "notice": "凭据材料不含在内（仅哈希落库）；"
                                                   "修改后 /manager/import 回灌"})

        if op == "import":
            # D-v4-3 R4 批量回灌：逐条校验，非法行报错不中断
            items = payload.get("managers")
            if not isinstance(items, list):
                return self._send_json(400, {"error": "managers 必须为数组"})
            results = []
            for item in items:
                nm = str(item.get("name") or "").strip()
                if not nm:
                    results.append({"name": "", "ok": False, "error": "name 缺失"})
                    continue
                if not adb_q("SELECT name FROM managers WHERE name=?", (nm,)):
                    results.append({"name": nm, "ok": False,
                                    "error": "纳管方不存在（import 不新建，凭据须经 add）"})
                    continue
                perms = item.get("permissions")
                verr = validate_mgr_permissions(perms) if perms is not None else None
                if verr:
                    results.append({"name": nm, "ok": False, "error": verr})
                    continue
                adb_ex("UPDATE managers SET permissions=? WHERE name=?",
                       (json.dumps(perms, ensure_ascii=False)
                        if perms is not None else None, nm))
                results.append({"name": nm, "ok": True})
            ok_n = sum(1 for r in results if r["ok"])
            audit_record(operator, tool, f"{ok_n}/{len(results)}",
                         "ok import managers")
            return self._send_json(200, {"ok": True, "results": results})

        return self._send_json(404, {"error": f"未知管理操作: {op}"})

    # ---- /fetch（D-v3-9）：目标机本机 HTTP + 逐跳准入 ----

    def _fetch(self):
        payload = self._read_json()
        if not isinstance(payload, dict):
            return self._send_json(400, {"error": "请求体非法"})
        request_id = str(payload.get("request_id") or "")[:64]
        url = payload.get("url") or ""
        method = (payload.get("method") or "GET").upper()
        headers = payload.get("headers") or {}
        body = payload.get("body")
        try:
            timeout_s = max(1, min(int(payload.get("timeout_s") or 15), 60))
        except (TypeError, ValueError):
            timeout_s = 15
        if not url:
            return self._send_json(400, {"error": "url 必填"})
        # per-manager tool 族开关（fetch）
        reason = check_mgr_tool(self._mgr_perms, "fetch", self._mgr_default)
        if reason:
            return self._mgr_403("fetch", reason, f"{method} {url}")
        result = do_fetch(request_id, url, method, headers, body, timeout_s)
        # 执行明细留痕（spec：命令字段记 method+URL；无 token 明文）
        res_desc = (result.get('status_code') if result.get('status_code') is not None
                    else result.get('error_type'))
        log_execution(self._client_ip(), request_id, "http_fetch",
                      f"{method} {url}", f"result={res_desc}")
        audit_record(self._mgr_name, "fetch", f"{method} {url}",
                     f"ok result={res_desc}", result.get("elapsed_ms"))
        self._mgr_touch(self._mgr_name)
        self._send_json(200, result)

    # ---- /tunnel/open（D-v3-11）：出站数据连接池 + 目标锚定 127.0.0.1 ----

    def _tunnel_open(self):
        payload = self._read_json()
        if not isinstance(payload, dict):
            return self._send_json(400, {"error": "请求体非法"})
        tunnel_id = str(payload.get("tunnel_id") or "")
        port = payload.get("port")
        ttl_s = payload.get("ttl_seconds")
        hub_data_port = payload.get("hub_data_port")
        if not tunnel_id or not isinstance(port, int) \
                or not (1 <= port <= 65535):
            return self._send_json(400, {"error": "tunnel_id/port 非法"})
        # per-manager tool 族开关（tunnel）+ config-protected 形态复核（锚定目标不受
        # per-manager 影响——目标恒 127.0.0.1；此处仅控"能否开隧道"）
        reason = check_mgr_tool(self._mgr_perms, "tunnel", self._mgr_default)
        if reason:
            return self._mgr_403("tunnel", reason, f"TUNNEL OPEN port={port}")
        # 目标硬锚定（V1：无 target/address 维度；任何扩展字段一律忽略——
        # 隧道终点恒为本机回环，协议层面不存在"其他机器"选项）
        try:
            ttl_s = max(1, min(int(ttl_s or 1800), 86400))
        except (TypeError, ValueError):
            ttl_s = 1800
        okc, err = tunnels_register(tunnel_id, {"port": port, "ttl_s": ttl_s,
                                                "expires_at": time.time() + ttl_s,
                                                "conns": set(),
                                                "lock": threading.Lock(),
                                                "idle_conns": 0})
        if not okc:
            return self._send_json(200, {"accepted": False, "error": err})
        threading.Thread(target=tunnel_ttl_guard, args=(tunnel_id,),
                         daemon=True).start()
        if isinstance(hub_data_port, int) and 1 <= hub_data_port <= 65535:
            # 初始池 + 补池守护（agent→壳出站；agent 不新增任何 LISTENING 端口）
            # D-v4-3-SEC 批次二（P1-2）：hub_data_host 由壳随派活下发——
            # 跨主机部署时 127.0.0.1 不可达壳，必须用壳通告地址。
            # 优先级：派活体显式 host > 心跳协商缓存 > 127.0.0.1（同机兜底）。
            hub_host = payload.get("hub_data_host")
            if isinstance(hub_host, str) and hub_host.strip():
                set_hub_data_host(hub_host.strip())
            threading.Thread(target=_tunnel_pool_keeper,
                             args=(tunnel_id, hub_data_port),
                             daemon=True).start()
        log_execution(self._client_ip(), tunnel_id, "tcp_tunnel",
                      f"TUNNEL OPEN 127.0.0.1:{port} ttl={ttl_s}s",
                      "POOL START")
        audit_record(self._mgr_name, "tunnel",
                     f"TUNNEL OPEN 127.0.0.1:{port} ttl={ttl_s}s", "ok")
        self._mgr_touch(self._mgr_name)
        self._send_json(200, {"accepted": True, "tunnel_id": tunnel_id,
                              "port": port,
                              "agent_port": None,
                              "note": "数据连接由 agent 主动向壳 data_port 出站建立（无新增 LISTENING）"})

    # ---- /tunnel/close（D-v3-11）----

    def _tunnel_close(self):
        payload = self._read_json()
        if not isinstance(payload, dict):
            return self._send_json(400, {"error": "请求体非法"})
        tunnel_id = str(payload.get("tunnel_id") or "")
        if not tunnel_id:
            return self._send_json(400, {"error": "tunnel_id 必填"})
        closed = tunnel_close(tunnel_id)
        self._send_json(200, {"closed": bool(closed)})
