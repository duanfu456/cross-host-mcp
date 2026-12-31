# -*- coding: utf-8 -*-
"""
tools.py — 壳工具面 6+1 实现与 MCP 映射（cross-host-mcp 壳）

七工具（MCP tools/list 定义 + tools/call 分发）：
  hosts / fs_list / file_read / file_write / proc_exec / proc_start / proc_status

调用链（remote-tool-execution spec：服务端全链路强制，每步失败即停）：
  鉴权(auth) → 权限(permissions) → 拦截(interceptor) → 能力路由(scheduler)
  → 派活(AgentClient) → agent 复核 → 执行 → 审计终态

每工具入出参契约见 design Interfaces 1。账户并发作业上限在 proc_start 检查
（默认 3，账本=审计表中该账户 running 记录数不可靠 → 以"最近 60s 内成功 start
且未 cancel"简化计数不可行 → 改用壳侧内存计数 {account: {job_id}}，壳重启后
由 agent 侧作业上限兜底（D-v3-4 作业事实在 agent 侧））。
"""

import asyncio
import base64
import ipaddress
import json
import socket
import time
import urllib.parse
import uuid

from . import config
from . import db
from . import interceptor
from . import scheduler
from . import tunnels
from .permissions import (check_command, check_ip_allowed, check_path,
                         normalize_path, TOOL_KEYS)

# 每账户在途作业计数（壳侧轻量账本；agent 侧 max_concurrent_jobs 为第二道闸）
_ACCOUNT_JOBS = {}   # {username: set(job_id)} 并发账本（对账见 proc_status 终态）
_JOB_OWNERS = {}     # {job_id: (username, host)} 归属表（P1 链8：proc_status
                     # 读/取消他人作业拦截；终态释放时同步清理）


def tool_definitions():
    """MCP tools/list 的工具 schema 定义（name/description/inputSchema）。
    D-v4-3 R3：proc_exec/proc_start 的 tool 枚举放开（动态集，运行期按目标机
    capabilities 校验，schema 不再硬编码 enum）；新增 tools 查询工具。"""
    return [
        {"name": "hosts", "description": "列出已接入目标机与各自能力清单（含工具描述）",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "tools", "description": "列出目标机可用工具清单（name/desc/version/timeout，含自定义声明工具；按当前账户权限过滤）",
         "inputSchema": {"type": "object",
                         "properties": {"host": {"type": "string"}},
                         "required": ["host"]}},
        {"name": "fs_list", "description": "列出目标机目录内容",
         "inputSchema": {"type": "object",
                         "properties": {"host": {"type": "string"},
                                        "path": {"type": "string"}},
                         "required": ["host", "path"]}},
        {"name": "file_read", "description": "读取目标机文件（单次上限 1MB）",
         "inputSchema": {"type": "object",
                         "properties": {"host": {"type": "string"},
                                        "path": {"type": "string"}},
                         "required": ["host", "path"]}},
        {"name": "file_write", "description": "写目标机文件（默认不覆盖）",
         "inputSchema": {"type": "object",
                         "properties": {"host": {"type": "string"},
                                        "path": {"type": "string"},
                                        "content": {"type": "string"},
                                        "overwrite": {"type": "boolean"}},
                         "required": ["host", "path", "content"]}},
        {"name": "proc_exec", "description": "同步执行命令（tool 可选：目标机 capabilities 内任意工具名，含自定义声明工具；默认超时见工具 timeout_s，硬上限 120s）",
         "inputSchema": {"type": "object",
                         "properties": {"host": {"type": "string"},
                                        "command": {"type": "string"},
                                        "tool": {"type": "string"},
                                        "timeout_s": {"type": "integer"}},
                         "required": ["host", "command"]}},
        {"name": "proc_start", "description": "启动异步作业（返回 job_id 不阻塞；tool 可选：目标机 capabilities 内任意工具名）",
         "inputSchema": {"type": "object",
                         "properties": {"host": {"type": "string"},
                                        "command": {"type": "string"},
                                        "tool": {"type": "string"}},
                         "required": ["host", "command"]}},
        {"name": "proc_status", "description": "作业状态/增量日志/结果/取消",
         "inputSchema": {"type": "object",
                         "properties": {"host": {"type": "string"},
                                        "job_id": {"type": "string"},
                                        "action": {"type": "string",
                                                   "enum": ["status", "log",
                                                            "result", "cancel"]},
                                        "log_offset": {"type": "integer"}},
                         "required": ["host", "job_id"]}},
        {"name": "http_fetch",
         "description": "在目标机本机发 HTTP 请求验证其网页/服务（API 级；SSRF 防护）",
         "inputSchema": {"type": "object",
                         "properties": {"host": {"type": "string"},
                                        "url": {"type": "string"},
                                        "method": {"type": "string",
                                                   "enum": ["GET", "POST", "PUT",
                                                            "DELETE", "HEAD"]},
                                        "headers": {"type": "object"},
                                        "body": {"type": "string"},
                                        "timeout_s": {"type": "integer"}},
                         "required": ["host", "url"]}},
        {"name": "tcp_tunnel",
         "description": "开/关/列到目标机本机端口的动态反向隧道（AI 浏览器经壳访问目标机网页）",
         "inputSchema": {"type": "object",
                         "properties": {"host": {"type": "string"},
                                        "port": {"type": "integer"},
                                        "action": {"type": "string",
                                                   "enum": ["open", "close", "list"]},
                                        "tunnel_id": {"type": "string"}},
                         "required": ["host"]}},
    ]


class ToolError(Exception):
    """工具层错误（携带 MCP 错误码语义 + 审计四态）。"""

    def __init__(self, code, message, audit_status, rule=None, data=None):
        super().__init__(message)
        self.code = code                    # PERMISSION_DENIED / COMMAND_BLOCKED / EXEC_ERROR
        self.message = message
        self.audit_status = audit_status    # denied / blocked / error
        self.rule = rule
        self.data = data


def allowed_tools_for(effective_perms):
    """tools/list 按账户过滤：仅返回 allowed=true 的工具定义。

    help 为只读元信息工具（任何账户可调），不进权限矩阵：tools/list 恒不
    返回它（保持既有账户 tools/list 集合不变），调用走 dispatch 特判。
    """
    tools_on = (effective_perms or {}).get("tools") or {}
    return [d for d in tool_definitions() if tools_on.get(d["name"])]


def _validate_tool_enum(tool, caps=None):
    """tool 参数校验（D-v4-3 R3 枚举放开）：tool=None 合法（默认 shell）；
    有 capabilities 时校验 tool ∈ capabilities 动态集（不在 → EXEC_ERROR 附
    可用工具清单）；无 capabilities（早期校验）仅做基本形态检查。"""
    if tool is None:
        return None
    if caps is not None:
        avail = sorted(caps.keys())
        if tool not in caps:
            raise ToolError("EXEC_ERROR",
                            f"tool 不在该机 capabilities: {tool}（该机可用工具: "
                            f"{', '.join(avail) or '无'}）", "error")
        return None
    if not isinstance(tool, str) or not tool.strip():
        raise ToolError("EXEC_ERROR", f"非法 tool: {tool}", "error")


async def dispatch_tool(name, args, account, effective_perms, client_ip, agent_client):
    """tools/call 统一分发（async：派活为跨机 HTTP）。返回结果 dict。

    抛 ToolError 时由 server 层转 MCP 错误响应并落对应审计。
    """
    perms = effective_perms or {}
    tools_on = perms.get("tools") or {}
    username = account["username"]

    # ① 工具开关（未授权 → PERMISSION_DENIED，审计 denied）
    if name in ("help",):
        return _tool_help(args, perms, username)
    if name not in TOOL_KEYS or not tools_on.get(name):
        raise ToolError("PERMISSION_DENIED", f"工具未授权: {name}", "denied",
                        rule="工具开关未开启")

    if name == "hosts":
        return _tool_hosts(perms)
    if name == "tools":
        return _tool_tools(args, perms)
    if name == "help":
        return _tool_help(args, perms, username)
    if name == "fs_list":
        return await _tool_fs(args, perms, username, client_ip, agent_client, "list")
    if name == "file_read":
        return await _tool_fs(args, perms, username, client_ip, agent_client, "read")
    if name == "file_write":
        if (perms.get("read_write_level") or "ro") != "rw":
            raise ToolError("READ_ONLY_ACCOUNT", "账户为只读等级(ro)，禁止写文件",
                            "denied", rule="read_write_level=ro")
        return await _tool_fs(args, perms, username, client_ip, agent_client, "write")
    if name in ("proc_exec", "proc_start", "proc_status"):
        return await _tool_proc(name, args, perms, username, client_ip, agent_client)
    if name == "http_fetch":
        return await _tool_http_fetch(args, perms, username, client_ip, agent_client)
    if name == "tcp_tunnel":
        return await _tool_tcp_tunnel(args, perms, username, client_ip, agent_client)
    raise ToolError("EXEC_ERROR", f"未知工具: {name}", "error")


# ---- hosts：读 agents 表，返回白名单内目标机 + 能力清单 ----

def _tool_hosts(perms):
    """目标机清单（D-v4-3 R3：capabilities 每项带 desc 摘要——AI 读列表即懂）。"""
    allowed_hosts = perms.get("allowed_hosts") or []
    rows = db.q("SELECT hostname, os, capabilities_json, status, last_heartbeat"
                " FROM agents ORDER BY hostname")
    agents = []
    for r in rows:
        if allowed_hosts and r["hostname"] not in allowed_hosts:
            continue  # 白名单外目标机不出现
        try:
            caps = json.loads(r["capabilities_json"] or "{}")
        except (ValueError, TypeError):
            caps = {}
        agents.append({"hostname": r["hostname"], "os": r["os"],
                       "status": r["status"], "last_heartbeat": r["last_heartbeat"],
                       "capabilities": caps,
                       "tools": [{"name": k, "desc": (v or {}).get("desc", "")}
                                 for k, v in sorted(caps.items())]})
    return {"agents": agents}


def _tool_tools(args, perms):
    """D-v4-3 R3 tools MCP 工具：目标机工具清单（name/desc/version/timeout_s）。
    数据源 = 壳侧 agents 表 capabilities_json（心跳上报的最新快照）；离线目标机
    仍可查（快照为最近一次上报）。账户白名单过滤复用 route_check。"""
    host = args.get("host")
    if not host or not isinstance(host, str) or not host.strip():
        raise ToolError("EXEC_ERROR", "参数不合法：host 必填", "error")
    agent, err = scheduler.route_check(host, None, perms)
    if err:
        raise ToolError("EXEC_ERROR", err, "error", rule=err)
    try:
        caps = json.loads(agent["capabilities_json"] or "{}")
    except (ValueError, TypeError):
        caps = {}
    return {"host": host, "status": agent["status"], "tools": [
        {"name": k, "desc": (v or {}).get("desc", ""),
         "version": (v or {}).get("version", ""),
         "path": (v or {}).get("path", ""),
         "timeout_s": (v or {}).get("timeout_s", 120),
         "builtin": k not in ("tcp_tunnel", "http_fetch")
         and not (v or {}).get("declared")}
        for k, v in sorted(caps.items())]}


# ---- 文件工具：权限（路径白黑名单）→ 能力路由 → 派活 ----

async def _tool_fs(args, perms, username, client_ip, agent_client, op):
    host = args.get("host")
    path = args.get("path")
    if not host or not isinstance(path, str) or not path.strip():
        raise ToolError("EXEC_ERROR", "参数不合法：host 与 path 必填", "error")
    # ② 路径白黑名单（黑名单优先；Windows 目标机平台语义）
    reason = check_path(path, perms.get("allowed_paths"), perms.get("denied_paths"),
                        platform="windows")
    if reason:
        raise ToolError("PERMISSION_DENIED", f"{reason}: {path}", "denied", rule=reason)
    # ③ 能力路由四查
    agent, err = scheduler.route_check(host, None, perms)
    if err:
        raise ToolError("EXEC_ERROR", err, "error", rule=err)
    # ④ 派活
    if op == "list":
        okc, data, err2, _ = await agent_client.fs_list(agent, path)
    elif op == "read":
        okc, data, err2, _ = await agent_client.fs_read(agent, path)
    else:  # write
        content = args.get("content")
        if not isinstance(content, str):
            raise ToolError("EXEC_ERROR", "参数不合法：content 必填", "error")
        overwrite = bool(args.get("overwrite", False))
        payload_b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
        okc, data, err2, _ = await agent_client.fs_write(agent, path, payload_b64,
                                                         overwrite)
    if not okc:
        # D-v4-3 R6 目录整洁：调试落盘块已删（原块曾引用未导入符号必 NameError，
        # v3.1.1 临时改为不崩形态——本批移除落盘，失败信息已由 err2 全量回传）
        # agent 复核拒绝（recheck）→ PERMISSION_DENIED(agent-recheck)；其余 → EXEC_ERROR
        if err2 and err2.startswith("agent-recheck"):
            raise ToolError("PERMISSION_DENIED", err2, "denied", rule=err2)
        if data is not None and data.get("error") == "EXISTS_NO_OVERWRITE":
            raise ToolError("EXEC_ERROR", "目标文件已存在且未指定 overwrite"
                            "（EXISTS_NO_OVERWRITE）", "error")
        raise ToolError("EXEC_ERROR", err2 or "agent 调用失败", "error")
    return data


# ---- proc 工具：命令校验 → 拦截 → 路由 → 派活 ----

async def _tool_proc(name, args, perms, username, client_ip, agent_client):
    host = args.get("host")

    if name == "proc_status":
        job_id = args.get("job_id")
        if not host or not job_id:
            raise ToolError("EXEC_ERROR", "参数不合法：host 与 job_id 必填", "error")
        # D-v4-3-SEC 批次二（P1 链8）作业归属校验：非本账户创建的 job_id 一律
        # 拒读/拒取消——防枚举/读取他人作业日志（横向信息泄露）。
        # 归属表 _JOB_OWNERS 与并发账本 _ACCOUNT_JOBS 分离：账本在终态/cancel
        # 即释放（配额对账），归属表保留到终态对账或 cancel 完成——终态后的
        # status 查询仍放行（本账户作业查终态是合法路径）。
        owner = _JOB_OWNERS.get(job_id)
        if owner is None or owner[0] != username:
            raise ToolError("PERMISSION_DENIED",
                            "作业不存在或不属于当前账户（壳重启后历史作业 id 失效，"
                            "请用 proc_start 重新发起）",
                            "denied", rule="作业归属校验")
        agent, err = scheduler.route_check(host, None, perms)
        if err:
            raise ToolError("EXEC_ERROR", err, "error", rule=err)
        action = args.get("action") or "status"
        if action == "status":
            okc, data, err2, _ = await agent_client.job_status(agent, job_id)
        elif action == "log":
            offset = int(args.get("log_offset") or 0)
            okc, data, err2, _ = await agent_client.job_log(agent, job_id, offset)
        elif action == "result":
            okc, data, err2, _ = await agent_client.job_status(agent, job_id)
            if okc and data and data.get("state") in ("done", "killed_timeout",
                                                      "cancelled", "lost"):
                # 终态补拉全量日志作为 output
                okl, dlog, _, _ = await agent_client.job_log(agent, job_id, 0)
                if okl and dlog is not None:
                    data["output"] = dlog.get("chunk", "")
        elif action == "cancel":
            okc, data, err2, _ = await agent_client.job_cancel(agent, job_id)
            if okc:
                _ACCOUNT_JOBS.get(username, set()).discard(job_id)
                # 归属表保留（cancel 后 status 轮询终态仍需归属放行；
                # 终态对账时统一清理）
        else:
            raise ToolError("EXEC_ERROR", f"非法 action: {action}", "error")
        # D-v4-3-SEC 批次二（P1-3）配额终态对账：status/result 查到终态时同步
        # 释放账本——此前只有 cancel 释放，作业自然跑完后账本只增不减，
        # 账户 3 次 proc_start 自然终态后第 4 次永远「并发作业数达上限」。
        # 仅 status/result 生效：cancel 的响应体也含 state=cancelled，若同样
        # 命中会误 pop 归属表（cancel 后 status 轮询需归属放行）。
        if action in ("status", "result") and okc and isinstance(data, dict) \
                and data.get("state") in ("done", "killed_timeout",
                                          "cancelled", "lost"):
            _ACCOUNT_JOBS.get(username, set()).discard(job_id)
            _JOB_OWNERS.pop(job_id, None)  # 归属表同步清理（终态后不再可查）
        if not okc:
            if err2 and err2.startswith("agent-recheck"):
                raise ToolError("PERMISSION_DENIED", err2, "denied", rule=err2)
            raise ToolError("EXEC_ERROR", err2 or "agent 调用失败", "error")
        return data

    # proc_exec / proc_start：需要 command
    command = args.get("command")
    if not host or not isinstance(command, str) or not command.strip():
        raise ToolError("EXEC_ERROR", "参数不合法：host 与 command 必填", "error")
    tool = args.get("tool")

    # ② 命令白黑名单（默认拒绝；净化先行）
    reason = check_command(command, perms.get("allowed_commands"),
                           perms.get("denied_commands"))
    if reason:
        raise ToolError("PERMISSION_DENIED", reason, "denied", rule=reason)

    # ③ 高危拦截器（CRITICAL 一律拦；HIGH 按账户 high_level_action）
    rules = [{"id": r["id"], "pattern": r["pattern"], "level": r["level"],
              "enabled": r["enabled"], "description": r["description"]}
             for r in db.q("SELECT * FROM interceptor_rules")]
    hit = interceptor.check_command(command, rules,
                                    perms.get("high_level_action") or "block")
    if hit:
        raise ToolError("COMMAND_BLOCKED",
                        f"命中 {'CRITICAL' if hit['level'] == 'CRITICAL' else 'HIGH'} 级黑名单: "
                        f"{hit['description']}（规则 #{hit['id']}）",
                        "blocked", rule=f"#{hit['id']} {hit['level']} {hit['description']}")

    # ④ 能力路由四查（tool ∈ capabilities；D-v4-3 R3 枚举放开后仍按动态集校验）
    agent, err = scheduler.route_check(host, tool, perms)
    if err:
        raise ToolError("EXEC_ERROR", err, "error", rule=err)
    eff_tool = tool or scheduler.default_tool_for(agent)
    # D-v4-3 R3：tool ∈ 该机 capabilities 动态集校验（含自定义声明工具；
    # 不在集内 → EXEC_ERROR 附可用工具清单，不泄露未授权工具名）。
    # agent 是 sqlite3.Row（无 .get）——capabilities_json 现解析
    try:
        _caps = json.loads(agent["capabilities_json"] or "{}")
    except (ValueError, TypeError):
        _caps = {}
    _validate_tool_enum(eff_tool, _caps)

    if name == "proc_exec":
        timeout_s = args.get("timeout_s") or config.get("agent_timeout_s")
        try:
            timeout_s = int(timeout_s)
        except (TypeError, ValueError):
            timeout_s = 120
        timeout_s = max(1, min(timeout_s, 120))  # 上限 120s
        request_id = uuid.uuid4().hex[:16]
        okc, data, err2, _ = await agent_client.exec_sync(agent, request_id, eff_tool,
                                                          command, timeout_s)
        if not okc:
            if err2 and err2.startswith("agent-recheck"):
                raise ToolError("PERMISSION_DENIED", err2, "denied", rule=err2)
            raise ToolError("EXEC_ERROR", err2 or "agent 调用失败", "error")
        return data

    # proc_start：并发作业上限（默认 3/账户）→ 派活 job/start
    jobs = _ACCOUNT_JOBS.setdefault(username, set())
    max_jobs = int(config.get("max_concurrent_jobs_per_account", 3))
    if len(jobs) >= max_jobs:
        raise ToolError("EXEC_ERROR",
                        f"并发作业数达上限（{max_jobs}），请先完成或取消在途作业",
                        "error")
    job_id = uuid.uuid4().hex[:12]
    okc, data, err2, _ = await agent_client.job_start(agent, job_id, eff_tool, command)
    if not okc:
        if err2 and err2.startswith("agent-recheck"):
            raise ToolError("PERMISSION_DENIED", err2, "denied", rule=err2)
        if data is not None and data.get("accepted") is False:
            raise ToolError("EXEC_ERROR", "agent 侧并发作业已达上限", "error")
        raise ToolError("EXEC_ERROR", err2 or "agent 调用失败", "error")
    jobs.add(job_id)
    _JOB_OWNERS[job_id] = (username, host)  # 归属绑定（P1 链8）
    return {"job_id": job_id, "accepted": True}


# ============================================================
# http_fetch（D-v3-9，remote-http-access spec）
#
# 指令面/数据面分离（用户拍板）：检查 URL 准入（scheme/SSRF 黑名单）与权限，
# 不检查响应内容——响应体原样回传，零内容审查。
# URL 准入三条 + 逐跳重查（自审 V5 合入）：scheme http/https 白名单；
# 解析全部地址任一落 169.254.0.0/16 拒；主机名（去端口小写）含子串 metadata 拒；
# agent 侧逐跳（≤5）对每一跳重跑全部规则（壳侧查初始 URL 快速失败）。
# ============================================================

HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "HEAD")
HTTP_BODY_LIMIT = 1024 * 1024          # body ≤1MB
HTTP_HEADER_MAX_ITEMS = 20             # headers ≤20 项
HTTP_HEADER_VALUE_LIMIT = 2048         # 每项值 ≤2KB
DEFAULT_FETCH_TIMEOUT_S = 15


def check_url_policy(url):
    """URL 准入（壳侧前置；agent 侧逐跳复用同语义）。返回 None=通过；str=拒绝原因。

    1. scheme 白名单：仅 http/https（urllib.parse 小写化比对）；
    2. IP 黑名单：IP 字面量直接判定；域名 getaddrinfo 解析全部地址，任一落
       169.254.0.0/16 即拒（含云元数据端点 169.254.169.254）；
    3. 主机名黑名单：主机名（去端口、小写化）含子串 "metadata" 即拒。
    """
    if not isinstance(url, str) or not url.strip():
        return "URL 为空"
    try:
        parts = urllib.parse.urlsplit(url.strip())
    except ValueError:
        return "URL 解析失败"
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        return f"scheme 不在白名单: {scheme or '（无）'}（仅 http/https）"
    hostname = (parts.hostname or "").lower()
    if not hostname:
        return "URL 缺少主机名"
    if "metadata" in hostname:
        return f"主机名含 metadata 黑名单子串: {hostname}"
    # IP 字面量直接判定；域名解析全部地址逐个判定
    try:
        addrs = [hostname]
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            infos = socket.getaddrinfo(hostname, None)
            addrs = sorted({i[4][0] for i in infos})
        for a in addrs:
            try:
                ip = ipaddress.ip_address(a)
            except ValueError:
                continue
            if ip in ipaddress.ip_network("169.254.0.0/16"):
                return f"解析地址命中链路本地黑名单（169.254.0.0/16）: {a}"
    except OSError as e:
        return f"DNS 解析失败: {type(e).__name__}"
    return None


async def _tool_http_fetch(args, perms, username, client_ip, agent_client):
    host = args.get("host")
    url = args.get("url")
    if not host or not isinstance(url, str) or not url.strip():
        raise ToolError("EXEC_ERROR", "参数不合法：host 与 url 必填", "error")

    # ① method 枚举
    method = (args.get("method") or "GET").upper()
    if method not in HTTP_METHODS:
        raise ToolError("EXEC_ERROR",
                        f"非法 method: {args.get('method')}（允许 GET|POST|PUT|DELETE|HEAD）",
                        "error")

    # ② body 约束：仅 POST/PUT 允许；≤1MB
    body = args.get("body")
    if body is not None:
        if not isinstance(body, str):
            raise ToolError("EXEC_ERROR", "参数不合法：body 必须为字符串", "error")
        if method not in ("POST", "PUT"):
            raise ToolError("EXEC_ERROR",
                            f"GET/HEAD 不允许携带 body（method={method}）", "error")
        if len(body.encode("utf-8")) > HTTP_BODY_LIMIT:
            raise ToolError("EXEC_ERROR", "body 超过 1MB 上限", "error")

    # ③ headers 约束：≤20 项且每值 ≤2KB
    headers = args.get("headers")
    if headers is not None:
        if not isinstance(headers, dict):
            raise ToolError("EXEC_ERROR", "参数不合法：headers 必须为对象", "error")
        if len(headers) > HTTP_HEADER_MAX_ITEMS:
            raise ToolError("EXEC_ERROR",
                            f"headers 项数超过上限（≤{HTTP_HEADER_MAX_ITEMS}）", "error")
        for k, v in headers.items():
            if len(str(v).encode("utf-8")) > HTTP_HEADER_VALUE_LIMIT:
                raise ToolError("EXEC_ERROR",
                                f"header 值超过 2KB 上限: {k}", "error")

    # ④ timeout_s 钳制 [1, 60] 默认 15（越界钳制不报错——spec Scenario）
    timeout_s = args.get("timeout_s", DEFAULT_FETCH_TIMEOUT_S)
    try:
        timeout_s = int(timeout_s)
    except (TypeError, ValueError):
        raise ToolError("EXEC_ERROR", "参数不合法：timeout_s 必须为整数", "error")
    timeout_s = max(1, min(timeout_s, 60))

    # ⑤ URL 准入（壳侧前置快速失败；审计归因壳侧 url-policy）
    # D-v4-3-SEC 批次四（P2 性能）：getaddrinfo 是阻塞调用，此前直接跑在
    # async 事件循环内——慢 DNS 可拖住整个壳 5-30s。移入线程池执行。
    reason = await asyncio.to_thread(check_url_policy, url)
    if reason:
        raise ToolError("PERMISSION_DENIED", f"URL 准入拒绝: {reason}", "denied",
                        rule="url-policy")

    # ⑥ 能力路由四查（无 tool 解释器维度；命令白名单/拦截器不适用）
    agent, err = scheduler.route_check(host, None, perms)
    if err:
        raise ToolError("EXEC_ERROR", err, "error", rule=err)

    # ⑦ 派活：agent 在目标机本机执行（含逐跳准入）
    request_id = uuid.uuid4().hex[:16]
    okc, data, err2, _ = await agent_client.http_fetch(
        agent, request_id, url, method,
        {str(k): str(v) for k, v in (headers or {}).items()},
        body if body is not None else None, timeout_s)
    if not okc:
        if err2 and err2.startswith("agent-recheck"):
            raise ToolError("PERMISSION_DENIED", err2, "denied", rule=err2)
        raise ToolError("EXEC_ERROR", err2 or "agent 调用失败", "error")

    # ⑧ 结果归一（spec R3 错误语义）：
    #   redirect_blocked → PERMISSION_DENIED（denied）
    #   其余 error_type（connect_refused/timeout/dns_error/ssl_error）
    #   是有效测试结论 → 正常返回体（审计 ok，由 server 层统一落）
    if data.get("error_type") == "redirect_blocked":
        raise ToolError("PERMISSION_DENIED",
                        data.get("message") or "重定向跳入准入黑名单",
                        "denied", rule="redirect_blocked")
    if data.get("error_type") == "too_many_redirects":
        raise ToolError("EXEC_ERROR",
                        f"重定向跳数超限（>{data.get('max_redirects', 5)}）", "error")
    return data


# ============================================================
# tcp_tunnel（D-v3-11，tcp-tunnel-access spec）
#
# 指令面完整安检 / 数据面零拦截（用户拍板）：open 走完整安检链（开关→host
# 白名单→route_check→端口白名单→限额）；隧道内字节流壳与 agent 双向透传
# 零解析零拦截。目标硬锚定 agent 本机 127.0.0.1:<port>（无 target 维度，
# 堵内网跳板）。审计仅 open/close/expire 三类事件，流经内容不进审计。
# ============================================================

ROUTE_DESC = {
    "direct": "AI 已获目标机直连地址，该端口对 AI 网络可达（direct 模式暴露面明示）",
    "via_hub": "AI 仅见壳临时端口，目标机地址未披露（via_hub 透传）",
}


def _tunnel_route_decide(host, port, agent_row):
    """路由决策（在准入全部通过之后执行；可达性不构成拒绝理由）。

    返回 (route, direct_url|None)。direct：壳零中转零隧道实体，返回目标机
    直连地址（agent_url 解析 IP）；via_hub：壳开临时端口透传；auto：对
    目标机转发端口 TCP connect 探测 2s，按 (host, port) 缓存 300s。
    """
    cfg_route = str(config.get("tunnel_route", "via_hub")).lower()
    direct_url = None
    agent_ip = None
    try:
        parts = urllib.parse.urlsplit(agent_row["agent_url"] or "")
        agent_ip = parts.hostname or ""
    except ValueError:
        agent_ip = ""
    direct_url = f"http://{agent_ip}:{port}"

    if cfg_route == "direct":
        return "direct", direct_url
    if cfg_route == "via_hub":
        return "via_hub", None

    # auto：探测一次，(host, port) 缓存 300s
    key = (host, port)
    now = time.time()
    cached = _AUTO_PROBE_CACHE.get(key)
    if cached is not None and now < cached[0] + 300:
        route = cached[1]
    else:
        route = _probe_target(agent_ip, port)
        _AUTO_PROBE_CACHE[key] = (now, route)
    if route == "direct":
        return "direct", direct_url
    return "via_hub", None


_AUTO_PROBE_CACHE = {}  # {(host, port): (probed_at, route)}


def _probe_target(ip, port, timeout_s=2.0):
    """壳→目标机端口 TCP connect 探测（auto 模式；失败按 via_hub）。"""
    if not ip:
        return "via_hub"
    try:
        s = socket.create_connection((ip, int(port)), timeout=timeout_s)
        s.close()
        return "direct"
    except OSError:
        return "via_hub"


async def _tool_tcp_tunnel(args, perms, username, client_ip, agent_client):
    action = (args.get("action") or "open").lower()
    if action not in ("open", "close", "list"):
        raise ToolError("EXEC_ERROR",
                        f"非法 action: {args.get('action')}（允许 open|close|list）",
                        "error")
    host = args.get("host")
    if not host:
        raise ToolError("EXEC_ERROR", "参数不合法：host 必填", "error")

    # ---- close / list：无需端口白名单与限额 ----
    if action == "close":
        tunnel_id = args.get("tunnel_id")
        if not tunnel_id:
            raise ToolError("EXEC_ERROR", "参数不合法：close 需携带 tunnel_id", "error")
        entry = tunnels.get_tunnel(tunnel_id)
        if entry is None:
            raise ToolError("EXEC_ERROR", f"隧道不存在或已回收: {tunnel_id}", "error")
        if entry["owner_account"] != username:
            raise ToolError("PERMISSION_DENIED", "非本账户隧道，禁止关闭",
                            "denied", rule="隧道归属校验")
        # 指令 agent 关本地连接（双向：agent 侧可能已先过期，失败不回滚壳侧回收）
        okc, _, err2, _ = await agent_client.tunnel_close_by_host(
            entry["agent"], tunnel_id)
        tunnels.unregister(tunnel_id)
        return {"closed": True, "tunnel_id": tunnel_id,
                "agent_closed": bool(okc),
                "note": None if okc else f"agent 侧关闭失败（已过期？）: {err2}"}

    if action == "list":
        items = [{"tunnel_id": t["tunnel_id"], "agent": t["agent"],
                  "agent_port": t["agent_port"], "hub_port": t["hub_port"],
                  "route": t["route"],
                  "ttl_s": t["ttl_s"],
                  "created_at": t["created_at"],
                  "last_active": t.get("last_active_iso"),
                  "expires_in_s": max(0, int(t["expires_at"] - time.time()))}
                 for t in tunnels.tunnels_for_account(username)]
        return {"tunnels": items, "count": len(items)}

    # ---- open：完整安检链 ----
    port = args.get("port")
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise ToolError("EXEC_ERROR", "参数不合法：port 必须为整数", "error")
    if not (1 <= port <= 65535):
        raise ToolError("EXEC_ERROR", "参数不合法：port 须在 1-65535", "error")

    # ②③ host 白名单（账户权限层已查，route_check 防御性复查含存在/在线/disabled）
    agent, err = scheduler.route_check(host, None, perms)
    if err:
        raise ToolError("EXEC_ERROR", err, "error", rule=err)

    # ④ 目标端口白名单（壳级 tunnel_allowed_ports，默认空=拒一切）
    allowed_ports = config.get("tunnel_allowed_ports") or []
    if not allowed_ports:
        raise ToolError("PERMISSION_DENIED",
                        "目标端口白名单为空，默认拒绝一切端口（管理员配置 tunnel_allowed_ports 后开放）",
                        "denied", rule="端口白名单为空")
    if port not in [int(p) for p in allowed_ports]:
        raise ToolError("PERMISSION_DENIED",
                        f"端口 {port} 不在目标端口白名单", "denied", rule="端口白名单")

    # ⑤ 限额（全局 32 / 单账户 4 / 单 agent 8）
    quota_err = tunnels.check_quota(username, host)
    if quota_err:
        raise ToolError("EXEC_ERROR", quota_err, "error")

    # ⑥ 路由决策（准入全通过后执行；不可达不构成拒绝理由）
    # D-v4-3-SEC 批次四（P2 性能）：auto 路由的 _probe_target 是 2s 阻塞
    # connect——移入线程池（事件循环不被拖住）。
    ttl_s = args.get("ttl_s")
    if ttl_s is None:
        ttl_s = int(config.get("tunnel_ttl_s", 1800))
    try:
        ttl_s = max(1, min(int(ttl_s), 86400))
    except (TypeError, ValueError):
        ttl_s = int(config.get("tunnel_ttl_s", 1800))
    route, direct_url = await asyncio.to_thread(
        _tunnel_route_decide, host, port, agent)

    if route == "direct":
        # direct：壳零中转零隧道实体，不建隧道不占限额，agent 未被调用
        # （注册表无条目；全额审计由 server 层落 tunnel_open ok）
        return {"route": "direct", "tunnel_url": direct_url,
                "tunnel_id": None, "ttl_seconds": ttl_s,
                "route_desc": ROUTE_DESC["direct"]}

    # via_hub：注册表占位（先注册占限额，agent 拒绝/不可达时回滚）→ 指令 agent
    tunnel_id = tunnels.new_tunnel_id()
    tunnels.register(tunnel_id, host, ttl_s, username, time.time() + ttl_s)
    try:
        # 壳侧双动态端口：hub_port（AI 入站，tunnel_url）+ data_port（agent 出站数据连接）
        hub_port, data_port = tunnels.open_relay(tunnel_id)
        tunnels.set_ports(tunnel_id, hub_port, data_port)
        okc, data, err2, _ = await agent_client.tunnel_open(
            agent, tunnel_id, port, ttl_s, data_port,
            hub_data_host=tunnels.advertise_host())
        if not okc:
            raise ToolError("EXEC_ERROR",
                            err2 or "agent /tunnel/open 失败", "error")
        if not data or not data.get("accepted"):
            raise ToolError("EXEC_ERROR",
                            f"目标机隧道数达上限（agent 活动表满）"
                            f": {(data or {}).get('error')}", "error")
        agent_port = data.get("agent_port")
        tunnels.get_tunnel(tunnel_id)["agent_port"] = agent_port
    except ToolError:
        tunnels.unregister(tunnel_id)  # 回滚占位（关双端口+清池）
        raise
    except Exception as e:
        tunnels.unregister(tunnel_id)
        raise ToolError("EXEC_ERROR", f"隧道建立失败: {type(e).__name__}", "error")

    hub_host = tunnels.advertise_host()
    return {"tunnel_id": tunnel_id,
            "tunnel_url": f"http://{hub_host}:{hub_port}",
            "ttl_seconds": ttl_s, "route": "via_hub",
            "route_desc": ROUTE_DESC["via_hub"]}


# ============================================================
# help 工具（D-v3-8）：两层渐进式披露 + 动态状态注入
#
# 数据源单点维护：HELP_DOCS（静态文档）+ get_help(topic, dynamic_status)。
# admin_api 的 /api/help 直接 import 复用，禁止两份文档。
# help 不含任何凭据/agent token（安全约束：只读元信息）。
# ============================================================

# 工具一句话用途（目录层 a 段；9 个权限矩阵工具 + help 自身）
HELP_TOOL_ONE_LINERS = {
    "hosts": "列出当前账户白名单内已注册目标机与各自解释器能力清单（调用前先看这台机器有什么可用）",
    "fs_list": "列出目标机某目录内容（文件名/类型/大小/修改时间）",
    "file_read": "读取目标机文件内容（单次上限 1MB，超出截断）",
    "file_write": "写目标机文件（默认已存在即拒，overwrite=true 才覆盖；需账户 rw 等级）",
    "proc_exec": "同步执行命令并等待返回（上限 120 秒；短命令用这个）",
    "proc_start": "启动异步作业，立即返回 job_id 不阻塞（长任务/构建用这个）",
    "proc_status": "查询作业：状态/增量日志(offset)/终态结果/取消，四选一 action",
    "http_fetch": "在目标机本机发 HTTP 请求（GET/POST 等），API 级验证目标机网页/服务；连接失败是有效测试结论",
    "tcp_tunnel": "开/关/列到目标机本机端口的动态反向隧道，AI 用自己浏览器经壳访问目标机网页（渲染/截图）",
    "help": "本工具：无参返回目录层（工具清单+当前账户动态状态），topic=工具名或专题名返回详情文档",
}

# 详情层静态文档 {topic: markdown 文本}
HELP_DOCS = {
    "fs_list": """# fs_list — 列出目标机目录内容

## 参数表
| 名称 | 类型 | 必填 | 说明 |
|---|---|---|---|
| host | string | 是 | 目标机主机名（先用 hosts 查可用机器） |
| path | string | 是 | 目标机上的绝对路径（须在账户路径白名单内，白名单空=不限，黑名单仍生效） |

## 调用示例
```json
{"name": "fs_list", "arguments": {"host": "win-build-01", "path": "D:\\data"}}
```
```json
{"name": "fs_list", "arguments": {"host": "win-build-01", "path": "D:\\projects\\app"}}
```
```json
{"name": "fs_list", "arguments": {"host": "linux-box", "path": "/var/log"}}
```

## 错误与常见拒绝原因（审计四态）
- `PERMISSION_DENIED`（denied）：路径不在白名单 / 命中黑名单
- `PERMISSION_DENIED`（denied，rule 含 agent-recheck）：agent 侧路径边界复核拒绝
- `EXEC_ERROR`（error）：agent offline / host 不在账户白名单 / unknown host / 目标机 offline / 参数不合法（host 或 path 缺失）

## 注意事项
- 路径比较用归一化形态（resolve `..`、统一分隔符、Windows 大小写不敏感），`..` 穿越出白名单会被拒。
- 返回 entries 数组：`{name, type(file/dir), size, mtime}`。
""",
    "file_read": """# file_read — 读取目标机文件

## 参数表
| 名称 | 类型 | 必填 | 说明 |
|---|---|---|---|
| host | string | 是 | 目标机主机名 |
| path | string | 是 | 文件绝对路径（受路径白黑名单与 agent 路径边界双重约束） |

## 调用示例
```json
{"name": "file_read", "arguments": {"host": "win-build-01", "path": "D:\\data\\config.ini"}}
```
```json
{"name": "file_read", "arguments": {"host": "win-build-01", "path": "D:\\logs\\app.log"}}
```
```json
{"name": "file_read", "arguments": {"host": "linux-box", "path": "/etc/hostname"}}
```

## 错误与常见拒绝原因
- `PERMISSION_DENIED`（denied）：路径不在白名单 / 命中黑名单 / agent-recheck
- `EXEC_ERROR`（error）：文件不存在 / 超过 1MB 截断（返回 truncated=true）/ 目标机 offline
- 只读等级（ro）账户可正常调用（读不受 ro/rw 限制）

## 注意事项
- 单次读取上限 1MB，更大文件返回前 1MB 且 `truncated: true`；大文件建议分片（agent 侧无续读偏移）。
- 返回 `{content_base64, truncated}`（二进制安全）；文本可自行 base64 解码。
""",
    "file_write": """# file_write — 写目标机文件

## 参数表
| 名称 | 类型 | 必填 | 说明 |
|---|---|---|---|
| host | string | 是 | 目标机主机名 |
| path | string | 是 | 目标文件绝对路径 |
| content | string | 是 | 要写入的文本内容（UTF-8） |
| overwrite | boolean | 否 | 默认 false：文件已存在即拒（EXISTS_NO_OVERWRITE）；true 才覆盖 |

## 调用示例
```json
{"name": "file_write", "arguments": {"host": "win-build-01", "path": "D:\\data\\out.txt", "content": "hello"}}
```
```json
{"name": "file_write", "arguments": {"host": "win-build-01", "path": "D:\\data\\out.txt", "content": "v2", "overwrite": true}}
```
```json
{"name": "file_write", "arguments": {"host": "linux-box", "path": "/tmp/notes.md", "content": "# 标题\n正文"}}
```

## 错误与常见拒绝原因
- `READ_ONLY_ACCOUNT`（denied）：账户读写等级为 ro——**file_write 必须账户 rw 等级**（readonly 模板默认 ro）
- `PERMISSION_DENIED`（denied）：路径不在白名单 / 黑名单 / agent-recheck
- `EXEC_ERROR`（error）：`EXISTS_NO_OVERWRITE`（目标已存在且未指定 overwrite）/ 目标机 offline

## 注意事项
- 默认不覆盖是防误写；确认要覆盖时显式传 `overwrite: true`。
- 审计 command_line 只记 `host/path/overwrite`，不记写入全文。
""",
    "proc_exec": """# proc_exec — 同步执行命令（≤120 秒）

## 参数表
| 名称 | 类型 | 必填 | 说明 |
|---|---|---|---|
| host | string | 是 | 目标机主机名 |
| command | string | 是 | 命令文本（先过命令白黑名单，再过高危拦截器 CRITICAL/HIGH，再由 agent 复核） |
| tool | string | 否 | 解释器：pwsh / cmd / python / bash / git / node；缺省按目标机默认（Windows pwsh 优先，无则 cmd） |
| timeout_s | integer | 否 | 同步超时秒数，上限 120（超过按 120 钳制）；超时 kill 进程并返回 timed_out=true |

## 调用示例
```json
{"name": "proc_exec", "arguments": {"host": "win-build-01", "command": "git status", "tool": "git", "timeout_s": 30}}
```
```json
{"name": "proc_exec", "arguments": {"host": "win-build-01", "command": "Get-ChildItem D:\\data | Measure-Object", "tool": "pwsh"}}
```
```json
{"name": "proc_exec", "arguments": {"host": "win-build-01", "command": "python -c \"print('你好')\"", "tool": "python"}}
```

## 错误与常见拒绝原因
- `PERMISSION_DENIED`（denied）：命令不在白名单（首词不匹配）/ 命中命令黑名单
- `PERMISSION_DENIED`（denied，rule 含 agent-recheck）：agent 侧命令黑名单复核拒绝
- `COMMAND_BLOCKED`（blocked）：命中 CRITICAL 一律拦 / HIGH 级且账户 high_level_action=block
- `EXEC_ERROR`（error）：agent offline / unknown host / host 不在账户白名单 / 目标机 offline / tool 不在该机 capabilities（unsupported tool on host）/ 非法 tool 枚举 / 执行出错
- 超时不是错误：正常返回且 `timed_out: true`

## 注意事项
- **同步上限 120 秒**：更长任务用 proc_start（作业模式）。
- 命令白名单只匹配**首词**（净化展开 `$()`/反引号后取首词），`git status` 白名单含 "git" 即放行；
  链式命令（`&`/`|` 后半段）不在首词匹配范围，由 CRITICAL/HIGH 拦截器兜底——纵深非沙箱。
- 中文输出：agent 显式解码（UTF-8 优先 → GBK 兜底 → errors=replace 保底），不抛异常。
""",
    "proc_start": """# proc_start — 启动异步作业（返回 job_id 不阻塞）

## 参数表
| 名称 | 类型 | 必填 | 说明 |
|---|---|---|---|
| host | string | 是 | 目标机主机名 |
| command | string | 是 | 命令文本（校验链同 proc_exec） |
| tool | string | 否 | 解释器：pwsh / cmd / python / bash / git / node；缺省按目标机默认 |

## 调用示例
```json
{"name": "proc_start", "arguments": {"host": "win-build-01", "command": "python build.py", "tool": "python"}}
```
```json
{"name": "proc_start", "arguments": {"host": "win-build-01", "command": "npm run build", "tool": "cmd"}}
```
```json
{"name": "proc_start", "arguments": {"host": "linux-box", "command": "bash long_task.sh"}}
```

## 错误与常见拒绝原因
- `EXEC_ERROR`（error）：账户并发作业数达上限（壳侧默认 3/账户，先完成或 cancel 在途作业）；
  agent 侧并发上限满时受理拒绝（accepted=false）
- 其余同 proc_exec（白名单/拦截/路由/复核拒绝）

## 注意事项
- 返回 `{job_id, accepted: true}`；随后用 proc_status 轮询（见 help topic=jobs 完整教程）。
- 作业总超时默认 120 分钟（agent 侧 job_timeout_minutes 配置），超时 kill 落 killed_timeout 终态。
- 作业事实存 agent 侧（jobs/<job_id>.log），壳重启不丢；agent 重启后终态仍可查（lost 除外）。
""",
    "proc_status": """# proc_status — 作业状态/增量日志/结果/取消

## 参数表
| 名称 | 类型 | 必填 | 说明 |
|---|---|---|---|
| host | string | 是 | 目标机主机名 |
| job_id | string | 是 | proc_start 返回的作业 id |
| action | string | 否 | status（默认，查状态）/ log（增量拉日志）/ result（终态+全量输出）/ cancel（kill 进程树） |
| log_offset | integer | 否 | action=log 时的字节偏移（上次返回的 next_offset），0=从头 |

## 调用示例
```json
{"name": "proc_status", "arguments": {"host": "win-build-01", "job_id": "a1b2c3d4e5f6", "action": "log", "log_offset": 1024}}
```
```json
{"name": "proc_status", "arguments": {"host": "win-build-01", "job_id": "a1b2c3d4e5f6", "action": "status"}}
```
```json
{"name": "proc_status", "arguments": {"host": "win-build-01", "job_id": "a1b2c3d4e5f6", "action": "cancel"}}
```

## 错误与常见拒绝原因
- `EXEC_ERROR`（error）：host 与 job_id 必填缺失 / 非法 action / 作业不存在 / agent 不可达
- `PERMISSION_DENIED`（denied，agent-recheck）：agent 复核拒绝（罕见，作业已受理后基本不出现）

## 注意事项
- 作业状态机：running → done / killed_timeout / cancelled / lost（agent 重启且落盘终态缺失时）。
- action=log 返回 `{chunk, next_offset, done}`：**用 next_offset 做下次偏移实现增量拉取**，勿重复消费。
- action=result 终态时自动补拉全量日志作为 output 字段。
- 取消后壳侧在途作业计数同步释放。
""",
    "http_fetch": """# http_fetch — 在目标机本机发 HTTP（API 级验证）

## 参数表
| 名称 | 类型 | 必填 | 说明 |
|---|---|---|---|
| host | string | 是 | 目标机主机名（请求由该机 agent 在**目标机本机**发起，`127.0.0.1` 才有意义） |
| url | string | 是 | 完整 URL（仅 http/https；仅 http|https 白名单，SSRF 黑名单防护） |
| method | string | 否 | GET（默认）/ POST / PUT / DELETE / HEAD |
| headers | object | 否 | 自定义请求头（≤20 项，每值 ≤2KB） |
| body | string | 否 | 请求体（≤1MB，**仅 POST/PUT** 允许携带） |
| timeout_s | integer | 否 | 超时秒数，钳制 [1,60]，默认 15 |

## 调用示例
```json
{"name": "http_fetch", "arguments": {"host": "win-build-01", "url": "http://127.0.0.1:8080/"}}
```
```json
{"name": "http_fetch", "arguments": {"host": "win-build-01", "url": "http://127.0.0.1:8080/api/deploy", "method": "POST", "headers": {"Content-Type": "application/json"}, "body": "{\\"env\\":\\"test\\",\\"tag\\":\\"v1.2.3\\"}"}}
```
```json
{"name": "http_fetch", "arguments": {"host": "win-build-01", "url": "http://127.0.0.1:9701/ping", "method": "GET", "timeout_s": 5}}
```

## 返回结构
- 成功：`{status_code, reason, headers(摘要), headers_total, body(≤32KB), truncated, elapsed_ms, final_url, redirects}`
- 连接类结论（**不是错误**）：`{status_code: null, error_type, message}`——error_type ∈
  `connect_refused`（端口没开/服务没起）/ `timeout` / `dns_error` / `ssl_error`。
  **这些是有效测试结论**（"服务没起"正是要验证的答案），正常返回不走错误形态。

## 错误与常见拒绝原因
- `PERMISSION_DENIED`（denied，rule=url-policy）：URL 准入拒绝——非 http/https scheme、
  解析地址落 169.254.0.0/16（云元数据）、主机名含 metadata 子串
- `PERMISSION_DENIED`（denied，rule=redirect_blocked）：重定向逐跳重查（≤5 跳），
  任一跳新 URL 命中准入规则即终止——开放重定向跳入元数据地址会被第 2 跳拦下
- `EXEC_ERROR`（error）：参数不合法（缺 host/url / 非法 method / GET 带 body / body 超 1MB /
  headers 超限）/ 重定向跳数超限 / agent offline / host 不在账户白名单
- `PERMISSION_DENIED`（denied）：http_fetch 工具开关未开启

## 注意事项
- **API 级验证**：状态码/响应头摘要/响应体/耗时；浏览器渲染级验证用 tcp_tunnel。
- 响应体原样回传不做内容审查（数据面零拦截）；上限 32KB，超出 truncated=true。
- 重定向由 agent 手动逐跳跟随（每跳重跑全部准入规则），≤5 跳。
- command_line 审计字段记 `METHOD url`，可按 URL 追溯每次验证。
""",
    "tcp_tunnel": """# tcp_tunnel — 到目标机本机端口的动态反向隧道

## 参数表
| 名称 | 类型 | 必填 | 说明 |
|---|---|---|---|
| host | string | 是 | 目标机主机名 |
| port | integer | open 必填 | 目标机**本机**端口（1-65535；隧道终点恒为目标机 127.0.0.1，无 target/address 参数） |
| action | string | 否 | open（默认）/ close / list |
| tunnel_id | string | close 必填 | 要关闭的隧道 id（仅能关**自己名下**的） |

## 调用示例
```json
{"name": "tcp_tunnel", "arguments": {"host": "win-build-01", "port": 8080}}
```
```json
{"name": "tcp_tunnel", "arguments": {"action": "close", "host": "win-build-01", "tunnel_id": "a1b2..."}}
```
```json
{"name": "tcp_tunnel", "arguments": {"action": "list", "host": "win-build-01"}}
```

## 使用流程
1. `open` → 返回 `{tunnel_id, tunnel_url, ttl_seconds, route, route_desc}`；
2. 用你的浏览器（Playwright）访问 `tunnel_url`——等价于访问目标机 `127.0.0.1:<port>`；
   可渲染 JS、截图、交互（http_fetch 做不到的事）；
3. 用完 `close` 主动关；或闲置 `ttl_seconds` 秒后自动回收（滑动续期）。

## 返回与语义
- `route=via_hub`（**默认**）：AI 仅见壳临时端口，目标机地址未披露；
- `route=direct`（管理员显式配置 tunnel_route=direct/auto 且探测可达才有）：响应附
  route_desc **警示**"AI 已获目标机直连地址"；direct 全额审计可查"何时向谁披露了哪个地址"。
- **TTL 滑动续期**：默认 1800s（30 分钟）——透传链路每有字节流动双侧重置存活时间
  （idle 语义）；持续使用不断链，连续 30 分钟完全空闲才回收（审计 tunnel_expire）。

## 限额与拒绝原因
- 端口白名单：壳级 `tunnel_allowed_ports` **默认空 = 拒绝一切端口**；管理员配置如
  `[80, 443, 3000, 8080, 8081, 5000, 8000]` 后才可开对应端口
- `PERMISSION_DENIED`（denied）：开关未开 / 端口不在白名单 / close 他人隧道
- `EXEC_ERROR`（error）：限额超限（全局 32 / 单账户 4 / 单目标机 8）/
  agent offline / 隧道不存在
- 审计三类事件：tunnel_open / tunnel_close / tunnel_expire（含 owner_account/tunnel_id/
  route/host/port；**隧道内字节流内容不进审计**——数据面零拦截语义）

## 注意事项
- 壳重启后隧道全失效（纯内存态）；agent 侧由各自 TTL 守护自然过期。
- close 校验归属：非本账户隧道 PERMISSION_DENIED；list 只见自己名下。
""",
    "hosts": """# hosts — 列出白名单内目标机与能力清单

## 参数表
| 名称 | 类型 | 必填 | 说明 |
|---|---|---|---|
| （无参数） | - | - | 直接空对象调用 |

## 调用示例
```json
{"name": "hosts", "arguments": {}}
```
```json
{"name": "hosts", "arguments": {}}
```
```json
{"name": "hosts", "arguments": {}}
```

## 返回结构
`{agents: [{hostname, os, status(online/offline/disabled), last_heartbeat, capabilities: {tool: {path, version?}}}]}`

## 错误与常见拒绝原因
- `PERMISSION_DENIED`（denied）：hosts 工具开关未开启（readonly 模板默认开启）

## 注意事项
- 只返回当前账户 allowed_hosts 白名单内的目标机（白名单空=不限，返回全部）。
- capabilities 是 agent 注册时 shutil.which 实测探测结果——**调 proc_exec 前先看目标机有没有你要的 tool**。
- status=offline 的机器派活会 EXEC_ERROR(agent offline)；disabled 由管理员在管理页手动禁用。
""",
    "help": """# help — 本工具（两层渐进式披露）

## 参数表
| 名称 | 类型 | 必填 | 说明 |
|---|---|---|---|
| topic | string | 否 | 缺省=目录层（工具清单+动态状态+可用 topic）；传工具名或专题名（jobs/auth/errors）=详情层 |

## 调用示例
```json
{"name": "help", "arguments": {}}
```
```json
{"name": "help", "arguments": {"topic": "proc_exec"}}
```
```json
{"name": "help", "arguments": {"topic": "jobs"}}
```

## 错误与常见拒绝原因
- 无。help 任何账户可调（只读元信息，不含凭据）；无效 topic 回退目录层并提示。

## 注意事项
- 详情层文档是静态内容，目录层动态段（账户/权限/在线目标机）每次实时查库。
""",
    # ---- 专题 ----
    "jobs": """# 专题：作业模式（proc_start → proc_status）长任务教程

## 什么时候用作业模式
proc_exec 同步等待最多 120 秒；构建、测试、日志跟踪等**超过 2 分钟**的任务一律走
proc_start（立即返回 job_id，不占连接）+ proc_status 轮询。

## 完整流程（以 30 分钟构建作业为例）

### 第 1 步：启动作业
```json
{"name": "proc_start", "arguments": {"host": "win-build-01", "command": "python build_all.py --release", "tool": "python"}}
```
返回：`{"job_id": "a1b2c3d4e5f6", "accepted": true}`

### 第 2 步：轮询状态 + 增量拉日志
每隔 30~60 秒拉一次增量日志（记住上次返回的 next_offset）：
```json
{"name": "proc_status", "arguments": {"host": "win-build-01", "job_id": "a1b2c3d4e5f6", "action": "log", "log_offset": 0}}
```
返回：`{"chunk": "...新增输出...", "next_offset": 4096, "done": false}`——下次把
log_offset 换成 4096，只拿新增部分，不重复消费。

### 第 3 步：判断终态
```json
{"name": "proc_status", "arguments": {"host": "win-build-01", "job_id": "a1b2c3d4e5f6", "action": "status"}}
```
state 取值：
- `running`：继续轮询
- `done`：正常结束（看 exit_code 是否为 0）
- `killed_timeout`：超过作业总超时（默认 120 分钟，agent 侧 job_timeout_minutes）被 kill
- `cancelled`：被 proc_status action=cancel 取消
- `lost`：agent 重启且落盘终态缺失（作业文件在磁盘则仍能报终态）

### 第 4 步：取终态全量输出
```json
{"name": "proc_status", "arguments": {"host": "win-build-01", "job_id": "a1b2c3d4e5f6", "action": "result"}}
```
终态时自动补拉全量日志作为 output 字段，无需手动按 offset 拼接。

### 中途取消
```json
{"name": "proc_status", "arguments": {"host": "win-build-01", "job_id": "a1b2c3d4e5f6", "action": "cancel"}}
```
kill 作业进程树，状态落 cancelled，壳侧并发计数同步释放。

## 并发上限
- 壳侧：每账户默认 3 个在途作业（max_concurrent_jobs_per_account），超限 EXEC_ERROR；
- agent 侧：目标机默认 3 个并发作业（max_concurrent_jobs），受理时 accepted=false。
- 取消或终态后计数即释放。

## 注意事项
- 作业事实存 agent 侧 jobs/<job_id>.log：壳重启不丢作业；agent 端口暂时不可达时状态
  查询 EXEC_ERROR，下次心跳恢复后可查。
- 每次轮询都是一次跨机 HTTP，轮询间隔建议 ≥30 秒。
""",
    "auth": """# 专题：鉴权三要素与锁定机制

## 三要素（依次校验，任一失败即拒）

### ① 来源 IP 白名单（前置快速失败）
- 账户 `allowed_ips` 非空时，来源 IP（直连 RemoteAddr，**不信任 X-Forwarded-For**）
  不在白名单（单 IP 或 CIDR）→ `403 IP_DENIED`。
- **不计**口令失败锁定计数（防伪造来源者锁死合法账户）。
- 空数组/缺失 = 不限来源。

### ② 口令（HTTP Basic，双形式）
- 标准 header：`Authorization: Basic base64(用户名:口令)`；
- query 等价形式：`/sse?auth=<base64(用户名:口令)>`（WorkBuddy 主路径）。
- bcrypt 校验（cost=10）；**SSE 连接与每条 JSON-RPC 消息都重新校验**——禁用/锁定
  即时生效，无需等连接断开。

### ③ 账户状态
- enabled=0 → `ACCOUNT_DISABLED`；锁定期内（正确口令也拒）→ `ACCOUNT_LOCKED`。

## 失败锁定机制（MCP 端点）
- 连续口令错误 **5 次** → 锁定 **60 分钟**（lock_threshold / lock_minutes 可配）。
- 计数与锁定时间落库（accounts 表），**跨壳重启不清零**；口令正确即清零。
- 管理页「账户」页可手动解锁（清零计数）。

## 管理页登录锁定（独立机制）
- 管理页登录（127.0.0.1:8766）连续 5 次失败锁 **60 秒**（内存态，重启清零），
  与 MCP 账户锁定互不影响。

## 相关错误码
`IP_DENIED`（403）/ `AUTH_FAILED`（401）/ `ACCOUNT_LOCKED`（401，附 remaining_s 秒）/
`ACCOUNT_DISABLED`（401）。详见 `help topic=errors`。
""",
    "errors": """# 专题：错误码总表

## 权限/安全类（审计四态：denied）

| 错误码 | 触发场景 | 处置建议 |
|---|---|---|
| `PERMISSION_DENIED` | 工具开关未开 / 路径不在白名单 / 命令不在白名单（默认拒绝） | 管理页 P3 给账户加对应覆盖项，或换用权限更宽的角色模板 |
| `PERMISSION_DENIED`（rule 含 agent-recheck） | agent 侧复核拒绝：本机命令黑名单 / 路径边界 | 属目标机本机红线（agent config.json 的 path_boundary / command_blacklist），找目标机管理员调整；壳侧权限改了也没用 |
| `READ_ONLY_ACCOUNT` | ro 等级账户调 file_write | 管理页把账户 read_write_level 覆盖为 rw，或换 deployer/builder 模板 |
| `IP_DENIED`（HTTP 403） | 来源 IP 不在账户 allowed_ips 白名单 | 管理页补 IP/CIDR 覆盖项；注意 IP 拒绝不计锁定 |
| `ACCOUNT_LOCKED`（401） | 连续 5 次口令错误锁 60 分钟 | 等待解锁或管理页手动解锁；确认没把正确口令当错的连试 |
| `ACCOUNT_DISABLED`（401） | 账户被管理员禁用 | 管理页启用账户 |
| `AUTH_FAILED`（401） | 用户名/口令错误或用户不存在 | 核对凭据；base64 串即等价口令，注意重新生成 |

## 拦截类（审计四态：blocked）

| 错误码 | 触发场景 | 处置建议 |
|---|---|---|
| `COMMAND_BLOCKED`（CRITICAL） | 命令命中 CRITICAL 级黑名单（rm -rf、format、shutdown、mkfs、dd of=/dev/ 等），**任何账户一律拦** | 属毁灭性命令被正确拦截；确有正当需求走目标机本机操作，不要绕 |
| `COMMAND_BLOCKED`（HIGH） | 命令命中 HIGH 级黑名单且账户 high_level_action=block（如 git push --force、reg delete、iex） | 管理页把账户 HIGH 行为改为 allow（慎用），或换 admin-cli 模板 |

## 执行类（审计四态：error）

| 错误码 | 触发场景 | 处置建议 |
|---|---|---|
| `EXEC_ERROR` | 参数不合法 / 非法 tool 枚举 / EXISTS_NO_OVERWRITE / 执行出错 / 并发作业达上限 | 按消息内容修参数；写文件覆盖需显式 overwrite=true |
| `EXEC_ERROR`（agent offline） | 目标机心跳超 3 周期被标 offline | 去目标机重启 agent（自动重注册恢复） |
| `EXEC_ERROR`（unknown host: X） | 主机名不存在（大小写敏感） | 先调 hosts 看准确主机名 |
| `EXEC_ERROR`（主机不在白名单） | host 不在账户 allowed_hosts 白名单 | 管理页 P3 给账户加主机覆盖项，或换权限更宽的角色模板 |
| `EXEC_ERROR`（agent disabled） | 管理员手动禁用该目标机 | 管理页「目标机」页启用 |
| `EXEC_ERROR`（unsupported tool on host: X） | 请求的 tool 不在该机 capabilities | 先 hosts 看该机实际装了哪些解释器 |
| `EXEC_ERROR`（agent 不可达） | 网络不通 / agent 假死 / 防火墙拦 9701 | 核对防火墙 9701 仅限 hub 源放行；管理页「目标机」页「测试连接」 |

## 鉴权类

`AUTH_FAILED` / `ACCOUNT_LOCKED` / `ACCOUNT_DISABLED` / `IP_DENIED`（HTTP 层 401/403，
连接期直接拒；消息期同样每条消息重验）——详见 `help topic=auth`。

## 审计四态对照
ok=成功；denied=权限类拒绝（含 agent-recheck）；blocked=拦截器命中；error=执行/路由层错误。
管理页「审计查询」按 status 过滤即可分别回看。
""",
}

# 目录层可用 topic 顺序（9 权限矩阵工具 + help 自身 + 3 专题）
HELP_TOPICS = ["fs_list", "file_read", "file_write", "proc_exec", "proc_start",
               "proc_status", "hosts", "http_fetch", "tcp_tunnel",
               "help", "jobs", "auth", "errors"]


def _help_dynamic_status(perms, username):
    """目录层动态状态段（复用 db 查询与 effective_perms，不重写权限逻辑）。"""
    tools_on = perms.get("tools") or {}
    on_list = [k for k in TOOL_KEYS if tools_on.get(k)]
    hosts_list = perms.get("allowed_hosts") or []
    paths = perms.get("allowed_paths") or []
    denied_paths = perms.get("denied_paths") or []
    cmds = perms.get("allowed_commands") or []
    denied_cmds = perms.get("denied_commands") or []
    ips = perms.get("allowed_ips") or []
    # 在线目标机（与 _tool_hosts 同一查询与白名单过滤语义）
    allowed_hosts = perms.get("allowed_hosts") or []
    agents = []
    for r in db.q("SELECT hostname, os, capabilities_json, status FROM agents"
                  " ORDER BY hostname"):
        if allowed_hosts and r["hostname"] not in allowed_hosts:
            continue
        try:
            caps = json.loads(r["capabilities_json"] or "{}")
        except (ValueError, TypeError):
            caps = {}
        agents.append({"hostname": r["hostname"], "os": r["os"],
                       "status": r["status"],
                       "capabilities": sorted(caps.keys())})
    return {
        "account": username,
        "effective_perms": {
            "tools_on": on_list,
            "tools_off": [k for k in TOOL_KEYS if k not in on_list],
            "allowed_hosts": "不限" if not hosts_list else hosts_list,
            "allowed_ips": "不限来源" if not ips else ips,
            "allowed_paths": "不限" if not paths else paths,
            "denied_paths": denied_paths,
            "allowed_commands": "命令不限(模板内部语义)" if cmds == ["*"] else
                                ("空=拒绝一切命令" if not cmds else cmds),
            "denied_commands": denied_cmds,
            "read_write_level": perms.get("read_write_level") or "ro",
            "high_level_action": perms.get("high_level_action") or "block",
        },
        "online_agents": [a for a in agents if a["status"] == "online"],
        "agents": agents,
    }


def get_help(topic, dynamic_status=None):
    """help 单一数据源（MCP 工具与 admin /api/help 共用）。

    topic=None/空 → 目录层 dict；topic=工具名或专题名 → {"topic", "doc"}；
    topic 无效 → 目录层 + unknown_topic 提示。文档不含任何凭据明文。
    """
    topic = (topic or "").strip()
    if not topic:
        return {
            "tools": [{"name": n, "description": d}
                      for n, d in HELP_TOOL_ONE_LINERS.items()],
            "dynamic": dynamic_status or {},
            "topics": HELP_TOPICS,
        }
    if topic in HELP_DOCS:
        return {"topic": topic, "doc": HELP_DOCS[topic]}
    out = get_help(None, dynamic_status)
    out["unknown_topic"] = topic
    out["message"] = f"未知 topic: {topic}，可用列表如下"
    return out


def _tool_help(args, perms, username):
    """help 工具分发：目录层/详情层。任何账户可调（工具开关检查前特判）。"""
    return get_help(args.get("topic"), _help_dynamic_status(perms or {}, username))
