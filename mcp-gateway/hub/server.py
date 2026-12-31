# -*- coding: utf-8 -*-
"""
server.py — cross-host-mcp 壳主程序（FastAPI + uvicorn）

双端口（design D7）：
  0.0.0.0:8765   MCP SSE 端点（B 机 WorkBuddy）+ agent 心跳端点
  127.0.0.1:8766 管理页（REST API + 前端 SPA）

MCP 协议最小手写实现（SSE + JSON-RPC，不用第三方 mcp 库）：
  GET  /sse?auth=<base64(u:p)>       SSE 长连接（initialize/tools/list/tools/call/ping）
  POST /messages/?session_id=…       MCP 消息通道（每条消息重验 Basic）
  POST /heartbeat                    agent 心跳（纳管方凭据）

D-v4-3 纯被动收养：/register 已删——agent 接入唯一方式为管理页/API adopt
（地址+纳管方凭据）。

启动：python server.py
首启行为：建库/播种/admin 默认口令提示（固定 admin/Admin@123，登录后尽快改密）。
agent 无 hub 时不阻塞启动（本壳即 hub；agents 表空仅告警）。
"""

import asyncio
import base64
import json
import secrets
import sys
import time
import urllib.parse
import uuid
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse

from app import admin_api, config, db, scheduler, tunnels
from app.auth import check_ip_preflight, parse_basic_from_header, parse_basic_from_query, \
    verify_basic_credentials
from app.permissions import effective_permissions, merge_permissions
from app.scheduler import AgentClient, mark_offline_agents
from app.tools import ToolError, allowed_tools_for, dispatch_tool

BASE_DIR = Path(__file__).resolve().parent

# 壳全局状态
AGENT_CLIENT = AgentClient()
# MCP 会话表 {session_id: {username, queue}}（SSE 下行队列）
SESSIONS = {}
# D-v4-3-SEC 批次四（P2 DoS）：SSE 并发连接上限——认证账户可无限开连接
# 耗内存 + 每连接 5s 一次 DB 查询拖垮单连接 SQLite。超限拒绝新连接。
SSE_MAX_SESSIONS = 64


def build_app(admin_instance=False) -> FastAPI:
    """构建壳 FastAPI 实例。

    admin_instance=False（默认）：对外 MCP 实例——仅注册 MCP 端点 + agent 心跳。
    管理 API 与前端只在 admin 实例注册（此前两实例共用同一 app，管理面全部
    暴露在 0.0.0.0 上，与「管理页仅 127.0.0.1」宣称不符——D-v4-3-SEC P1-1）。
    MCP 实例上 /api/* 与 / 无路由 → FastAPI 天然 404，无需额外屏蔽中间件
    （BaseHTTPMiddleware 短路 return 在本 starlette 版本会挂起客户端，已实测
    卡死 adversarial 套件 E 段——勿用）。
    admin_instance=True：管理页实例（127.0.0.1:18766）——完整管理 API + 前端。
    """
    app = FastAPI(title="cross-host-mcp gateway", docs_url=None, redoc_url=None)

    if admin_instance:
        admin_api.register_routes(app, AGENT_CLIENT)
        return app

    # ================= MCP SSE 端点（:8765）=================

    def _extract_credentials(request: Request, allow_query=True):
        """从 header（Basic）或 ?auth= query 提取 (username, password)。

        D-v4-3-SEC 批次五（P2-2 ?auth= 收窄）：query 凭据进 URL 会落浏览器
        历史/中间代理日志/Referer。主路径保留 /sse（WorkBuddy mcp.json 方式 1
        兼容）；/messages/ 每消息通道仅接受 Authorization 头（session_id 已在
        URL 承担会话关联，凭据走头零额外成本）。
        """
        cred = parse_basic_from_header(request.headers.get("Authorization"))
        if cred:
            return cred
        if allow_query:
            auth_q = request.query_params.get("auth")
            if auth_q:
                return parse_basic_from_query(urllib.parse.unquote(auth_q))
        return None

    async def _full_auth(request: Request):
        """完整三要素鉴权（IP 前置 → bcrypt/enabled/锁定）。异步：IP_DENIED
        恒定延迟用 await sleep（批次五 oracle 统一）。

        返回 (account_row|None, error_response|None)。IP 拒绝落审计不计锁定。
        """
        cred = _extract_credentials(
            request,
            allow_query=getattr(request.state, "_allow_query_auth", True))
        client_ip = request.client.host if request.client else ""
        if cred is None:
            return None, (401, {"error": "AUTH_FAILED", "message": "缺少凭据"})
        username, password = cred
        # 先读有效权限做 IP 前置检查（不依赖口令正确性）
        row = db.q1("SELECT * FROM accounts WHERE username=?", (username,))
        if row is not None:
            eff = effective_permissions(row["permissions_json"], _templates_map())
            deny = check_ip_preflight(client_ip, eff)
            if deny:
                db.audit(username, client_ip, "connect", "SSE 连接", "hub", None,
                         "denied", rule_hit=deny["rule"])
                # D-v4-3-SEC 批次五（P2-5 oracle 统一）：IP_DENIED 响应加恒定
                # 200ms 延迟——与口令校验（bcrypt ~100ms）时序对齐，抑制「账户
                # 存在（IP 先拒）vs 不存在（直落口令校验）」的响应时序枚举。
                # 语义保留（403 IP_DENIED 合法诊断），仅抹平时序侧信道。
                import asyncio as _aio
                await _aio.sleep(0.2)
                return None, (403, {"error": "IP_DENIED", "message": deny["message"]})
        result = verify_basic_credentials(username, password, client_ip)
        if not result.get("ok"):
            code = result.get("code", "AUTH_FAILED")
            status = 403 if code == "IP_DENIED" else 401
            db.audit(username, client_ip, "connect", "SSE/消息鉴权失败", "hub", None,
                     "denied", rule_hit=code)
            return None, (status, {"error": code, "message": result.get("message")})
        return result["account"], None

    def _templates_map():
        return {r["name"]: json.loads(r["permissions_json"])
                for r in db.q("SELECT name, permissions_json FROM role_templates")}

    async def _sse_auth_or_401(request: Request):
        """SSE 连接期鉴权；失败返回 (None, JSONResponse)。"""
        account, err = await _full_auth(request)
        if err is not None:
            from fastapi.responses import JSONResponse
            status, payload = err
            return None, JSONResponse(payload, status_code=status)
        return account, None

    @app.get("/sse")
    async def sse_endpoint(request: Request):
        account, errresp = await _sse_auth_or_401(request)
        if errresp is not None:
            return errresp
        # D-v4-3-SEC 批次四（P2 DoS）：并发连接上限
        if len(SESSIONS) >= SSE_MAX_SESSIONS:
            db.audit(account["username"],
                     request.client.host if request.client else "",
                     "connect", "SSE 连接拒绝（并发上限）", "hub", None,
                     "denied", rule="SSE_MAX_SESSIONS")
            return _raw_json(503, {"error": "SSE 并发连接已达上限（64）"})
        session_id = uuid.uuid4().hex
        queue: asyncio.Queue = asyncio.Queue()
        SESSIONS[session_id] = {"username": account["username"], "queue": queue}
        client_ip = request.client.host if request.client else ""

        async def event_stream():
            try:
                # MCP over SSE：先发 endpoint 事件（客户端据此投递消息）
                yield (f"event: endpoint\ndata: /messages/?session_id={session_id}\n\n")
                heartbeat_at = time.time() + 15
                while True:
                    try:
                        msg = await asyncio.wait_for(queue.get(), timeout=5.0)
                        yield f"event: message\ndata: {json.dumps(msg, ensure_ascii=False)}\n\n"
                    except asyncio.TimeoutError:
                        # SSE 心跳注释行（R10：防空闲断连）
                        yield ": ping\n\n"
                    # 每次循环检查账户仍有效（禁用/锁定即时生效）
                    acct = db.q1("SELECT enabled, locked_until, failed_attempts FROM accounts"
                                 " WHERE username=?", (account["username"],))
                    if acct is None or acct["enabled"] != 1:
                        expired = {"jsonrpc": "2.0",
                                   "method": "notifications/session_expired"}
                        yield ("event: message\ndata: "
                               + json.dumps(expired) + "\n\n")
                        break
            finally:
                SESSIONS.pop(session_id, None)

        db.audit(account["username"], client_ip, "connect", "SSE 连接建立", "hub",
                 None, "ok")
        return StreamingResponse(event_stream(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache",
                                          "X-Accel-Buffering": "no"})

    @app.post("/messages/")
    async def messages_endpoint(request: Request):
        """MCP 消息通道：每条 JSON-RPC 消息重验。

        D-v4-3-SEC 批次五（P2-2）：仅接受 Authorization 头（query ?auth= 已
        收窄至 /sse 主路径）——messages 的 session_id 已承担会话关联，
        凭据走头无额外成本，URL 泄露面（代理日志/Referer）收窄。
        """
        request.state._allow_query_auth = False
        account, err = await _full_auth(request)
        if err is not None:
            status, payload = err
            from fastapi.responses import JSONResponse
            return JSONResponse(payload, status_code=status)
        session_id = request.query_params.get("session_id") or ""
        sess = SESSIONS.get(session_id)
        if sess is None or sess["username"] != account["username"]:
            return _jsonrpc_error(None, -32001, "SESSION_NOT_FOUND")
        try:
            msg = await request.json()
        except ValueError:
            return _jsonrpc_error(None, -32700, "Parse error")
        reply = await handle_mcp_message(msg, account,
                                        request.client.host if request.client else "")
        if reply is not None:
            await sess["queue"].put(reply)
        return _raw_accepted()

    def _raw_accepted():
        from fastapi.responses import JSONResponse
        return JSONResponse({"ok": True}, status_code=202)

    # ================= agent 心跳（:8765，同端口；D-v4-3 注册端点已删——
    # agent 纯被动收养，唯一接入 = 管理页/API adopt）=================

    @app.post("/heartbeat")
    async def agent_heartbeat(request: Request):
        try:
            payload = await request.json()
        except ValueError:
            return _raw_json(400, {"ok": False, "error": "请求体非法"})
        if not isinstance(payload, dict):
            return _raw_json(400, {"ok": False, "error": "请求体必须为 JSON 对象"})
        hostname = (payload.get("hostname") or "").strip()
        bearer = (request.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
        # D-v3-12：行不存在 → 404 unknown host（agent 侧 404×3 自愈依赖此形态；
        # 壳重建库后 agents 表空，若按"token 校验失败"回 401，agent 永远收不到
        # unknown host 信号，自愈链路死锁）。token 失配（行在、哈希不符）仍 401。
        # D-v4-3-SEC 批次三（P2-3）：404/401 双路径各加恒定 80ms 延迟——抹平
        # 响应时序差，抑制 hostname 枚举 oracle（合法心跳 30s 间隔不受影响）。
        row = db.q1("SELECT token_hash FROM agents WHERE hostname=?", (hostname,))
        if row is None:
            await asyncio.sleep(0.08)
            return _raw_json(404, {"ok": False, "error": "unknown host"})
        if row["token_hash"] != scheduler._hash_token(bearer):
            await asyncio.sleep(0.08)
            return _raw_json(401, {"ok": False, "error": "token 校验失败"})
        status, resp = await scheduler.heartbeat(payload,
                                                 request.client.host if request.client else "")
        return _raw_json(status, resp)

    return app


# ---- MCP 消息处理 ----

async def handle_mcp_message(msg, account, client_ip):
    """处理一条 JSON-RPC（initialize / tools/list / tools/call / ping）。

    返回响应 dict（投递到该会话 SSE 队列）；通知类消息返回 None。
    """
    if not isinstance(msg, dict):
        return None
    method = msg.get("method")
    req_id = msg.get("id")
    username = account["username"]

    if method == "initialize":
        # 版本单一来源：与壳版本横幅一致（D-v4-3-SEC 批次三 P2-9 元数据统一）
        from app.agent_version import HUB_VERSION
        return {"jsonrpc": "2.0", "id": req_id, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "cross-host-mcp", "version": HUB_VERSION}}}

    if method == "notifications/initialized":
        return None

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        # 按账户过滤：仅返回该账户 allowed=true 的工具
        eff = effective_permissions(account["permissions_json"], _templates_map_safe())
        return {"jsonrpc": "2.0", "id": req_id, "result": {
            "tools": allowed_tools_for(eff)}}

    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            # arguments 非对象归一为 EXEC_ERROR 错误响应（防响应文本 "null" 不可归因），审计落 error
            db.audit(username, client_ip, name, "arguments 非对象", "hub", None,
                     "error", error_message="EXEC_ERROR: arguments 必须为对象")
            return {"jsonrpc": "2.0", "id": req_id, "result": {
                "content": [{"type": "text",
                             "text": "EXEC_ERROR: arguments 必须为对象"}],
                "isError": True}}
        t0 = time.time()
        eff = effective_permissions(account["permissions_json"], _templates_map_safe())
        command_line = _summarize_call(name, args)
        try:
            result = await dispatch_tool(name, args, account, eff, client_ip,
                                         AGENT_CLIENT)
            duration_ms = int((time.time() - t0) * 1000)
            db.audit(username, client_ip, name, command_line,
                     args.get("host") or "hub", args.get("job_id"), "ok",
                     duration_ms=duration_ms)
            return {"jsonrpc": "2.0", "id": req_id, "result": {
                "content": [{"type": "text",
                             "text": json.dumps(result, ensure_ascii=False)}],
                "isError": False}}
        except ToolError as e:
            duration_ms = int((time.time() - t0) * 1000)
            db.audit(username, client_ip, name, command_line,
                     args.get("host") or "hub", args.get("job_id"), e.audit_status,
                     rule_hit=e.rule, error_message=e.message, duration_ms=duration_ms)
            return {"jsonrpc": "2.0", "id": req_id, "result": {
                "content": [{"type": "text", "text": f"{e.code}: {e.message}"}],
                "isError": True}}
        except Exception as e:  # 兜底：不泄露栈信息给客户端
            duration_ms = int((time.time() - t0) * 1000)
            db.audit(username, client_ip, name, command_line,
                     args.get("host") or "hub", args.get("job_id"), "error",
                     error_message=f"内部错误: {type(e).__name__}",
                     duration_ms=duration_ms)
            return {"jsonrpc": "2.0", "id": req_id, "result": {
                "content": [{"type": "text", "text": "EXEC_ERROR: 内部错误"}],
                "isError": True}}

    # 未知方法
    return {"jsonrpc": "2.0", "id": req_id if req_id is not None else None,
            "error": {"code": -32601, "message": "Method not found"}}


def _templates_map_safe():
    try:
        return {r["name"]: json.loads(r["permissions_json"])
                for r in db.q("SELECT name, permissions_json FROM role_templates")}
    except Exception:
        return {}


def _summarize_call(name, args):
    """审计 command_line 摘要（文件工具记参数；proc 记命令；不记 file_write 全文；
    http_fetch 记 METHOD url——spec R 审计归因；tcp_tunnel 记 action 与目标）。"""
    if not isinstance(args, dict):
        return str(args)[:2000] if args else ""
    if name == "http_fetch":
        return f"{(args.get('method') or 'GET')} {args.get('url', '')}"[:2000]
    if name == "tcp_tunnel":
        action = (args.get("action") or "open").lower()
        parts = [f"action={action}", f"host={args.get('host')}"]
        if action == "open":
            parts.append(f"port={args.get('port')}")
        if args.get("tunnel_id"):
            parts.append(f"tunnel_id={args['tunnel_id']}")
        return " ".join(parts)[:2000]
    if name in ("proc_exec", "proc_start", "proc_status"):
        parts = [f"host={args.get('host')}"]
        if args.get("tool"):
            parts.append(f"tool={args['tool']}")
        if args.get("command"):
            parts.append(str(args["command"]))
        if args.get("job_id"):
            parts.append(f"job={args['job_id']}")
        if args.get("action"):
            parts.append(f"action={args['action']}")
        return " ".join(parts)[:2000]
    if name == "file_write":
        return f"host={args.get('host')} path={args.get('path')} overwrite={args.get('overwrite', False)}"
    return json.dumps({k: v for k, v in args.items()}, ensure_ascii=False)[:2000]


def _jsonrpc_result(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _raw_json(status, payload):
    from fastapi.responses import JSONResponse
    return JSONResponse(payload, status_code=status)


# ---- 壳侧离线标记定时任务 ----

async def offline_marker_loop():
    interval = int(config.get("heartbeat_interval_s", 30))
    while True:
        await asyncio.sleep(interval)
        try:
            mark_offline_agents(interval)
        except Exception as e:
            print(f"[WARN] offline 标记失败: {e}")


def main():
    cfg = config.load(str(BASE_DIR / "config.json"))
    db_path = cfg.get("db_path") or "gateway.db"
    if not Path(db_path).is_absolute():
        db_path = str(BASE_DIR / db_path)
    db.init(db_path)
    # D-v4-3：壳启动恢复接入凭据缓存（agents.token_enc 解码回填——注册协议
    # 删除后无 reauth 自愈通道，agent-local 行壳重启后必须靠本恢复派活）
    # D-v4-3-SEC 批次三：恢复密钥改库外文件 hub_secret.key（与 DB 同目录；
    # 丢失 → token_enc 不可解 → 行退化为需重新 adopt——不阻断启动）
    scheduler.set_enc_key_file(Path(db_path).parent / "hub_secret.key")
    scheduler.restore_token_cache()

    # 首启：admin 固定默认口令提示（用户决策 admin/Admin@123；老库不动）
    import bcrypt
    admin_pwd = db.ensure_admin(bcrypt)

    mcp_port = int(cfg.get("mcp_port", 8765) or 0)
    admin_port = int(cfg.get("admin_port", 8766) or 0)

    def _port_disp(v):
        return f"{v}（自动,实际端口见启动完成输出）" if v == 0 else str(v)

    print("=" * 64)
    from app.agent_version import HUB_VERSION
    print(f"cross-host-mcp 壳 v{HUB_VERSION}（FastAPI/uvicorn）")
    print(f"  MCP 端点   : {cfg.get('mcp_host')}:{_port_disp(mcp_port)}  （B 机接入）")
    print(f"  管理页     : http://127.0.0.1:{_port_disp(admin_port)}  （仅本机）")
    if admin_pwd is not None:
        print("  ──────────────────────────────────────────────")
        print("  首次启动已创建管理员账户，默认凭据：admin / Admin@123")
        print("  ★ 请登录管理页后尽快修改默认口令（页头「改密」入口）★")
    print("  [i] agent 接入方式（D-v4-3 纯被动收养）：目标机 agent 侧"
          " add-manager 生成凭据 → 管理页「接入已有 agent」输地址+凭据")
    agents_count = db.q1("SELECT COUNT(*) AS n FROM agents")["n"]
    if agents_count == 0:
        print("  [i] 当前无已接入目标机（adopt 后上线，不阻塞启动）")
    print("=" * 64)

    admin_api.set_web_dir(BASE_DIR / "web")
    mcp_app = build_app(admin_instance=False)
    admin_app = build_app(admin_instance=True)

    async def _runner():
        # 壳侧 agent 离线标记后台任务
        marker = asyncio.create_task(offline_marker_loop())
        # 隧道 TTL 滑动续期守护线程（D-v3-11；expire 时指令 agent /tunnel/close）
        tunnels.start_guard(AGENT_CLIENT)
        # 规格要求来源取直连 RemoteAddr，禁止信任代理头：uvicorn 默认
        # proxy_headers=True 且 forwarded_allow_ips 含 127.0.0.1，会把回环来源的
        # X-Forwarded-For 伪造值重写进 request.client.host，击穿 auth.py 的 IP 白名单
        mcp_cfg = uvicorn.Config(mcp_app, host=cfg.get("mcp_host", "0.0.0.0"),
                                 port=mcp_port, log_level="warning",
                                 proxy_headers=False)
        mcp_srv = uvicorn.Server(mcp_cfg)
        admin_cfg = uvicorn.Config(admin_app, host=cfg.get("admin_host", "127.0.0.1"),
                                   port=admin_port,
                                   log_level="warning", proxy_headers=False)
        admin_srv = uvicorn.Server(admin_cfg)

        # port=0 自动选空闲端口：等 servers 列表填充后读绑定 socket 的实际端口
        #（agent 部署者/接入方需从本输出取真实端口填 agent config.json 的 hub_url
        #  或 B 机 mcp.json——0 只是"任选空闲",地址必须具体）
        async def _announce(srv, label):
            for _ in range(200):
                if getattr(srv, "servers", None):
                    break
                await asyncio.sleep(0.1)
            try:
                port = srv.servers[0].sockets[0].getsockname()[1]
                print(f"[实际端口] {label} -> {port}", flush=True)
            except (AttributeError, IndexError, OSError) as e:
                print(f"[WARN] {label} 实际端口读取失败: {type(e).__name__}", flush=True)

        async def _pair(srv, label):
            # serve 内部才做 startup 绑定;先起 serve 任务,绑定完成后再 announce
            t = asyncio.create_task(srv.serve())
            await _announce(srv, label)
            await t

        await asyncio.gather(_pair(mcp_srv, "MCP 端点"),
                             _pair(admin_srv, "管理页"))
        marker.cancel()

    try:
        asyncio.run(_runner())
    except KeyboardInterrupt:
        print("\n[i] 壳停止")
    finally:
        db.close()


if __name__ == "__main__":
    main()
