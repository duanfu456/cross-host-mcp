# -*- coding: utf-8 -*-
"""
tunnels.py — 壳侧动态反向隧道（D-v3-11 tcp-tunnel-access spec）

职责：
  1. 注册表（纯内存，壳重启全失效——既定语义）：{tunnel_id: entry}
     entry = {tunnel_id, agent, agent_port, hub_port, data_port, ttl_s,
              owner_account, route, created_at, last_active, expires_at}
  2. 限额：全局 32 / 单账户 4 / 单 agent 8（超限 open 拒绝，EXEC_ERROR）。
  3. via_hub 透传：每隧道两个动态端口（均 bind(("0.0.0.0", 0)) 由 OS 分配）——
     hub_port：AI 入站（tunnel_url 指向它）；
     data_port：agent 出站数据连接专用（agent 主动 connect 上来，池化待配对）。
     每条链路两线程双向 pump 字节对拷——零解析、零修改、零拦截、不 peek
     （数据面零拦截语义）；每方向字节流动刷新 last_active（滑动续期输入）。
  4. TTL 滑动续期守护线程：字节流动推进 last_active → expires_at =
     last_active + ttl_s；idle 超过 ttl_s 回收（关双端口、删条目、审计
     tunnel_expire、指令 agent /tunnel/close）。双侧守护互不依赖。
  5. 通告地址：复用壳现有对外地址来源（server mcp_host 绑定推导；
     0.0.0.0 时用与 agent _local_ip() 同源的内网探测），不新增 advertise_ip。

链路模型（每条数据连接）：
  AI ←→ 壳(hub_port) ←→ 壳(data_port) ←→ agent ←→ 127.0.0.1:<port>（目标机本机）
  agent 侧为每条出站数据连接维持池化补充（备用 ≥2 条），浏览器多并发连接不卡池。
"""

import ipaddress
import socket
import socketserver
import threading
import time
import uuid
from datetime import datetime, timezone

import config
import db

# 限额默认（spec V8：资源耗尽防护）
GLOBAL_LIMIT = 32
ACCOUNT_LIMIT = 4
AGENT_LIMIT = 8
DATA_POOL_MIN = 2        # agent 出站数据连接备用下限（agent 侧按此补池）
AI_WAIT_TIMEOUT_S = 30   # AI 连接等待池内数据连接的最长时间

_REG_LOCK = threading.Lock()
_TUNNELS = {}            # {tunnel_id: entry}
_HUB_SERVERS = {}        # {tunnel_id: {"hub": srv, "data": srv}}
_GUARD_STARTED = False

# agent 出站数据连接池 {tunnel_id: [conn, ...]}（先进先出，AI 连接弹出配对）
_POOL_LOCK = threading.Lock()
_POOL = {}               # {tunnel_id: list[socket]}


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# ---- 通告地址（spec R6：复用壳现有对外地址机制，不新增 advertise_ip） ----

def _local_ip():
    """内网 IP 探测（与 agent.py _local_ip() 同源逻辑；0.0.0.0 绑定时用）。"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


def advertise_host():
    """tunnel_url 主机部分：mcp_host 具体 IP 直接用；0.0.0.0 探测内网 IP。"""
    host = str(config.get("mcp_host", "0.0.0.0"))
    if host in ("0.0.0.0", "::", ""):
        return _local_ip()
    return host


# ---- 注册表与限额 ----

def check_quota(owner_account, agent_name):
    """限额三查。返回 None=可建；str=拒绝原因。"""
    with _REG_LOCK:
        n_global = len(_TUNNELS)
        n_account = sum(1 for t in _TUNNELS.values()
                        if t["owner_account"] == owner_account)
        n_agent = sum(1 for t in _TUNNELS.values() if t["agent"] == agent_name)
    if n_global >= GLOBAL_LIMIT:
        return f"隧道数达全局上限（{GLOBAL_LIMIT}）"
    if n_account >= ACCOUNT_LIMIT:
        return f"该账户隧道数达上限（{ACCOUNT_LIMIT}）"
    if n_agent >= AGENT_LIMIT:
        return f"该目标机隧道数达上限（{AGENT_LIMIT}）"
    return None


def get_tunnel(tunnel_id):
    with _REG_LOCK:
        return _TUNNELS.get(tunnel_id)


def tunnels_for_account(owner_account):
    """list 只见自己名下（快照副本）。"""
    with _REG_LOCK:
        return [dict(t) for t in _TUNNELS.values()
                if t["owner_account"] == owner_account]


def touch(tunnel_id):
    """透传链路字节流动时刷新 last_active（滑动续期输入）。"""
    with _REG_LOCK:
        t = _TUNNELS.get(tunnel_id)
        if t is not None:
            t["last_active"] = time.time()
            t["last_active_iso"] = now_iso()


def new_tunnel_id():
    """不可预测随机串（uuid4 级熵 ≥128bit，spec V6）。"""
    return uuid.uuid4().hex


def register(tunnel_id, agent_name, ttl_s, owner_account, expires_at):
    with _REG_LOCK:
        _TUNNELS[tunnel_id] = {
            "tunnel_id": tunnel_id, "agent": agent_name, "agent_port": None,
            "hub_port": None, "data_port": None, "ttl_s": ttl_s,
            "owner_account": owner_account, "route": "via_hub",
            "created_at": now_iso(), "last_active": time.time(),
            "last_active_iso": now_iso(), "expires_at": expires_at}
    return _TUNNELS[tunnel_id]


def set_ports(tunnel_id, hub_port, data_port):
    with _REG_LOCK:
        t = _TUNNELS.get(tunnel_id)
        if t is not None:
            t["hub_port"] = hub_port
            t["data_port"] = data_port


def unregister(tunnel_id):
    """删条目并关双端口。返回被删条目或 None。"""
    with _REG_LOCK:
        entry = _TUNNELS.pop(tunnel_id, None)
    # 放行阻塞中的 _DataHandler.handle 并清池（先放行再 close，顺序敏感）
    conns = _release_pooled_conns(tunnel_id)
    for c in conns:
        try:
            c.close()
        except OSError:
            pass
    srvs = _HUB_SERVERS.pop(tunnel_id, None)
    if srvs:
        for srv in srvs.values():
            _shutdown_server(srv)
    return entry


def all_tunnels():
    with _REG_LOCK:
        return list(_TUNNELS.values())


def snapshot():
    """管理端可视化快照（纯读；管理员全量视角，锁内拷贝）。

    每条含 tunnel_id/agent_name/agent_port/hub_port/owner_account/route/
    ttl_s/expires_at/last_active + 动态 remaining_s（now→expires_at）与
    target_desc（目标机本机地址 127.0.0.1:<port>）。v3.2 出站数据连接模式
    下 agent 恒无本地监听端口（agent_port=None），target_desc 显示为
    127.0.0.1:—（既有数据面事实，非缺陷）。
    """
    with _REG_LOCK:
        entries = [dict(t) for t in _TUNNELS.values()]
    now = time.time()
    out = []
    for t in entries:
        ap = t.get("agent_port")
        out.append({"tunnel_id": t["tunnel_id"], "agent_name": t["agent"],
                    "agent_port": ap, "hub_port": t.get("hub_port"),
                    "owner_account": t["owner_account"],
                    "route": t.get("route") or "via_hub",
                    "ttl_s": t["ttl_s"], "expires_at": t["expires_at"],
                    "last_active": t.get("last_active"),
                    "remaining_s": max(0, int(t["expires_at"] - now)),
                    "target_desc": f"127.0.0.1:"
                                   f"{ap if ap is not None else '—'}"})
    return out


def _reset_all():
    """清空注册表（壳重启等价语义；仅测试用例间隔离用）。"""
    with _REG_LOCK:
        tids = list(_TUNNELS.keys())
    for tid in tids:
        unregister(tid)


# ---- via_hub 透传（双端口：AI 入站 hub_port / agent 数据 data_port） ----

class _AIServer(socketserver.ThreadingTCPServer):
    """hub_port：accept AI 入站连接 → 从数据连接池弹一条配对 pump。"""
    allow_reuse_address = True
    daemon_threads = True


class _DataServer(socketserver.ThreadingTCPServer):
    """data_port：accept agent 出站数据连接 → 登记进池（不 peek 任何字节）。"""
    allow_reuse_address = True
    daemon_threads = True


def _pump_one_side(src, dst, tunnel_id):
    """单方向字节对拷：src → dst。零解析不 peek；每读到字节刷新 last_active。"""
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            touch(tunnel_id)   # 数据面零拦截：仅记活动时间，不看内容
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _pump_session(ai_conn, agent_conn, tunnel_id):
    """双向 pump（每连接两线程，tcp_forward 同款）；EOF 后关两侧。"""
    t1 = threading.Thread(target=_pump_one_side,
                          args=(ai_conn, agent_conn, tunnel_id), daemon=True)
    t2 = threading.Thread(target=_pump_one_side,
                          args=(agent_conn, ai_conn, tunnel_id), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    for c in (ai_conn, agent_conn):
        try:
            c.close()
        except OSError:
            pass


# {id(socket): (Ev_in, Ev_out)}——数据连接的 handle 双事件：
#   Ev_in  = 已被弹出配对（agent_conn 从池取出）
#   Ev_out = 配对会话 pump 已结束（socket 所有权彻底归还）
# handle 在 Ev_in 上等待（被弹出前绝不返回——socketserver 在 handle 返回后
# 自动 shutdown_request，提前返回会把池内连接关成死连接）；弹出后由 pump
# 收尾线程 set Ev_out，handle 再返回（此刻连接已用完，close 无害）。
_DATA_HANDLES = {}


class _AIHandler(socketserver.BaseRequestHandler):
    """AI 入站连接：等数据连接池出一条 agent 连接 → 双向对拷。

    弹出时置 Ev_in（agent_conn 已离开池），pump 会话结束后置 Ev_out
    放行 _DataHandler.handle——所有权移交对弹出方透明。
    """

    def handle(self):
        tid = self.server.tunnel_id
        agent_conn = None
        deadline = time.time() + AI_WAIT_TIMEOUT_S
        while time.time() < deadline:
            with _POOL_LOCK:
                pool = _POOL.get(tid) or []
                if pool:
                    agent_conn = pool.pop(0)
                    pair = _DATA_HANDLES.pop(id(agent_conn), None)
                    if pair is not None:
                        pair[0].set()   # 已弹出：handle 停止等待弹出事件
                    break
            with _REG_LOCK:
                alive = tid in _TUNNELS
            if not alive:
                return
            time.sleep(0.05)
        if agent_conn is None:
            try:
                self.request.close()
            except OSError:
                pass
            return
        touch(tid)

        def _pump_and_release():
            _pump_session(self.request, agent_conn, tid)
            pair = _DATA_HANDLES.get(id(agent_conn))
            if pair is not None:
                pair[1].set()   # pump 结束：放行 _DataHandler.handle 收尾
        _pump_and_release()


class _DataHandler(socketserver.BaseRequestHandler):
    """agent 出站数据连接：登记进池待配对（不读不写——零 peek）。

    handle 登记后必须阻塞等待弹出配对：socketserver 基类在 handle 返回后
    自动 shutdown_request 关闭连接——立即返回会把池内连接全变死连接
    （修复前缺陷：AI 侧连入即收 EOF，字节往返 got=0）。
    弹出后在 Ev_out 上继续等待 pump 会话结束（提前返回会在会话进行中
    把 agent_conn close 掉）；隧道回收时双事件一并放行。
    """

    def handle(self):
        tid = self.server.tunnel_id
        with _REG_LOCK:
            alive = tid in _TUNNELS
        if not alive:
            try:
                self.request.close()
            except OSError:
                pass
            return
        ev_in, ev_out = threading.Event(), threading.Event()
        with _POOL_LOCK:
            _POOL.setdefault(tid, []).append(self.request)
            _DATA_HANDLES[id(self.request)] = (ev_in, ev_out)
        # 阶段1：等弹出配对（连接所有权移交 AIHandler 侧 pump）
        ev_in.wait(3600)
        # 阶段2：等 pump 会话结束（会话进行中返回会被基类 close 掉活连接）
        ev_out.wait(3600)


def _release_pooled_conns(tunnel_id):
    """隧道回收时放行所有仍阻塞的 _DataHandler.handle（随池清空调用）。"""
    with _POOL_LOCK:
        conns = _POOL.pop(tunnel_id, [])
        for c in conns:
            pair = _DATA_HANDLES.pop(id(c), None)
            if pair is not None:
                pair[0].set()
                pair[1].set()
    return conns


def open_relay(tunnel_id):
    """为该隧道开双动态端口。返回 (hub_port, data_port)。"""
    hub_srv = _AIServer(("0.0.0.0", 0), _AIHandler)
    hub_srv.tunnel_id = tunnel_id
    data_srv = _DataServer(("0.0.0.0", 0), _DataHandler)
    data_srv.tunnel_id = tunnel_id
    _HUB_SERVERS[tunnel_id] = {"hub": hub_srv, "data": data_srv}
    threading.Thread(target=hub_srv.serve_forever, kwargs={"poll_interval": 0.2},
                     daemon=True).start()
    threading.Thread(target=data_srv.serve_forever, kwargs={"poll_interval": 0.2},
                     daemon=True).start()
    return hub_srv.server_address[1], data_srv.server_address[1]


def _shutdown_server(srv):
    try:
        srv.shutdown()
        srv.server_close()
    except OSError:
        pass


# ---- TTL 滑动续期守护（壳侧） ----

def guard_loop(agent_client=None, interval_s=2.0):
    """守护线程主体：周期推进滑动 expires_at + 回收过期隧道（双向守护的壳侧）。

    滑动语义：last_active 每次字节流动刷新（pump 内 touch）→
    expires_at = last_active + ttl_s；完全空闲 ttl_s 秒才过期。
    """
    while True:
        time.sleep(interval_s)
        try:
            now = time.time()
            expired = []
            with _REG_LOCK:
                for tid, t in _TUNNELS.items():
                    t["expires_at"] = t["last_active"] + t["ttl_s"]
                    if now >= t["expires_at"]:
                        expired.append(tid)
            for tid in expired:
                entry = unregister(tid)
                if entry is None:
                    continue
                # 审计 tunnel_expire（owner_account 归因；字节内容不进审计）
                db.audit(entry["owner_account"], "", "tcp_tunnel",
                         f"action=expire host={entry['agent']}"
                         f" ttl={entry['ttl_s']}s idle_expired=true",
                         entry["agent"], tid, "ok",
                         error_message="idle 到期回收")
                # 指令 agent 关本地连接（agent 侧可能先到期，失败不回滚壳侧回收）
                if agent_client is not None:
                    import asyncio
                    try:
                        loop = asyncio.get_event_loop()
                        if loop.is_running():
                            asyncio.ensure_future(
                                agent_client.tunnel_close_by_host(
                                    entry["agent"], tid))
                        else:
                            loop.run_until_complete(
                                agent_client.tunnel_close_by_host(
                                    entry["agent"], tid))
                    except (RuntimeError, ValueError):
                        pass  # 无可用事件循环（纯线程上下文）：agent 侧 TTL 自会回收
                    except Exception as e:
                        print(f"[WARN] expire 指令 agent close 失败"
                              f"（壳侧已回收）: {e}")
        except Exception as e:
            print(f"[WARN] 隧道守护异常: {e}")


def start_guard(agent_client=None):
    """启动守护线程（进程内一次）。"""
    global _GUARD_STARTED
    with _REG_LOCK:
        if _GUARD_STARTED:
            return
        _GUARD_STARTED = True
    threading.Thread(target=guard_loop, args=(agent_client,),
                     daemon=True).start()
