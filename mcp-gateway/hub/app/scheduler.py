# -*- coding: utf-8 -*-
"""
scheduler.py — agent 注册/心跳/能力路由 + 壳→agent REST 客户端（cross-host-mcp 壳）

职责（remote-tool-execution / target-agent spec）：
  1. 注册：POST /register（验证 register_token → 签发 agent token → 落 agents 表）
     重注册同主机名 → 轮换 token（旧 token 401）。
  2. 心跳：POST /heartbeat（Bearer token）刷新 last_heartbeat；
     壳侧定时器：心跳超 3 周期 → 标 offline（系统审计）。
  3. 能力路由四查（派活前）：host 存在 → online（非 disabled）→ 账户白名单 →
     tool ∈ capabilities。任一不满足 → EXEC_ERROR，未派活，审计 error。
  4. REST 客户端：httpx.AsyncClient，每请求 Bearer token，连接超时兜底；
     agent 复核拒绝（agent 403 + recheck 原因）归一为 PERMISSION_DENIED(agent-recheck)。

agent token 只存哈希（sha256），明文仅注册响应返回一次。
"""

import asyncio
import base64
import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from . import config
from . import db
from .permissions import TOOL_KEYS

# 心跳超时周期数（3 周期 × heartbeat_interval 默认 30s = 90s 标 offline）
OFFLINE_AFTER_PERIODS = 3
DEFAULT_HEARTBEAT_INTERVAL_S = 30
# 壳→agent 派活连接超时兜底（R5：agent 假死时不挂起）
AGENT_HTTP_TIMEOUT_S = 130.0  # 覆盖最大同步执行 120s + 余量
# 隧道/HTTP 派活超时兜底（指令面短调用，不占同步执行 130s 档）
AGENT_CTRL_TIMEOUT_S = 30.0


def _hash_token(token):
    """agent token 哈希（库中只存此值）。"""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _now():
    return db.now_iso()


# ---- 注册 / 心跳 ----

# D-v3-12 运维层字段（与 agent app/conf.py OPS_KEYS 同一清单；内置默认值同源）。
# D-v4-3：agent 侧新增 audit_retention_days（运维层热重载）——壳侧必须同步，
# 否则两侧 cfg_hash 键集不一致 → 哈希永不收敛 → 每轮心跳重复下发 reload。
OPS_KEYS = ("job_timeout_minutes", "max_concurrent_jobs", "heartbeat_interval_s",
            "audit_retention_days")
OPS_DEFAULTS = {"job_timeout_minutes": 120, "max_concurrent_jobs": 3,
                "heartbeat_interval_s": 30, "audit_retention_days": 90}


def expected_ops_config(row):
    """agent 期望运维配置 = ops_config_json ∪ 内置默认值（键排序；供哈希与下发共用）。

    agents.ops_config_json 只存管理员显式配置的子集，合并内置默认值后得到全量
    期望（与 agent 侧"生效值哈希"同规范对齐）。
    """
    stored = {}
    try:
        stored = json.loads(row["ops_config_json"] or "{}")
    except (ValueError, TypeError):
        stored = {}
    merged = {**OPS_DEFAULTS, **{k: stored[k] for k in OPS_KEYS if k in stored}}
    return {k: merged[k] for k in sorted(OPS_KEYS)}


def _ops_hash(ops):
    """运维配置规范化 JSON（键排序）sha256 前 16 位（与 agent _ops_cfg_hash 同算法）。"""
    blob = json.dumps({k: int(ops[k]) for k in sorted(ops)}, ensure_ascii=False,
                      separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


async def heartbeat(payload, client_ip):
    """处理 agent 心跳（纳管方凭据已由调用方校验）。

    D-v3-12 R4 协商响应：{ok, reload, ops}。reload=true 当且仅当该 agent
    ops_config_json 非空且期望哈希 ≠ 上报 cfg_hash（以哈希比较为准，不以
    dirty 标志为准——防壳重启丢 dirty 后配置永不生效）。ops_config_json 为
    NULL（管理员未配置协商）恒 reload=false，不冲 agent 本地手工配置。
    D-v4-3：心跳体 declared_tools（声明工具名清单）落 capabilities_json 供
    tools 工具面 builtin 判定（旧 agent 无此字段自然忽略）。
    """
    hostname = (payload.get("hostname") or "").strip()
    row = db.q1("SELECT * FROM agents WHERE hostname=?", (hostname,))
    if row is None:
        return 404, {"ok": False, "error": "unknown host"}
    db.ex("UPDATE agents SET last_heartbeat=?, status='online' WHERE id=?",
          (_now(), row["id"]))
    # D-v4-3-SEC 批次五（链8①）：agent 推送 agent.db 审计增量（/manager/*
    # 提权操作回传）→ 落 gateway.db audit_log。幂等去重键=(manager_name,id)：
    # agent 重启游标归零重推不产生重复行。username 记 "agent:<纳管方名>"。
    pushed_rows = payload.get("audit_rows")
    if isinstance(pushed_rows, list) and pushed_rows:
        for ar in pushed_rows:
            if not isinstance(ar, dict):
                continue
            try:
                rid = int(ar.get("id") or 0)
            except (TypeError, ValueError):
                continue
            dup = db.q1("SELECT id FROM audit_log WHERE username=? AND"
                        " command_line=? AND target_host=? AND result_status=?"
                        " AND ts=?",
                        (f"agent:{ar.get('manager_name') or '?'}",
                         str(ar.get("command") or "")[:2000],
                         hostname or "hub", str(ar.get("result") or "")[:500],
                         ar.get("ts") or ""))
            if dup:
                continue  # 幂等：agent 重启重推跳过
            db.audit(f"agent:{ar.get('manager_name') or '?'}",
                     str(ar.get("client_ip") or "")[:64],
                     str(ar.get("tool") or "agent_audit"),
                     str(ar.get("command") or "")[:2000],
                     hostname or "hub", None,
                     "ok" if str(ar.get("result") or "").startswith("ok")
                     else "error",
                     rule_hit="agent-audit-mirror",
                     error_message=str(ar.get("result") or "")[:500])
    # D-v4-3：adopt 落表 capabilities_json="{}"——注册协议已删，探测能力改由
    # 心跳体上报（capabilities dict 全量覆盖；旧 agent 无此字段跳过保持存量）
    caps_payload = payload.get("capabilities")
    if isinstance(caps_payload, dict) and caps_payload:
        try:
            db.ex("UPDATE agents SET capabilities_json=? WHERE id=?",
                  (json.dumps(caps_payload, ensure_ascii=False), row["id"]))
            row = db.q1("SELECT * FROM agents WHERE id=?", (row["id"],)) or row
        except (ValueError, TypeError):
            pass
    # D-v4-3：声明工具清单并入 capabilities_json（tool→declared 标记）
    declared = payload.get("declared_tools") or []
    if declared:
        try:
            caps = json.loads(row["capabilities_json"] or "{}")
            for t in declared:
                if isinstance(caps.get(t), dict):
                    caps[t]["declared"] = True
            db.ex("UPDATE agents SET capabilities_json=? WHERE id=?",
                  (json.dumps(caps, ensure_ascii=False), row["id"]))
        except (ValueError, TypeError):
            pass
    expected = expected_ops_config(row)
    reported = payload.get("cfg_hash")
    reload = bool(row["ops_config_json"]) and bool(reported) \
        and _ops_hash(expected) != reported
    # D-v4-3-SEC 批次五：audit_ack=True 通告 agent 可推送审计增量（下次心跳
    # 起携带 audit_rows；本响应若已含推送则即视为确认）
    return 200, {"ok": True, "reload": reload, "audit_ack": True,
                 **({"ops": expected} if reload else {})}


def verify_agent_token(hostname, bearer_token):
    """校验 agent Bearer token（哈希比对）。返回 agents Row 或 None。"""
    if not bearer_token:
        return None
    row = db.q1("SELECT * FROM agents WHERE hostname=?", (hostname or "",))
    if row is None:
        return None
    if row["token_hash"] != _hash_token(bearer_token):
        return None
    return row


# ---- agent-local 接入（v4 D-v4-1 R5）----

def adopt_agent(agent_url, name, cred, hostname, client_ip="", manager_name="default"):
    """壳主动接入已独立运行的 agent（spec R5）。

    流程：GET {agent_url}/ping 连通校验 → POST {agent_url}/exec 无害探测
    （echo ok）确认纳管方凭据有效 → 落 agents 表（auth_mode='agent-local'，
    token_hash=纳管方凭据哈希，Bearer=纳管方凭据）。
    返回 (status_code, dict)。凭据明文经 remember 供派活（与 hub-issued 同链路）。

    D-v4-4 单值口径（用户定案）：接入凭据 cred 即模板 k——固定 k 组
    add-manager 按模板 k 签发凭据，同一值过两道校验（agent 鉴权 + whoami
    对账）；随机组模板 k=None，cred=add-manager 打印值，k 半边自然跳过。

    短名口径（用户定案）：manager_name 落表统一去 .json 后缀（ops.json →
    ops）——用户直接写名字即可，带后缀写法同样接受（规范化后同值）；避免
    同组因两种写法被当成两条记录重复接入。
    """
    agent_url = (agent_url or "").strip().rstrip("/")
    name = (name or "").strip()
    cred = (cred or "").strip()
    hostname = (hostname or "").strip()
    if not (agent_url and name and cred and hostname):
        return 400, {"ok": False, "error": "agent_url/name/cred/hostname 必填"}
    if not agent_url.startswith(("http://", "https://")):
        return 400, {"ok": False, "error": "agent_url 必须为 http(s) URL"}
    # 短名规范化：ops.json / ops → 统一 ops（default 保留字不动）
    if manager_name and manager_name != "default":
        manager_name = manager_name[:-5] if manager_name.lower().endswith(".json") \
            else manager_name
    name = name[:-5] if name.lower().endswith(".json") else name
    # D-v4-4：唯一键 (hostname, manager_name)——同机不同组可分别接入
    if db.q1("SELECT id FROM agents WHERE hostname=? AND manager_name=?",
             (hostname, manager_name)):
        return 400, {"ok": False,
                     "error": f"接入冲突: {hostname} 已以用户组 {manager_name} 接入"
                              "（同组重复；不同组可分别接入）"}
    # ① 连通校验（免凭据 GET /ping）
    try:
        with httpx.Client(timeout=AGENT_CTRL_TIMEOUT_S, trust_env=False) as c:
            r = c.get(f"{agent_url}/ping")
    except (httpx.HTTPError, OSError) as e:
        db.audit("system", client_ip, "agent_adopt",
                 f"接入被拒（ping 不通）: {hostname} {agent_url}",
                 hostname, None, "error", error_message=f"{type(e).__name__}")
        return 400, {"ok": False, "error": f"连通校验失败: {type(e).__name__}"}
    if r.status_code != 200:
        db.audit("system", client_ip, "agent_adopt",
                 f"接入被拒（ping HTTP {r.status_code}）: {hostname}",
                 hostname, None, "error", error_message=f"HTTP {r.status_code}")
        return 400, {"ok": False, "error": f"连通校验失败: HTTP {r.status_code}"}
    # ② 凭据试调用（agent /exec 无害探测 echo ok；凭据错 agent 回 401）
    try:
        with httpx.Client(timeout=AGENT_CTRL_TIMEOUT_S, trust_env=False) as c:
            r2 = c.post(f"{agent_url}/exec",
                        json={"request_id": f"adopt-{secrets.token_hex(4)}",
                              "tool": "cmd", "command": "echo ok",
                              "timeout_s": 5},
                        headers={"Authorization": f"Bearer {cred}"})
    except (httpx.HTTPError, OSError) as e:
        db.audit("system", client_ip, "agent_adopt",
                 f"接入被拒（试调用不可达）: {hostname}", hostname, None,
                 "error", error_message=f"{type(e).__name__}")
        return 400, {"ok": False, "error": f"凭据试调用失败: {type(e).__name__}"}
    if r2.status_code == 401:
        db.audit("system", client_ip, "agent_adopt",
                 f"接入被拒（凭据校验失败 401）: {hostname}（agent 侧已留痕 anonymous）",
                 hostname, None, "error", error_message="CRED_INVALID")
        return 400, {"ok": False,
                     "error": "凭据校验失败：cred 与该 agent 任何纳管方凭据不符"
                              "（agent 侧 audit 已留痕）"}
    if r2.status_code != 200:
        return 400, {"ok": False, "error": f"凭据试调用失败: HTTP {r2.status_code}"}
    # ②b D-v4-4 双校验：/manager/whoami 比对组名（template_source）与 k
    # ——whoami 返回的 template_source 是 agent 侧模板文件名（含 .json），
    # hub 侧 manager_name 已按短名口径规范化：双方去后缀后比对
    try:
        with httpx.Client(timeout=AGENT_CTRL_TIMEOUT_S, trust_env=False) as c:
            r3 = c.post(f"{agent_url}/manager/whoami", json={},
                        headers={"Authorization": f"Bearer {cred}"})
    except (httpx.HTTPError, OSError) as e:
        return 400, {"ok": False, "error": f"组身份校验失败: {type(e).__name__}"}
    who = r3.json() if r3.status_code == 200 and         isinstance(r3.json(), dict) else {}
    tpl_source = who.get("template_source")
    tpl_k = who.get("k")
    # 短名比对：template_source(ops.json) vs manager_name(ops) 去后缀对齐
    tpl_source_short = (tpl_source[:-5]
                        if isinstance(tpl_source, str) and tpl_source.lower().endswith(".json")
                        else tpl_source)
    # D-v4-4 单值口径双校验：cred 即模板 k——固定 k 组 cred 应等于模板 k
    # 明文（对应性被破坏=模板改过 k/接错组）；随机组 tpl_k=None，k 半边
    # 跳过只比组名。门控 tpl_source is not None：CLI 直建纳管方无模板
    # 对应关系，组名/k 无从比对——跳过，维持旧行为。
    k_mismatch = tpl_k is not None and tpl_k != cred
    if manager_name != "default" and tpl_source is not None and (
            tpl_source_short != manager_name or k_mismatch):
        db.audit("system", client_ip, "agent_adopt",
                 f"接入被拒（组名或 k 不匹配）: {hostname}/{manager_name}",
                 hostname, None, "denied", rule_hit="GROUP_K_MISMATCH")
        return 403, {"ok": False,
                     "error": "组名或 k 不匹配：manager_name 必须与 agent 侧"
                              " users/ 模板文件对应（写短名如 ops，或文件名"
                              " ops.json 均可）；cred 必须为该模板签发的凭据"}
    # ③ 落表（auth_mode='agent-local'；派活 Bearer=纳管方凭据，协议不变）
    agent_id = db.ins("INSERT INTO agents(hostname, os, capabilities_json,"
                      " token_hash, agent_url, registered_at, last_heartbeat,"
                      " status, auth_mode, manager_name)"
                      " VALUES(?,?,?,?,?,?,?,?,'agent-local',?)",
                      (hostname,
                       (r.json().get("os") if isinstance(r.json(), dict) else None),
                       "{}", _hash_token(cred), agent_url, _now(), _now(),
                       "offline", manager_name))
    remember_agent_token(hostname, cred, manager_name)
    db.audit("system", client_ip, "agent_adopt",
             f"接入已有 agent: {hostname}（auth_mode=agent-local, manager={name}）",
             hostname, None, "ok")
    return 200, {"ok": True, "id": agent_id, "hostname": hostname,
                 "auth_mode": "agent-local",
                 "notice": "接入成功；凭据由机器主人签发，壳侧 401 不触发 reauth，"
                           "rotate 后请更新壳侧凭据"}


def update_agent_credential(hostname, new_cred, client_ip="", manager_name=""):
    """接入凭据更新端点核心（spec R5：机器主人 rotate 后把新凭据更新进壳）。

    短名口径（用户定案）：manager_name 与落表一致（短名）；不传且该 hostname
    仅一行时按行操作，多行时 400 要求指定组名——一机多组下凭据各自独立，
    必须精确定位改哪一组的行与缓存键。
    """
    hostname = (hostname or "").strip()
    new_cred = (new_cred or "").strip()
    manager_name = (manager_name or "").strip()
    # 短名规范化（与 adopt_agent 同口径）
    if manager_name and manager_name.lower().endswith(".json"):
        manager_name = manager_name[:-5]
    if not hostname:
        return 400, {"ok": False, "error": "hostname 必填"}
    rows = db.q("SELECT id, auth_mode, manager_name FROM agents WHERE hostname=?",
                (hostname,))
    if not rows:
        return 404, {"ok": False, "error": f"目标机不存在: {hostname}"}
    if manager_name:
        row = next((r for r in rows
                    if (r["manager_name"] or "default") == manager_name), None)
        if row is None:
            return 404, {"ok": False,
                         "error": f"{hostname} 下无用户组 {manager_name} 的接入记录"
                                  "（现有组: " + ", ".join(sorted(
                                      {r["manager_name"] or "default" for r in rows})) + "）"}
    elif len(rows) == 1:
        row = rows[0]
    else:
        return 400, {"ok": False,
                     "error": f"{hostname} 有 {len(rows)} 条接入记录（一机多组），"
                              "请指定 manager_name（现有组: " + ", ".join(sorted(
                                  {r["manager_name"] or "default" for r in rows})) + "）"}
    if row["auth_mode"] != "agent-local":
        return 400, {"ok": False,
                     "error": "仅 agent-local 记录支持凭据更新（hub-issued 凭据由壳签发自管）"}
    if not new_cred or len(new_cred) < 12:
        return 400, {"ok": False, "error": "new_cred 必填且长度 ≥12"}
    eff_name = row["manager_name"] or "default"
    db.ex("UPDATE agents SET token_hash=? WHERE id=?",
          (_hash_token(new_cred), row["id"]))
    remember_agent_token(hostname, new_cred, eff_name)
    db.audit("system", client_ip, "agent_cred_update",
             f"更新接入凭据: {hostname}（manager={eff_name}）", hostname, None, "ok")
    return 200, {"ok": True, "hostname": hostname, "manager_name": eff_name}


def forget_agent_token(hostname, manager_name="default"):
    """删除接入记录时同步清派活凭据缓存键（D-v4-4 复合键 host|manager）。"""
    key = f"{hostname}|{manager_name or 'default'}"
    _TOKEN_PLAIN.pop(key, None)


def mark_offline_agents(heartbeat_interval_s=DEFAULT_HEARTBEAT_INTERVAL_S):
    """心跳超 3 周期的 agent 标 offline（壳侧定时任务调用；落系统审计）。"""
    deadline = (datetime.now(timezone.utc) -
                timedelta(seconds=heartbeat_interval_s * OFFLINE_AFTER_PERIODS)
                ).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    rows = db.q("SELECT id, hostname, status FROM agents WHERE status='online'"
                " AND last_heartbeat < ?", (deadline,))
    for r in rows:
        db.ex("UPDATE agents SET status='offline' WHERE id=?", (r["id"],))
        db.audit("system", "", "agent_offline", f"心跳超时标记 offline: {r['hostname']}",
                 r["hostname"], None, "error", error_message="心跳超时(3 周期)")
    return len(rows)


# ---- 能力路由四查 ----

def route_check(host, tool, effective_perms):
    """能力路由四查（host 存在→online/disabled→白名单→tool∈capabilities）。

    返回 (agent_row|None, err_str|None)。err 形如：
      unknown host / agent offline / agent disabled / 主机不在白名单 /
      unsupported tool on host
    """
    # ① 存在
    agent = db.q1("SELECT * FROM agents WHERE hostname=?", (host or "",))
    if agent is None:
        return None, f"unknown host: {host}"
    # ② 在线（disabled/offline 均不派活）
    if agent["status"] == "disabled":
        return None, "agent disabled"
    if agent["status"] != "online":
        return None, "agent offline"
    # ③ 账户主机白名单（权限层已查，防御性复查）
    allowed_hosts = (effective_perms or {}).get("allowed_hosts") or []
    if allowed_hosts and host not in allowed_hosts:
        return None, "主机不在白名单"
    # ④ tool 能力清单（未传 tool 时由 agent 用默认解释器，跳过）
    if tool:
        caps = json.loads(agent["capabilities_json"] or "{}")
        # capabilities: {"pwsh": {"path": ..., "version": ...}, ...}
        if tool not in caps:
            return None, f"unsupported tool on host: {tool}"
    return agent, None


def default_tool_for(agent_row):
    """目标机默认解释器：Windows pwsh 优先，无则 cmd；Linux bash。"""
    try:
        caps = json.loads(agent_row["capabilities_json"] or "{}")
    except (ValueError, TypeError):
        caps = {}
    os_name = (agent_row["os"] or "").lower()
    if "windows" in os_name:
        if "pwsh" in caps:
            return "pwsh"
        if "cmd" in caps:
            return "cmd"
    for t in ("bash", "python", "pwsh", "cmd"):
        if t in caps:
            return t
    return None


# ---- 壳→agent REST 客户端 ----

class AgentClient:
    """壳→agent HTTP 客户端（每请求 Bearer token，async）。"""

    def __init__(self):
        self._client = None

    def _ensure_client(self):
        if self._client is None or self._client.is_closed:
            # trust_env=False：壳→agent 是内网直连，禁止走系统代理
            #（管控机普遍注入 HTTP_PROXY，代理不转发内网地址会返回 501/404 等
            # 伪装响应，污染派活错误语义——adversarial 实测复现）
            self._client = httpx.AsyncClient(timeout=AGENT_HTTP_TIMEOUT_S,
                                             trust_env=False)
        return self._client

    async def aclose(self):
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()

    async def _call(self, agent_row, method, path, json_body=None, params=None,
                    ctrl=False, _retried=False):
        """单次派活调用。返回 (ok, data|None, err_str|None, http_status)。

        agent 复核拒绝约定：agent 返回 HTTP 403 + {error, recheck: true} →
        归一为 PERMISSION_DENIED(agent-recheck)。
        token 失败（401）→ 先经 /ping?reauth=1 触发 agent 重注册恢复壳侧
        token 缓存并重试一次（壳 token 明文仅存内存，壳重启即丢，而 agent
        心跳走库内哈希校验不会自发重注册）；再 401 才 EXEC_ERROR(auth)。
        ctrl=True：控制面短调用（/fetch /tunnel/*），连接超时 30s 档。
        """
        base_url = agent_row["agent_url"] or f"http://{agent_row['hostname']}:9701"
        # token 明文仅在壳侧运行期缓存（落库只存哈希）；丢失时由 401 reauth 自愈
        token = _TOKEN_PLAIN.get(_cred_key(agent_row))
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            client = self._ensure_client()
            orig_timeout = client.timeout
            if ctrl and orig_timeout != AGENT_CTRL_TIMEOUT_S:
                client = httpx.AsyncClient(timeout=AGENT_CTRL_TIMEOUT_S,
                                           trust_env=False)
            try:
                resp = await client.request(method, base_url + path, json=json_body,
                                            params=params, headers=headers)
            finally:
                if ctrl:
                    await client.aclose()
        except (httpx.HTTPError, asyncio.TimeoutError, OSError) as e:
            # 连接池坏连接自愈：agent 重启后旧 TCP 连接 RST，httpx 复用时抛
            # ConnectError/ReadError——连接类错误（非超时）且未重试过 → 重置
            # 连接池重试一次（新连接直达新 agent）；仍失败才透传不可达。
            if not _retried and isinstance(e, (httpx.ConnectError,
                                               httpx.ReadError,
                                               httpx.RemoteProtocolError)):
                print(f"[WARN] 派活连接错误 {type(e).__name__}（疑似连接池"
                      f"坏连接或 agent 启动中），重置连接池重试: {base_url}{path}")
                try:
                    client = self._ensure_client()
                    await client.aclose()
                    self._client = None
                except Exception:
                    pass
                # 短退避：agent 重启窗口（能力探测数秒）内 9701 尚未 bind，
                # 立即重试会二次 ConnectError；0.8s 后新连接大概率可达
                await asyncio.sleep(0.8)
                return await self._call(agent_row, method, path, json_body,
                                        params, ctrl, _retried="second")
            return False, None, f"agent 不可达: {type(e).__name__}", 0
        if resp.status_code == 401:
            # token 缓存缺失/失效自愈：串行触发 agent 重注册（token 轮换，
            # register 响应经 remember_agent_token 恢复缓存），成功则重试一次
            # v4 D-v4-1 R5 门控：reauth 仅限 auth_mode='hub-issued'——
            # agent-local 凭据由机器主人签发，壳无权轮换（触发 = 吊销机器主人
            # 凭据），直接 EXEC_ERROR(auth) + 审计提示 rotate。
            auth_mode = agent_row["auth_mode"] if "auth_mode" in agent_row.keys() \
                else "hub-issued"
            if not _retried and auth_mode == "hub-issued" \
                    and await _reauth_and_check(agent_row, base_url):
                return await self._call(agent_row, method, path, json_body,
                                        params, ctrl, _retried=True)
            if auth_mode == "agent-local":
                db.audit("system", "", "agent_auth_fail",
                         f"agent-local 接入凭据失效: {agent_row['hostname']}"
                         "（接入凭据失效，请机器主人 rotate 后更新壳侧）",
                         agent_row["hostname"], None, "error",
                         error_message="EXEC_ERROR(auth)")
                print(f"[WARN] agent-local 凭据失效: {agent_row['hostname']}"
                      "（不触发 reauth；请机器主人 rotate 后更新壳侧凭据）")
                return False, None, "EXEC_ERROR(auth): 接入凭据失效，" \
                    "请机器主人 rotate 后更新壳侧凭据", 401
            print(f"[WARN] agent token 校验失败: {agent_row['hostname']}（可能已重注册）")
            return False, None, "token 校验失败(agent)", 401
        try:
            data = resp.json()
        except ValueError:
            data = {"raw": resp.text[:500]}
            # 5xx + 非 JSON 响应体 = 连接路径上被中间层（管控透明代理/DPI 注入
            # HTML 页）污染——agent 本体只回 JSON。丢弃当前连接池（防复用坏
            # 连接）并重试；注入可能持续数秒（DPI 判定窗口），故最多重试 2 次、
            # 每次间隔 0.4s；再失败才按 HTTP <code> 透传。
            if resp.status_code >= 500 and _retried != "second":
                # _retried 形态：False=未重试；True=已重试 1 次（还可再 1 次）；
                # "second"=已重试 2 次（放弃）
                nxt = True if _retried is False else "second"
                print(f"[WARN] 派活响应为非 JSON {resp.status_code}"
                      f"（疑似中间层注入），重置连接池重试: {base_url}{path}")
                try:
                    client = self._ensure_client()
                    await client.aclose()
                    self._client = None
                except Exception:
                    pass
                await asyncio.sleep(0.4)
                return await self._call(agent_row, method, path, json_body,
                                        params, ctrl, _retried=nxt)
        if resp.status_code == 403 and data.get("recheck"):
            # agent 侧复核拒绝 → PERMISSION_DENIED（agent-recheck）
            return False, data, f"agent-recheck: {data.get('error', '复核拒绝')}", 403
        if resp.status_code >= 400:
            print(f"[DBG] {method} {path} -> {resp.status_code} body={resp.text[:200]!r} "
                  f"url={base_url}{path}")
            return False, data, data.get("error", f"HTTP {resp.status_code}"), resp.status_code
        return True, data, None, resp.status_code

    # --- 执行类端点（Interfaces 3 契约）---

    async def ping(self, agent_row):
        return await self._call(agent_row, "GET", "/ping")

    async def exec_sync(self, agent_row, request_id, tool, command, timeout_s, cwd=None):
        return await self._call(agent_row, "POST", "/exec", json_body={
            "request_id": request_id, "tool": tool, "command": command,
            "timeout_s": timeout_s, "cwd": cwd})

    async def job_start(self, agent_row, job_id, tool, command, cwd=None):
        return await self._call(agent_row, "POST", "/job/start", json_body={
            "job_id": job_id, "tool": tool, "command": command, "cwd": cwd})

    async def job_status(self, agent_row, job_id):
        return await self._call(agent_row, "GET", "/job/status",
                                params={"job_id": job_id})

    async def job_log(self, agent_row, job_id, offset):
        return await self._call(agent_row, "GET", "/job/log",
                                params={"job_id": job_id, "offset": offset})

    async def job_cancel(self, agent_row, job_id):
        return await self._call(agent_row, "POST", "/job/cancel",
                                json_body={"job_id": job_id})

    async def fs_list(self, agent_row, path):
        return await self._call(agent_row, "POST", "/fs/list", json_body={"path": path})

    async def fs_read(self, agent_row, path):
        return await self._call(agent_row, "POST", "/fs/read", json_body={"path": path})

    async def fs_write(self, agent_row, path, content_b64, overwrite):
        return await self._call(agent_row, "POST", "/fs/write", json_body={
            "path": path, "content_base64": content_b64, "overwrite": overwrite})

    # --- v3.2 增量端点（D-v3-9 / D-v3-11）---

    async def http_fetch(self, agent_row, request_id, url, method, headers,
                         body=None, timeout_s=15):
        """POST /fetch（agent 在目标机本机发起 HTTP；壳不解析响应内容）。"""
        return await self._call(agent_row, "POST", "/fetch", json_body={
            "request_id": request_id, "url": url, "method": method,
            "headers": headers, "body": body, "timeout_s": timeout_s,
            "max_redirects": 5}, ctrl=True)

    async def tunnel_open(self, agent_row, tunnel_id, port, ttl_seconds,
                          hub_data_port=None, hub_data_host=None):
        """POST /tunnel/open：agent 对壳 data_port 出站建数据连接池 +
        本机 connect 127.0.0.1:<port>（目标硬锚定回环）。

        D-v4-3-SEC 批次二（P1-2）：跨主机隧道数据面——agent 的补池连接目标是
        壳的 data_port，壳与 agent 不同机时 127.0.0.1 必然失败。hub_data_host
        由调用方传 tunnels.advertise_host()（mcp_host 具体 IP 直接用；0.0.0.0
        探测内网 IP），随派活体下发；agent 侧 CFG_HUB_DATA_HOST 落值。
        """
        return await self._call(agent_row, "POST", "/tunnel/open", json_body={
            "tunnel_id": tunnel_id, "port": port, "ttl_seconds": ttl_seconds,
            "hub_data_port": hub_data_port, "hub_data_host": hub_data_host},
            ctrl=True)

    async def tunnel_close(self, agent_row, tunnel_id):
        """POST /tunnel/close：agent 关本地连接并清理活动隧道表项。"""
        return await self._call(agent_row, "POST", "/tunnel/close",
                                json_body={"tunnel_id": tunnel_id}, ctrl=True)

    async def tunnel_close_by_host(self, hostname, tunnel_id):
        """按主机名关隧道（expire 守护线程用；agent 不可达时静默失败）。"""
        row = db.q1("SELECT * FROM agents WHERE hostname=?", (hostname,))
        if row is None:
            return False, None, "unknown host", 0
        return await self.tunnel_close(row, tunnel_id)


# agent token 明文的运行期内存缓存 {hostname: token}
# （设计说明：token_hash 落库满足"只存哈希"的安全约束；派活需要明文，
#   由注册响应一次性下发给 agent 并在本缓存持有——壳重启后由 401 reauth 自愈。）

def _cred_key(agent_row):
    """D-v4-4：派活凭据缓存键 (hostname, manager_name) 复合——同机不同组
    各自凭据独立缓存/路由；存量行 manager_name='default' 天然兼容。"""
    return f"{agent_row['hostname']}|{agent_row['manager_name'] or 'default'}"

_TOKEN_PLAIN = {}

# 串行化重注册触发（并发派活同时 401 时只放第一个去轮换 token，其余拿到锁后
# 直接发现缓存已恢复，不重复轮换）
_REAUTH_LOCK = asyncio.Lock()


async def _reauth_and_check(agent_row, base_url):
    """token 缓存缺失/失效的自愈通道：触发 agent 重注册恢复缓存。

    GET {agent}/ping?reauth=1（免 Bearer；agent 仅在 token 哈希与登记不一致
    时重注册轮换）。注册成功路径会 remember_agent_token 回填本缓存。
    返回 True=缓存已恢复可重试；False=agent 不可达或未轮换（维持 401）。
    """
    async with _REAUTH_LOCK:
        hostname = agent_row["hostname"]
        try:
            async with httpx.AsyncClient(timeout=AGENT_CTRL_TIMEOUT_S,
                                         trust_env=False) as c:
                r = await c.get(f"{base_url}/ping", params={"reauth": "1"})
            if r.status_code != 200:
                return False
        except (httpx.HTTPError, OSError):
            return False
        return hostname in _TOKEN_PLAIN


def remember_agent_token(hostname, token, manager_name=None):
    """注册/接入成功后壳侧缓存凭据明文（供派活 Bearer 头）。

    D-v4-3：同步落 agents.token_enc（机器绑定 XOR+base64 混淆）——壳重启后
    restore_token_cache() 解码回填，agent-local 行不再因重启永久失去派活能力。
    D-v4-4：缓存键改 (hostname|manager_name) 复合（同机不同组各自凭据）；
    manager_name=None 时按 default（兼容既有调用）。"""
    key = f"{hostname}|{manager_name or 'default'}"
    _TOKEN_PLAIN[key] = token
    try:
        db.ex("UPDATE agents SET token_enc=? WHERE hostname=? AND manager_name=?",
              (_enc_token(token), hostname, manager_name or 'default'))
    except Exception:
        pass  # 混淆落库失败不阻断接入（重启后该行退化为需重新 adopt/rotate）


# ---- 凭据混淆与恢复（D-v4-3：壳重启后 agent-local 派活缓存重建）----
# D-v4-3-SEC 批次三（P2-1 升级）：密钥不再由 hostname+固定盐确定性派生（hostname
# 可枚举、算法在源码内——DB+源码同拖即全还原），改为 **库外随机密钥文件**：
#   hub_secret.key（与 gateway.db 同目录，base64 32 字节随机数）
#   · 首次生成后持久复用；丢失 → 旧 token_enc 全部不可解（行退化为需重新 adopt）
#   · 权限模型与 gateway.db 分离：单独删除/收紧该文件即可吊销全部恢复能力
#   · 威胁模型：拿到 DB 还需再拿到 key 文件才能还原——两文件通常同目录，
#     防护仍有限（诚实声明：等价"防肉眼直读+防 DB 单文件拖走"），真机密级
#     场景应改 DPAPI/OS keychain（标准库无接口，留待升级）

_ENC_KEY = None   # 进程级密钥缓存（见 _enc_key()）
_ENC_KEY_FILE = None  # main() 设定：BASE/hub_secret.key


def _enc_key():
    """恢复密钥：库外文件随机 32 字节（无则生成落盘 0600 等价）。"""
    global _ENC_KEY
    if _ENC_KEY is None:
        if _ENC_KEY_FILE is None:
            # 测试/未初始化场景兜底：退回 hostname 派生（旧语义）
            import socket
            seed = f"chm-token-enc::{socket.gethostname().lower()}::v1"
            _ENC_KEY = hashlib.sha256(seed.encode("utf-8")).digest()
            return _ENC_KEY
        p = Path(_ENC_KEY_FILE)
        try:
            if p.exists():
                raw = base64.b64decode(p.read_text(encoding="ascii").strip())
                if len(raw) == 32:
                    _ENC_KEY = raw
                else:
                    raise ValueError("key 文件长度异常")
            else:
                _ENC_KEY = secrets.token_bytes(32)
                p.write_text(base64.b64encode(_ENC_KEY).decode("ascii"),
                             encoding="ascii")
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass  # Windows chmod 语义有限，尽力而为
        except (OSError, ValueError):
            # 读写失败兜底：退回 hostname 派生（旧语义，不阻断启动）
            import socket
            seed = f"chm-token-enc::{socket.gethostname().lower()}::v1"
            _ENC_KEY = hashlib.sha256(seed.encode("utf-8")).digest()
    return _ENC_KEY


def set_enc_key_file(path):
    """main() 注入密钥文件路径（必须在 restore_token_cache() 之前调用）。"""
    global _ENC_KEY_FILE
    _ENC_KEY_FILE = str(path)


def _enc_token(token):
    """凭据混淆：XOR 密钥流 + base64（可逆混淆，非加密；与 token_hash 互补）。"""
    key = _enc_key()
    data = token.encode("utf-8")
    enc = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    return base64.b64encode(enc).decode("ascii")


def _dec_token(enc_str):
    """混淆还原（失败返回 None）。"""
    try:
        key = _enc_key()
        enc = base64.b64decode(enc_str)
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(enc)).decode("utf-8")
    except Exception:
        return None


def restore_token_cache():
    """壳启动时从 agents.token_enc 恢复派活凭据缓存（agent-local 与存量
    hub-issued 行均恢复——hub-issued 行存的是壳签发 token 的混淆，语义一致）。
    返回恢复行数。"""
    n = 0
    try:
        for r in db.q("SELECT hostname, token_enc, manager_name FROM agents"
                      " WHERE token_enc IS NOT NULL AND token_enc != ''"):
            tok = _dec_token(r["token_enc"])
            if tok:
                _TOKEN_PLAIN[f"{r['hostname']}|{r['manager_name'] or 'default'}"] = tok
                n += 1
    except Exception:
        pass
    if n:
        print(f"[i] 已从库恢复 {n} 行接入凭据缓存（agent 派活立即可用）")
    return n


def _get_agent_token(agent_row):
    return _TOKEN_PLAIN.get(agent_row["hostname"])
