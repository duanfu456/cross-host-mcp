# -*- coding: utf-8 -*-
"""audit.py — 审计落库与执行明细日志（D-v4-2 拆分 + D-v4-3 R5 增强）。
全局单例 _LOG_LOCK 唯一归属本模块。依赖：conf（LOGS_DIR/EXEC_LOG/get_config）、
store（adb_ex/adb_q）、policy（manager_permissions——log_policy 判定）。

D-v4-3 R5：①audit 行增列 client_ip/request_id/stdout_digest（幂等加列）
②log_policy 写入粒度（per-manager all|fail-only|none；none 非 root 拒绝在
  api 层校验，root 管理操作不受影响照记）③audit_retention_days 留存清理。"""
import threading
import time

from .conf import EXEC_LOG, LOGS_DIR, get_config
from .store import adb_ex, adb_q

_LOG_LOCK = threading.Lock()

# audit 覆盖面（spec R1）：执行类端点 + 管理操作 + 匿名 401 全记；
# 读类高频端点（fs_list/fs_read/job_status/job_log/ping）放行不记、仅拒绝记。
_AUDIT_READ_ENDPOINTS = ("fs_list", "fs_read", "job_status", "job_log", "ping")


def _log_policy(name):
    """读取纳管方 log_policy（spec R4）：返回 (level, detail)；
    未配置 → ("all", "summary")（默认记全部/摘要）。"""
    from .store import manager_permissions
    perms = manager_permissions(name)
    lp = (perms or {}).get("log_policy") or {}
    level = lp.get("level") or "all"
    detail = lp.get("detail") or "summary"
    if level not in ("all", "fail-only", "none"):
        level = "all"
    if detail not in ("full", "summary"):
        detail = "summary"
    return level, detail


def audit_record(manager_name, tool, command, result, duration_ms=None,
                 client_ip="", request_id="", stdout_digest=""):
    """audit 表落库（spec R1 + D-v4-3 R5）：command 截断 2000；失败降级 [WARN]
    不阻断执行。读类高频端点放行不记；log_policy 写入粒度：
    - fail-only：仅 result 非成功时落库
    - none：完全不落（root 管理操作不受影响——调用方传 force=True 跳过策略）"""
    try:
        ok = str(result or "").startswith("ok")
        if tool in _AUDIT_READ_ENDPOINTS and ok:
            return
        level, _detail = _log_policy(manager_name)
        if level == "none":
            return
        if level == "fail-only" and ok:
            return
        cmd = str(command or "")[:2000]
        adb_ex("INSERT INTO audit(ts, manager_name, tool, command, result,"
               " duration_ms, client_ip, request_id, stdout_digest)"
               " VALUES(?,?,?,?,?,?,?,?,?)",
               (time.strftime("%Y-%m-%dT%H:%M:%S"), manager_name, tool, cmd,
                str(result or "")[:500], duration_ms,
                str(client_ip or "")[:64], str(request_id or "")[:64],
                str(stdout_digest or "")[:200]))
    except Exception as e:  # 兜底：落库任何异常不得扩散到执行链路
        print(f"[WARN] audit 落库失败: {type(e).__name__}")


def audit_query(name=None, tool=None, since=None, limit=100, offset=0):
    """按纳管方/工具/时间过滤查询（D-v4-3 R5 /manager/audit 后端）。
    返回行列表（倒序）；limit 钳制 ≤500。"""
    limit = max(1, min(int(limit or 100), 500))
    offset = max(0, int(offset or 0))
    where, params = [], []
    if name:
        where.append("manager_name=?")
        params.append(name)
    if tool:
        where.append("tool=?")
        params.append(tool)
    if since:
        where.append("ts>=?")
        params.append(since)
    sql = "SELECT * FROM audit"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params += [limit, offset]
    return [dict(r) for r in adb_q(sql, params)]


def audit_retention_cleanup():
    """留存清理（D-v4-3 R5）：删除超过 audit_retention_days 的行（后台低频调
    用）；清理动作自身落一条审计（root 域，含删除行数）。返回删除行数。"""
    days = int(get_config().get("audit_retention_days") or 90)
    cutoff = time.strftime("%Y-%m-%dT%H:%M:%S",
                           time.localtime(time.time() - days * 86400))
    n = adb_ex("DELETE FROM audit WHERE ts < ?", (cutoff,))
    if n:
        adb_ex("INSERT INTO audit(ts, manager_name, tool, command, result)"
               " VALUES(?,?,?,?,?)",
               (time.strftime("%Y-%m-%dT%H:%M:%S"), "system", "retention",
                f"cleanup cutoff={cutoff}", f"ok deleted={n}"))
    return n or 0


# D-v4-3-SEC 批次五：审计对账游标 {manager_name: last_pushed_id}（内存态，
# agent 重启后归零重推——壳侧按 (manager_name, id) 幂等去重）。单一游标按
# 纳管方维度推进：推送确认后由 uplink 推进 advance_audit_cursor。
_AUDIT_PUSH_CURSOR = {}


def audit_since_cursor(name=None):
    """审计对账游标读取：指定纳管方返回其已推送水位；无记录返回 0（首轮全量）。"""
    return _AUDIT_PUSH_CURSOR.get(name or "__global__", 0)


def advance_audit_cursor(name, new_watermark):
    """推送成功后推进游标（仅 uplink 调用；壳侧 200 确认才推进）。"""
    _AUDIT_PUSH_CURSOR[name or "__global__"] = max(
        int(new_watermark or 0), _AUDIT_PUSH_CURSOR.get(name or "__global__", 0))


def audit_fetch_since(since_id, limit=200, manager_name=None):
    """按 id 游标取增量审计行（D-v4-3-SEC 批次五：/manager/* 提权操作
    回传壳侧审计——心跳体 audit_since 游标 → 壳拉取落 gateway.db audit_log，
    壳管理员对「权限扩散/纳管方增删改/rotate」不再失明）。
    返回行 dict 列表（升序）。

    V1 横向泄露收敛（与 /manager/audit 查询端同款收敛）：manager_name 非 None
    时只取该纳管方的行——推送主体是单个纳管方凭据，此前全量取数会把其他
    组的审计行一并推给该组 hub（壳侧归属记错 + 信息跨组泄露）。
    """
    limit = max(1, min(int(limit or 200), 500))
    since = int(since_id or 0)
    if manager_name:
        rows = adb_q("SELECT id, ts, manager_name, tool, command, result,"
                     " duration_ms, client_ip, request_id FROM audit"
                     " WHERE id > ? AND manager_name = ? ORDER BY id ASC LIMIT ?",
                     (since, manager_name, limit))
    else:
        rows = adb_q("SELECT id, ts, manager_name, tool, command, result,"
                     " duration_ms, client_ip, request_id FROM audit"
                     " WHERE id > ? ORDER BY id ASC LIMIT ?", (since, limit))
    return [dict(r) for r in rows]


def log_execution(source_ip, req_id, tool, command, result_desc):
    """logs/executions.log 追加一行（纯文本；不含 token 明文）。"""
    LOGS_DIR.mkdir(exist_ok=True)
    line = (f"{time.strftime('%Y-%m-%dT%H:%M:%S')}\t{source_ip}\t{req_id}\t"
            f"{tool}\t{command[:1500]}\t{result_desc}\n")
    with _LOG_LOCK:
        with open(EXEC_LOG, "a", encoding="utf-8", errors="replace") as f:
            f.write(line)
