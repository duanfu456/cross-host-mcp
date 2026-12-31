# -*- coding: utf-8 -*-
"""store.py — agent.db 全部（D-v4-2 拆分：agent.py 161-332 / 2070-2083 段机械搬家）。

全局单例 _ADB_CONN 唯一归属本模块；_MGR_TOOL_FAMILIES（managers 表域常量）
归本模块，policy/api 引用。依赖：conf（DB_PATH/CFG）。
"""
import json
import sqlite3
import threading

from .conf import DB_PATH

# 并发访问语义（spec R1 定案实现任务 10.1）：单例连接 + threading.Lock 串行化写。
# 短事务、WAL 允许并发读；锁异常 SHALL NOT 扩散到请求链路（落库失败降级 [WARN]）。
_ADB_CONN = None
_ADB_LOCK = threading.RLock()

# per-manager 分权端点族（spec R3：七端点族，覆盖 agent 全部执行面）
_MGR_TOOL_FAMILIES = ("exec", "job", "fs_list", "fs_read", "fs_write", "fetch", "tunnel")


def adb_init():
    """agent.db 初始化（幂等）：WAL 模式 + managers/audit 两表。重启不重复建表、
    不动既有数据。表结构 = spec R1 原文（cred_hash 格式串见 hash_credential）。"""
    global _ADB_CONN
    with _ADB_LOCK:
        if _ADB_CONN is not None:
            return
        _ADB_CONN = sqlite3.connect(str(DB_PATH), check_same_thread=False)
        _ADB_CONN.row_factory = sqlite3.Row
        _ADB_CONN.execute("PRAGMA journal_mode=WAL")
        _ADB_CONN.execute("PRAGMA synchronous=NORMAL")
        _ADB_CONN.execute("PRAGMA busy_timeout=5000")
        _ADB_CONN.executescript("""
        CREATE TABLE IF NOT EXISTS managers(
          name TEXT UNIQUE,
          cred_hash TEXT,
          permissions TEXT,
          hub_url TEXT,
          enabled INTEGER DEFAULT 1,
          created_at TEXT,
          last_seen TEXT,
          template_source TEXT);
        CREATE TABLE IF NOT EXISTS _users_migrate(
          done TEXT);
        CREATE TABLE IF NOT EXISTS audit(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ts TEXT,
          manager_name TEXT,
          tool TEXT,
          command TEXT,
          result TEXT,
          duration_ms INTEGER);
        """)
        # D-v4-3 R5 幂等加列（存量库 ALTER；重复执行 PRAGMA 检查跳过）
        cols = {r[1] for r in _ADB_CONN.execute("PRAGMA table_info(audit)")}
        for col, ddl in (("client_ip", "TEXT"), ("request_id", "TEXT"),
                         ("stdout_digest", "TEXT")):
            if col not in cols:
                _ADB_CONN.execute(f"ALTER TABLE audit ADD COLUMN {col} {ddl}")
        # D-v4-4：managers.template_source（模板来源文件名，null=CLI 随机）
        mcols = {r[1] for r in _ADB_CONN.execute("PRAGMA table_info(managers)")}
        if "template_source" not in mcols:
            _ADB_CONN.execute("ALTER TABLE managers ADD COLUMN template_source TEXT")
        _ADB_CONN.commit()


def adb_q(sql, params=()):
    """查询（SELECT）——Row 列表；连接未初始化返回空。"""
    with _ADB_LOCK:
        if _ADB_CONN is None:
            return []
        try:
            return _ADB_CONN.execute(sql, params).fetchall()
        except sqlite3.Error:
            return []


def adb_ex(sql, params=()):
    """写入（INSERT/UPDATE/DELETE）；失败降级返回 False，不抛出扩散到请求链路。
    D-v4-3 R5：DELETE 返回受影响行数（int），其余语句成功返回 True。"""
    with _ADB_LOCK:
        if _ADB_CONN is None:
            return False
        try:
            cur = _ADB_CONN.execute(sql, params)
            _ADB_CONN.commit()
            if sql.lstrip().upper().startswith("DELETE"):
                return cur.rowcount
            return True
        except sqlite3.Error as e:
            print(f"[WARN] agent.db 写入失败: {type(e).__name__}")
            return False


def default_permissions_denied():
    """默认全拒基线（spec R3 定案 D2）：全部端点族开关 false + ro。
    D-v4-3：迁移特例已删——permissions IS NULL 一律按本基线拒绝，
    机器主人 set-perms / --role 显式配置后按配置生效。"""
    return {"tools": {k: False for k in _MGR_TOOL_FAMILIES},
            "paths_allow": [], "paths_deny": [], "cmd_deny": [],
            "rw_level": "ro"}


def manager_permissions(name):
    """读取纳管方 permissions：NULL/非法 JSON → None（默认全拒）。"""
    rows = adb_q("SELECT name, permissions FROM managers WHERE name=?", (name,))
    if not rows:
        return None
    raw = rows[0]["permissions"]
    if raw is None:
        return None
    try:
        p = json.loads(raw)
        return p if isinstance(p, dict) else None
    except ValueError:
        return None


def summarize_mgr_perms(perms):
    """/manager/list 权限摘要（不回 cred_hash）。"""
    if not perms:
        return "全拒"
    tools = perms.get("tools") or {}
    on = [k for k in _MGR_TOOL_FAMILIES if tools.get(k)]
    rw = perms.get("rw_level") or "ro"
    pa = perms.get("paths_allow") or []
    return f"工具 {len(on)}/{len(_MGR_TOOL_FAMILIES)} · {rw} · 路径{len(pa)} 项"
