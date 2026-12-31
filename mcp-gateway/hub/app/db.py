# -*- coding: utf-8 -*-
"""
db.py — SQLite WAL 单库五表初始化与种子数据（cross-host-mcp 壳）

五表（design D6/D-v3-7）：
  accounts          接入账户（bcrypt 哈希 + permissions_json）
  audit_log         审计日志（四态 ok/denied/blocked/error）
  interceptor_rules 高危指令黑名单（CRITICAL/HIGH 正则）
  agents            目标机 agent 注册表
  role_templates    角色模板（4 内置 + 自建）

约定：
  - permissions_json 中 allowed_commands == ["*"] 表示"命令不限"（仅内置 admin-cli
    模板使用；管理页提交的裸 "*" 会被 400 拒绝，防误配）。
  - allowed_hosts / allowed_paths / allowed_ips 空数组 = 不限。
  - 首启：无管理员时以固定默认口令 "Admin@123" 创建 admin（返回给调用方打印
    提示，不落明文日志）；老库（已有 admin）不受影响。
"""

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

# ---- 全局连接（个人工具量级：单连接 + 互斥锁，WAL 模式支撑读并发）----
_DB_PATH = None
_CONN = None
_LOCK = threading.RLock()

SCHEMA_VERSION = "3.1"

# 内置角色模板（D-v3-7：readonly / builder / deployer / admin-cli）
BUILTIN_TEMPLATES = [
    {
        "name": "readonly",
        "description": "只读巡检：fs_list/file_read/proc_status/hosts，ro；主机路径不限",
        "is_builtin": 1,
        "permissions_json": {
            "tools": {"fs_list": True, "file_read": True, "file_write": False,
                      "proc_exec": False, "proc_start": False, "proc_status": True,
                      "hosts": True},
            "allowed_hosts": [],        # 空 = 不限
            "allowed_ips": [],          # 空 = 不限来源
            "allowed_paths": [],        # 空 = 不限
            "denied_paths": [],
            "allowed_commands": [],     # 只读账户不开 proc 类工具，命令白名单无关
            "denied_commands": [],
            "read_write_level": "ro",
            "high_level_action": "block",
        },
    },
    {
        "name": "builder",
        "description": "构建调试：6/7 工具（无 file_write），rw；命令白 git/python/npm/pwsh",
        "is_builtin": 1,
        "permissions_json": {
            "tools": {"fs_list": True, "file_read": True, "file_write": False,
                      "proc_exec": True, "proc_start": True, "proc_status": True,
                      "hosts": True},
            "allowed_hosts": [],        # 建户时按模板要求填写（前端强制）
            "allowed_ips": [],
            "allowed_paths": [],
            "denied_paths": [],
            "allowed_commands": ["git", "python", "npm", "pwsh"],
            "denied_commands": [],
            "read_write_level": "rw",
            "high_level_action": "block",
        },
    },
    {
        "name": "deployer",
        "description": "部署运维：7/7 工具，rw；命令白 git/python/npm/pwsh/curl；HIGH=block",
        "is_builtin": 1,
        "permissions_json": {
            "tools": {"fs_list": True, "file_read": True, "file_write": True,
                      "proc_exec": True, "proc_start": True, "proc_status": True,
                      "hosts": True},
            "allowed_hosts": [],
            "allowed_ips": [],
            "allowed_paths": [],
            "denied_paths": [],
            "allowed_commands": ["git", "python", "npm", "pwsh", "curl"],
            "denied_commands": [],
            "read_write_level": "rw",
            "high_level_action": "block",
        },
    },
    {
        "name": "admin-cli",
        "description": "完全信任：7/7 工具，rw；命令不限（仍过 CRITICAL 拦截）；HIGH=allow",
        "is_builtin": 1,
        "permissions_json": {
            "tools": {"fs_list": True, "file_read": True, "file_write": True,
                      "proc_exec": True, "proc_start": True, "proc_status": True,
                      "hosts": True},
            "allowed_hosts": [],
            "allowed_ips": [],          # 建议部署时配 B 机 IP（文档标注）
            "allowed_paths": [],
            "denied_paths": [],
            "allowed_commands": ["*"],  # 内部约定：["*"] = 命令不限（裸 * 不允许从管理页提交）
            "denied_commands": [],
            "read_write_level": "rw",
            "high_level_action": "allow",
        },
    },
]


def now_iso():
    """当前 UTC 时间 ISO 字符串（审计/账户/agent 时间戳统一格式）。"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def init(db_path):
    """初始化数据库连接并建表/播种（重复启动安全：IF NOT EXISTS + 幂等种子）。

    首启自愈：db_path 的父目录不存在时自动创建——sqlite3.connect 不会建父
    目录，发布包按安全口径排除 data/（运行库+密钥不入包），相对路径
    db_path 首启必然撞"父目录缺失 → unable to open database file"崩溃。
    """
    global _DB_PATH, _CONN
    _DB_PATH = db_path
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    _CONN = sqlite3.connect(db_path, check_same_thread=False)
    _CONN.row_factory = sqlite3.Row
    with _LOCK:
        _CONN.execute("PRAGMA journal_mode=WAL")
        _CONN.execute("PRAGMA synchronous=NORMAL")
        _CONN.executescript("""
        CREATE TABLE IF NOT EXISTS schema_meta(
          key TEXT PRIMARY KEY, value TEXT);

        CREATE TABLE IF NOT EXISTS accounts(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,          -- bcrypt（$2b$ 前缀）
          enabled INTEGER NOT NULL DEFAULT 1,
          failed_attempts INTEGER NOT NULL DEFAULT 0,
          locked_until TEXT,                    -- ISO UTC，NULL=未锁定；落库跨重启有效
          created_at TEXT,
          last_used_at TEXT,
          permissions_json TEXT NOT NULL DEFAULT '{}'
        );

        CREATE TABLE IF NOT EXISTS audit_log(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ts TEXT NOT NULL,
          account_id INTEGER,
          username TEXT,
          client_ip TEXT,
          tool_name TEXT,
          command_line TEXT,                    -- 截断 2000 字符
          target_host TEXT,                     -- agents 主机名；壳内事件记 hub
          job_id TEXT,
          result_status TEXT NOT NULL,          -- ok / denied / blocked / error
          rule_hit TEXT,                        -- 命中规则（含 agent-recheck 来源标注）
          error_message TEXT,
          duration_ms INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);
        CREATE INDEX IF NOT EXISTS idx_audit_user_ip ON audit_log(username, client_ip);
        CREATE INDEX IF NOT EXISTS idx_audit_status ON audit_log(result_status);

        CREATE TABLE IF NOT EXISTS interceptor_rules(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          pattern TEXT NOT NULL,
          level TEXT NOT NULL,                  -- CRITICAL / HIGH
          action TEXT NOT NULL DEFAULT 'deny',  -- deny（allow_override 仅 HIGH 预留）
          description TEXT,
          enabled INTEGER NOT NULL DEFAULT 1,
          created_at TEXT
        );

        CREATE TABLE IF NOT EXISTS agents(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          hostname TEXT UNIQUE NOT NULL,
          os TEXT,
          capabilities_json TEXT,               -- shutil.which 实测探测结果
          token_hash TEXT,                      -- 签发 agent token 的 sha256（不存明文）
          agent_url TEXT,                       -- 注册时上报的 http://ip:port（派活目标）
          registered_at TEXT,
          last_heartbeat TEXT,
          status TEXT NOT NULL DEFAULT 'online',-- online / offline / disabled
          ops_config_json TEXT                  -- D-v3-12 运维层期望配置（NULL=未配置协商）
        );

        CREATE TABLE IF NOT EXISTS role_templates(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT UNIQUE NOT NULL,
          description TEXT,
          is_builtin INTEGER NOT NULL DEFAULT 0,
          permissions_json TEXT NOT NULL
        );
        """)
        # schema 版本标记
        _CONN.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES('schema_version', ?)",
            (SCHEMA_VERSION,))
        _CONN.commit()
    # 存量库幂等迁移：v3.1 gateway.db 无 ops_config_json 列（ALTER TABLE 幂等）
    _cols = {r[1] for r in _CONN.execute("PRAGMA table_info(agents)").fetchall()}
    if "ops_config_json" not in _cols:
        _CONN.execute("ALTER TABLE agents ADD COLUMN ops_config_json TEXT")
        _CONN.commit()
    # v4（D-v4-1 R5）：agents 表幂等加 auth_mode 列（hub-issued=壳签发凭据；
    # agent-local=机器主人签发的纳管方凭据——adopt 接入，壳无权轮换）
    if "auth_mode" not in _cols:
        _CONN.execute("ALTER TABLE agents ADD COLUMN auth_mode TEXT DEFAULT 'hub-issued'")
        _CONN.commit()
    # v4 D-v4-3：agents 表幂等加 token_enc 列——接入凭据混淆密文（机器绑定
    # XOR+base64，非加密；防 DB 拖走直读明文，壳本机启动时恢复派活缓存）。
    # 背景：注册协议删除后 hub-issued reauth 自愈通道不复存在，agent-local 行
    # 壳重启后明文缓存全空 → 永久无法派活；spec R5「rotate 后更新壳侧」语义
    # 要求壳侧持有可恢复凭据。
    if "token_enc" not in _cols:
        _CONN.execute("ALTER TABLE agents ADD COLUMN token_enc TEXT")
        _CONN.commit()
    # D-v4-4：agents.manager_name（用户模板文件名含后缀，default=存量迁移）
    # ——唯一键语义 (hostname, manager_name)：同机不同组可分别接入
    if "manager_name" not in _cols:
        _CONN.execute("ALTER TABLE agents ADD COLUMN manager_name TEXT DEFAULT 'default'")
        _CONN.commit()
    _CONN.execute("UPDATE agents SET manager_name='default' WHERE manager_name IS NULL")
    _CONN.commit()
    _CONN.execute("UPDATE agents SET auth_mode='hub-issued' WHERE auth_mode IS NULL")
    _CONN.commit()
    # 幂等种子
    seed_role_templates()
    seed_interceptor_rules()


def q(sql, params=()):
    """查询（SELECT）——返回 Row 列表。"""
    with _LOCK:
        cur = _CONN.execute(sql, params)
        return cur.fetchall()


def q1(sql, params=()):
    """查询单行（无则 None）。"""
    rows = q(sql, params)
    return rows[0] if rows else None


def ex(sql, params=()):
    """写入（INSERT/UPDATE/DELETE），返回 rowcount 并提交。"""
    with _LOCK:
        cur = _CONN.execute(sql, params)
        _CONN.commit()
        return cur.rowcount


def ins(sql, params=()):
    """写入并返回 lastrowid。"""
    with _LOCK:
        cur = _CONN.execute(sql, params)
        _CONN.commit()
        return cur.lastrowid


def seed_role_templates():
    """内置 4 模板播种（幂等：已存在同名则跳过，不覆盖管理员可能的修改）。"""
    for t in BUILTIN_TEMPLATES:
        row = q1("SELECT id FROM role_templates WHERE name=?", (t["name"],))
        if row is None:
            ins("INSERT INTO role_templates(name, description, is_builtin, permissions_json)"
                " VALUES(?,?,?,?)",
                (t["name"], t["description"], t["is_builtin"],
                 json.dumps(t["permissions_json"], ensure_ascii=False)))


def seed_interceptor_rules():
    """默认高危黑名单种子（幂等）。清单依据 dangerous-command-interceptor spec。

    D-v4-3-SEC P1 链6：存量库增量补种——按 pattern 精确匹配逐条检查缺失项
    （编码执行形态 4 条新规则），缺失即补插；不覆盖管理员可能的自定义修改。
    """
    critical = [
        # (pattern, description)
        (r"rm\s+(-{1,2}[\w-]+\s+)*-{1,2}(rf|fr)\b", "rm 递归强制删除（-rf/-fr 变体）"),
        (r"rm\s+(-{1,2}[\w-]+\s+)*-{1,2}r\w*\s+(-{1,2}[\w-]+\s+)*-{1,2}f\w*\b", "rm 递归+强制双旗标"),
        (r"rm\s+(-{1,2}[\w-]+\s+)*-{1,2}f\w*\s+(-{1,2}[\w-]+\s+)*-{1,2}r\w*\b", "rm 强制+递归双旗标"),
        (r"rm\s+(-{1,2}[\w-]+\s+)*-{1,2}r\w*\s+(\"|')?(/|~|\*)", "rm 递归删除指向 / ~ *"),
        (r"--no-preserve-root", "rm 越权保留根保护"),
        (r"\bmkfs(\.\w+)?\b", "mkfs 格式化文件系统"),
        (r"\bdd\s+[^|;&]*\bof=/dev/", "dd 覆写块设备"),
        (r":\(\)\{:\|:&\};:", "fork 炸弹"),
        (r"chmod\s+-R\s+777\s+/(?:\s|$)", "根目录全开放递归授权"),
        (r"\bshutdown\b", "shutdown 关机"),
        (r"\breboot\b", "reboot 重启"),
        (r"\binit\s+0\b", "init 0 关机"),
        (r"\bpoweroff\b", "poweroff 关机"),
        (r"\bformat\s+[a-z]:", "format 盘符格式化"),
        (r"\bdel\s+(?=[^\r\n]*\/f)(?=[^\r\n]*\/s)(?=[^\r\n]*\/q)", "del /f /s /q 批量强删"),
        (r"\brd\s+\/s\s+\/q|\brd\s+\/q\s+\/s", "rd /s /q 递归删目录"),
        (r"remove-item\s+(-\w+\s+)*-(recurse|re)\b.*-(force|fo)\b|"
         r"remove-item\s+(-\w+\s+)*-(force|fo)\b.*-(recurse|re)\b", "Remove-Item -Recurse -Force"),
        (r"\brm\s+-r\s+-fo|\brm\s+-r\s+-force", "PS rm 缩写递归强删"),
        (r"\bri\s+-r\s+-fo|\bri\s+-r\s+-force", "PS ri 缩写递归强删"),
        (r"\bclear-disk\b", "Clear-Disk 清盘"),
        (r"\b(stop|restart)-computer\b", "Stop/Restart-Computer 关机重启"),
    ]
    high = [
        (r"drop\s+(table|database)\b", "DROP TABLE/DATABASE"),
        (r"git\s+push\s+(-\w+\s+)*(-f\b|--force\b)", "git push 强推"),
        (r">\s*/dev/(sd|hd|nvme|vd)[a-z]", "裸重定向覆写块设备"),
        (r"\breg\s+delete\b", "reg delete 删注册表"),
        (r"\bbcdedit\b", "bcdedit 改启动配置"),
        (r"taskkill\s+\/f\s+\/im\s+[\"']?\*", "taskkill /f 批量杀进程"),
        (r"certutil\s+(-\w+\s+)*-urlcache", "certutil 下载执行链"),
        (r"invoke-expression|(^|\s)iex\s*\(", "Invoke-Expression/iex 字符串执行"),
        (r"set-executionpolicy\s+\S*bypass", "Set-ExecutionPolicy Bypass 放行脚本"),
        # D-v4-3-SEC P1 链6：编码执行形态（CRITICAL——编码内容不可审阅，
        # HIGH=allow 账户同样拦截，否则白名单对编码形态完全透明）
        (r"(-enc(odedcommand)?\b|\s-enc\s)", "pwsh -enc/-EncodedCommand 编码执行"),
        (r"(^|\s)(python|py|python3|node)\s+-{1,2}c[\s=\"']", "python/node -c 内联代码执行"),
        (r"(^|\s)bash\s+(-\w+\s+)*-c[\s=\"']", "bash -c 内联命令执行"),
        (r"frombase64string|\bbase64\s+-d\b|--decode\s*$", "base64 解码形态（certutil/bash 解码链）"),
    ]
    ts = now_iso()
    existing = {r["pattern"] for r in q("SELECT pattern FROM interceptor_rules")}
    for pattern, desc in critical:
        if pattern in existing:
            continue  # 幂等：存量库已有同 pattern 规则（含管理员自定义），不重复插
        ins("INSERT INTO interceptor_rules(pattern, level, action, description, enabled, created_at)"
            " VALUES(?,?,?,?,1,?)", (pattern, "CRITICAL", "deny", desc, ts))
    for pattern, desc in high:
        if pattern in existing:
            continue
        ins("INSERT INTO interceptor_rules(pattern, level, action, description, enabled, created_at)"
            " VALUES(?,?,?,?,1,?)", (pattern, "HIGH", "deny", desc, ts))


def ensure_admin(bcrypt_module):
    """首启管理员种子：库中无 admin 时创建，默认口令固定 "Admin@123"（用户决策）。

    有 admin 时返回 None（老库随机口令不受影响——本函数只在无 admin 时执行）。
    返回值供调用方打印首启提示；提示应引导登录管理页后尽快修改默认口令。

    D-v4-3-SEC P1 链4：首启种子同时落 schema_meta 标记 default_pwd_pending=1，
    管理端据此强制改密（未改密前全部管理端点 423，仅放行 /api/login 与
    /api/me/password）。改密接口成功后清除标记。
    """
    row = q1("SELECT id FROM accounts WHERE username='admin'")
    if row is not None:
        return None
    pwd = "Admin@123"
    h = bcrypt_module.hashpw(pwd.encode("utf-8"), bcrypt_module.gensalt(rounds=10))
    ins("INSERT INTO accounts(username, password_hash, enabled, failed_attempts, locked_until,"
        " created_at, last_used_at, permissions_json) VALUES(?,?,1,0,NULL,?,NULL,?)",
        ("admin", h.decode("ascii"), now_iso(),
         json.dumps({"role": "admin-cli"}, ensure_ascii=False)))
    ex("INSERT OR REPLACE INTO schema_meta(key, value) VALUES('default_pwd_pending', '1')")
    return pwd


def default_pwd_pending():
    """默认口令改密标记（P1 链4）：'1'=admin 仍持首启默认口令，管理面应强制改密。"""
    row = q1("SELECT value FROM schema_meta WHERE key='default_pwd_pending'")
    return row is not None and row["value"] == "1"


def clear_default_pwd_pending():
    """清除默认口令待改标记（管理页改密成功后调用）。"""
    ex("DELETE FROM schema_meta WHERE key='default_pwd_pending'")


def audit(username, client_ip, tool_name, command_line, target_host, job_id,
          result_status, rule_hit=None, error_message=None, duration_ms=None,
          account_id=None):
    """审计写入（四态 + 全字段；command_line 截断 2000；失败仅告警不阻塞调用）。"""
    try:
        if command_line is not None and len(command_line) > 2000:
            command_line = command_line[:1997] + "..."
        ins("INSERT INTO audit_log(ts, account_id, username, client_ip, tool_name,"
            " command_line, target_host, job_id, result_status, rule_hit, error_message,"
            " duration_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (now_iso(), account_id, username, client_ip, tool_name, command_line,
             target_host or "hub", job_id, result_status, rule_hit, error_message,
             duration_ms))
    except Exception as e:  # 审计失败不丢工具结果（audit-logging spec：写入可靠性）
        print(f"[WARN] 审计写入失败: {e}")


def close():
    global _CONN
    if _CONN is not None:
        with _LOCK:
            _CONN.commit()
            _CONN.close()
            _CONN = None
