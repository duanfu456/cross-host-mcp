# -*- coding: utf-8 -*-
"""conf.py — BASE_DIR 三态定位 / CFG / 配置读写 / 运维层配置常量与取值
（D-v4-2 拆分：agent.py 52-60 / 123-154 / 1962-1979 / 2024-2030 / 1928-1938 /
2307-2319 段机械搬家，零逻辑改动；全局单例 CFG 唯一归属本模块，
消费方一律经 get_config() 取引用——CFG 会被 load_config 整体重赋值，
快照式 import 会读到旧对象）。"""
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

# 基准目录三态定位（spec R2 唯一函数；全模块仅此处出现 __file__/sys.executable/
# sys.argv[0] 定位原语——其余模块经 from .conf import BASE_DIR 引用）：
# ① PyInstaller frozen（sys.frozen）→ exe 所在目录（config/jobs/logs 与 exe 同放）
# ② zipapp（sys.argv[0] 以 .pyz/.zip 结尾且文件存在）→ .pyz 所在目录
#    （pyz 内模块 __file__ 是 zip 虚拟路径，必须以 argv[0] 真实磁盘路径为准）
# ③ 回退源码语义 → conf.py 双亲目录 = agent/
def locate_base_dir():
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    argv0 = sys.argv[0] if sys.argv else ""
    if argv0.lower().endswith((".pyz", ".zip")) and os.path.isfile(argv0):
        return Path(argv0).resolve().parent
    return Path(__file__).resolve().parent.parent


BASE_DIR = locate_base_dir()
CONFIG_PATH = BASE_DIR / "config.json"
USERS_DIR = BASE_DIR / "users"  # D-v4-4：用户模板目录（每模板一个 json）
JOBS_DIR = BASE_DIR / "jobs"
LOGS_DIR = BASE_DIR / "logs"
EXEC_LOG = LOGS_DIR / "executions.log"
DB_PATH = BASE_DIR / "agent.db"   # v4 本地 SQLite（managers/audit 两表，D-v4-1）

CFG = {}


def get_config():
    """CFG 访问函数（唯一读入口）：每次取回最新对象——load_config 会整体
    重赋值 CFG，`from .conf import CFG` 快照会失效（D-v4-2 全局单例唯一归属）。"""
    return CFG


def _python_exe():
    """python 派活用解释器:frozen 模式 sys.executable 是 agent.exe 自身,
    改从 PATH 实测 shutil.which("python");源码模式沿用当前解释器。"""
    if getattr(sys, "frozen", False):
        return shutil.which("python")
    return sys.executable


# D-v4-3-SEC-UX（init 引导）：三处共用的缺省默认表——服务模式 FATAL 前的
# 引导生成、CLI 静默加载、init 命令生成均以此为准（单一事实来源）。
_DEFAULT_CONFIG = {
    "listen_port": 9701,
    "path_boundary": [],
    "command_blacklist": [],
    "job_timeout_minutes": 120,
    "max_concurrent_jobs": 3,
    "heartbeat_interval_s": 30,
    "audit_retention_days": 90,
    "tools_disclose": "all",
}


def generate_default_config(path_boundary=None, command_blacklist=None,
                            auto_detect=False):
    """init 引导生成缺省 config。

    auto_detect=False：仅探测 python 路径写 tools.python（轻量，v3.4.0 行为）。
    auto_detect=True（D-v4-4 init 联动）：runner.detect_capabilities 全量
    探测内置工具（pwsh/powershell/cmd/python/python3/bash/git/node/npm/curl
    ——shutil.which 存在性+版本），全部写入 config.tools（声明形态，含真实
    path/desc/version）——声明优先原则下探测值即生效值，后续用户可手改。
    """
    cfg = dict(_DEFAULT_CONFIG)
    if path_boundary:
        cfg["path_boundary"] = path_boundary
    if command_blacklist:
        cfg["command_blacklist"] = command_blacklist
    py_exe = _python_exe()
    if py_exe:
        cfg["tools"] = {"python": {
            "path": py_exe,
            "desc": "Python 解释器（init 自动探测）",
        }}
    if auto_detect:
        from .runner import detect_capabilities
        caps = detect_capabilities()
        tools = {}
        for name, entry in caps.items():
            if name in ("tcp_tunnel", "http_fetch"):
                continue  # 内置能力面标记，非工具文件
            if not entry.get("path"):
                continue
            tools[name] = {"path": entry["path"]}
            if entry.get("desc"):
                tools[name]["desc"] = entry["desc"]
        if tools:
            cfg["tools"] = tools
    return cfg



def _init_config_interactive():
    """首次配置引导（D-v4-3-SEC-UX）：五问全带默认值，回车即过；
    python 路径自动探测（_python_exe）；生成后原子落盘。"""
    def _ask(prompt, default):
        try:
            v = input(f"{prompt} [{default}]: ").strip()
            return v or default
        except (EOFError, KeyboardInterrupt):
            print("\n[退出] 引导中断（未写任何文件）")
            sys.exit(1)

    port = _ask("① 监听端口", "9701")
    try:
        port = int(port)
        assert 1 <= port <= 65535
    except (ValueError, AssertionError):
        print("[FATAL] 端口非法（1-65535）")
        sys.exit(1)
    boundary_raw = _ask("② path_boundary 文件红线（逗号分隔绝对路径，空=不限）",
                        "C:////agent-data" if os.name == "nt" else "/opt/agent-data")
    boundary = [p.strip() for p in boundary_raw.split(",") if p.strip()]
    blacklist_raw = _ask("③ 命令黑名单（逗号分隔）",
                         "format , reg delete, shutdown" if os.name == "nt"
                         else "mkfs, dd of=/dev/, shutdown, reboot")
    blacklist = [b.strip() for b in blacklist_raw.split(",") if b.strip()]
    retention = _ask("④ 审计留存天数", "90")
    try:
        retention = max(1, int(retention))
    except ValueError:
        retention = 90
    # ⑤ 自动发现工具（D-v4-4：探测内置工具清单→展示→默认全部写入）
    from .runner import detect_capabilities
    caps = detect_capabilities()
    tool_names = sorted(n for n in caps if n not in ("tcp_tunnel", "http_fetch"))
    print("⑤ 自动发现工具（扫描 PATH 与常见解释器）:")
    for i, n in enumerate(tool_names, 1):
        e = caps[n]
        print(f"    {i:>2}. {n:<10} {e.get('path', '')}  {e.get('version', '')[:30]}")
    if not tool_names:
        print("    （未发现可用工具——后续可在 config.json tools 段手动声明）")
    keep = _ask("    写入 config.tools（回车=全部，输入要保留的编号如 1,3,5）",
                ",".join(str(i) for i in range(1, len(tool_names) + 1)))
    picked = set()
    for part in keep.replace("，", ",").split(","):
        part = part.strip()
        if part.isdigit() and 1 <= int(part) <= len(tool_names):
            picked.add(tool_names[int(part) - 1])
    cfg = generate_default_config(path_boundary=boundary,
                                  command_blacklist=blacklist)
    cfg["listen_port"] = port
    cfg["audit_retention_days"] = retention
    tools = {}
    for n in picked:
        e = caps[n]
        tools[n] = {"path": e.get("path", "")}
        if e.get("desc"):
            tools[n]["desc"] = e["desc"]
    py_exe = _python_exe()
    if "python" not in tools and py_exe:
        tools["python"] = {"path": py_exe, "desc": "Python 解释器（init 自动探测）"}
    cfg["tools"] = tools
    global CFG
    CFG = cfg
    _persist_config()
    py = tools.get("python", {}).get("path", "（未探测到）")
    print(f"[OK] 已生成: 端口={port} 红线={boundary or '不限'} "
          f"黑名单={len(blacklist)} 条 留存={retention} 天 "
          f"工具={len(tools)} 个 python={py}")


# ---- D-v4-4：用户模板体系（users/ 目录）----

_BUILTIN_TEMPLATES = {
    "_admin.json": {
        "name": "_admin",
        "desc": "首纳管方/root（全权；机器主人自用）",
        "permissions": {"tools": {"exec": True, "fs_read": True, "fs_list": True,
                                   "fs_write": True, "job": True, "fetch": True,
                                   "tunnel": True},
                          "paths_allow": [], "paths_deny": [], "cmd_deny": [],
                          "rw_level": "rw"},
        "k": None,
    },
    "ops.json": {
        "name": "ops",
        "desc": "运维组：可执行/可读/作业，禁写",
        "permissions": {"tools": {"exec": True, "fs_read": True, "fs_list": True,
                                   "fs_write": False, "job": True, "fetch": False,
                                   "tunnel": False},
                          "paths_allow": [], "paths_deny": [], "cmd_deny": [],
                          "rw_level": "rw"},
        "k": None,
    },
    "readonly.json": {
        "name": "readonly",
        "desc": "只读组：仅列目录/读文件",
        "permissions": {"tools": {"exec": False, "fs_read": True, "fs_list": True,
                                   "fs_write": False, "job": False, "fetch": False,
                                   "tunnel": False},
                          "paths_allow": [], "paths_deny": [], "cmd_deny": [],
                          "rw_level": "ro"},
        "k": None,
    },
    "guest.json": {
        "name": "guest",
        "desc": "访客组：仅列目录（自定义示例，按需改）",
        "permissions": {"tools": {"exec": False, "fs_read": False, "fs_list": True,
                                   "fs_write": False, "job": False, "fetch": False,
                                   "tunnel": False},
                          "paths_allow": [], "paths_deny": [], "cmd_deny": [],
                          "rw_level": "ro"},
        "k": None,
    },
}


def ensure_users_dir():
    """users/ 目录存在性+内置模板播种（幂等：已有同名文件跳过不覆盖）。"""
    USERS_DIR.mkdir(exist_ok=True)
    for fname, tpl in _BUILTIN_TEMPLATES.items():
        f = USERS_DIR / fname
        if not f.exists():
            f.write_text(json.dumps(tpl, ensure_ascii=False, indent=2),
                         encoding="utf-8")


def list_user_templates():
    """扫描 users/ 全部模板。返回 [{file, name, desc, k_set, permissions}]。"""
    ensure_users_dir()
    out = []
    for f in sorted(USERS_DIR.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8-sig"))
        except ValueError:
            continue
        out.append({"file": f.name,
                    "name": data.get("name") or f.stem,
                    "desc": data.get("desc") or "",
                    "k_set": bool(data.get("k")),
                    "permissions": data.get("permissions") or {}})
    return out


def find_user_template(fname):
    """按文件名（含后缀）精确取模板。返回 dict 或 None。"""
    if not fname or "/" in fname or "\\" in fname or ".." in fname:
        return None  # 路径穿越防御
    f = USERS_DIR / fname
    if not f.exists() or f.suffix != ".json":
        return None
    try:
        return json.loads(f.read_text(encoding="utf-8-sig"))
    except ValueError:
        return None


def save_user_template(fname, tpl):
    """写模板文件（原子写回；`_` 前缀内置不可覆盖由调用方校验）。"""
    USERS_DIR.mkdir(exist_ok=True)
    tmp = USERS_DIR / (fname + ".tmp")
    tmp.write_text(json.dumps(tpl, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, USERS_DIR / fname)


def load_config():
    global CFG
    if not CONFIG_PATH.exists():
        # D-v4-3-SEC-UX：无 config → 引导模式（交互生成缺省 config 再启动）
        print(f"[i] 未检测到 config.json——进入首次配置引导（回车=默认值，Ctrl+C 退出）")
        _init_config_interactive()
        print(f"[OK] config.json 已生成: {CONFIG_PATH}")
    # utf-8-sig：容忍记事本/PowerShell 写出的 BOM 头
    with open(CONFIG_PATH, "r", encoding="utf-8-sig") as f:
        CFG = json.load(f)
    # D-v4-3 R1（纯被动收养）：hub_url/register_token 历史字段忽略+提示（不报错）；
    # agent_token 为 v3.x 存量凭据（鉴权已改 managers 表哈希比对，此字段成死值）
    # ——一并忽略提示，不再有任何读取路径。
    legacy = [k for k in ("hub_url", "register_token", "agent_token") if CFG.get(k)]
    if legacy:
        print(f"[i] config 含历史字段 {', '.join(legacy)}，已忽略（adopt 模式）")
    for k in ("hub_url", "register_token"):
        CFG.pop(k, None)
    CFG.setdefault("listen_port", 9701)
    # 0 = 自动选空闲端口：bind(("0.0.0.0", 0)) 后从 server_address[1] 取实际端口,
    # 注册 agent_url 上报实际值（壳侧按 agent_url 派活,必须具体端口）
    CFG["_auto_port"] = int(CFG["listen_port"]) == 0
    if CFG["_auto_port"]:
        CFG["listen_port"] = 0  # main() bind(0) 后回填实际值
    CFG.setdefault("path_boundary", [])
    CFG.setdefault("command_blacklist", [])
    CFG.setdefault("job_timeout_minutes", 120)
    CFG.setdefault("max_concurrent_jobs", 3)
    CFG.setdefault("heartbeat_interval_s", 30)
    CFG.setdefault("audit_retention_days", 90)
    validate_tools(CFG.get("tools"))
    CFG.setdefault("tools_disclose", "all")
    if CFG["tools_disclose"] not in ("all", "declared-only"):
        print(f"[FATAL] tools_disclose 非法: {CFG['tools_disclose']!r}"
              "（允许 all | declared-only）")
        sys.exit(1)
    return CFG


# ---------------- tools 声明（D-v4-3 R2：声明 > 探测 > 披露过滤） ----------------
# 内置 10 类工具名（探测域）；声明键超出此集即为"自定义工具"→ desc 必填
BUILTIN_TOOLS = ("pwsh", "powershell", "cmd", "python", "python3", "bash",
                 "git", "node", "npm", "curl")
BUILTIN_DESC = {
    "pwsh": "PowerShell 7+（跨平台脚本解释器）",
    "powershell": "Windows PowerShell 5.1（系统内置脚本解释器）",
    "cmd": "Windows 命令行（cmd /c 直接 shell）",
    "python": "Python 解释器（脚本/自动化）",
    "python3": "Python 3 解释器（Linux 形态）",
    "bash": "Bash shell（Linux/WSL 脚本）",
    "git": "版本控制",
    "node": "Node.js 运行时（JS 脚本）",
    "npm": "Node.js 包管理器",
    "curl": "HTTP 请求工具（URL 验证）",
}


def validate_tools(tools):
    """tools 声明校验（spec R2）：键名 ^[a-z0-9_]{1,32}$；path 必填且存在；
    自定义工具（非 BUILTIN_TOOLS）desc 必填。非法 → [FATAL] 退出（指明字段+原因）。
    tools=None/缺省 = 不声明（纯探测），合法。"""
    if tools is None:
        return
    if not isinstance(tools, dict):
        print(f"[FATAL] tools 声明非法: 必须为对象（实际 {type(tools).__name__}）")
        sys.exit(1)
    import re
    for name, spec in tools.items():
        if not re.fullmatch(r"[a-z0-9_]{1,32}", str(name)):
            print(f"[FATAL] tools 声明非法: 工具名 {name!r}（须 ^[a-z0-9_]{{1,32}}$）")
            sys.exit(1)
        if not isinstance(spec, dict):
            print(f"[FATAL] tools 声明非法: {name} 值必须为对象")
            sys.exit(1)
        path = spec.get("path")
        if not path or not isinstance(path, str):
            print(f"[FATAL] tools 声明非法: {name}.path 必填（绝对路径字符串）")
            sys.exit(1)
        if not os.path.isfile(path):
            print(f"[FATAL] tools 声明非法: {name}.path 不存在: {path}")
            sys.exit(1)
        if name not in BUILTIN_TOOLS and not (spec.get("desc") or "").strip():
            print(f"[FATAL] tools 声明非法: {name} 为自定义工具，desc 必填"
                  "（内置工具可省略用默认描述）")
            sys.exit(1)
        ts = spec.get("timeout_s")
        if ts is not None and (not isinstance(ts, int) or ts <= 0 or ts > 86400):
            print(f"[FATAL] tools 声明非法: {name}.timeout_s 须为正整数（≤86400）")
            sys.exit(1)


def load_config_quiet():
    """CLI 模式配置加载（零配置合法——纯被动收养模式，D-v4-3 R1）。"""
    global CFG
    if not CONFIG_PATH.exists():
        CFG = {"listen_port": 9701, "audit_retention_days": 90,
               "tools_disclose": "all"}
        return CFG
    with open(CONFIG_PATH, "r", encoding="utf-8-sig") as f:
        CFG = json.load(f)
    for k in ("hub_url", "register_token"):
        CFG.pop(k, None)   # 历史字段忽略（CLI 场景静默）
    CFG.setdefault("listen_port", 9701)
    CFG.setdefault("path_boundary", [])
    CFG.setdefault("command_blacklist", [])
    CFG.setdefault("heartbeat_interval_s", 30)
    CFG.setdefault("audit_retention_days", 90)
    CFG.setdefault("tools_disclose", "all")
    return CFG


def _persist_config(cfg=None):
    """config.json 原子写回（临时文件 + 替换，防半写损坏）。

    cfg=None 时写 conf.CFG（模块内常规路径）；显式传 cfg 供跨模块调用方
    （cli _cli_init）写入其构造的配置——cli 与 conf 是不同模块全局命名空间。"""
    src = cfg if cfg is not None else CFG
    persist = {k: v for k, v in src.items() if not k.startswith("_")}
    tmp = CONFIG_PATH.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(persist, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONFIG_PATH)


def consume_bootstrap_cred():
    """bootstrap_cred 首次成功使用即作废：从 config.json 移除（原子写回）。

    D-v4-3-SEC 批次四（P2）：启动 10 分钟后仍未被消费的 bootstrap_cred 自动作废
    ——此前未使用前长期明文在盘（攻击窗口=文件读取者）。作废经 audit 落痕。
    """
    if CFG.get("bootstrap_cred"):
        CFG.pop("bootstrap_cred", None)
        try:
            _persist_config()
            return True
        except OSError as e:
            print(f"[WARN] bootstrap_cred 移除写回失败: {e}")
            return False
    return False


def bootstrap_cred_ttl_guard():
    """bootstrap_cred 过期自动作废（D-v4-3-SEC 批次四）。

    启动后 10 分钟仍未消费（机器主人还没完成首次接入）→ 移除落盘。
    本模块不 import audit（api→conf 单向依赖，反向会循环）——落痕由
    cli.main 起守护时以 audit_record 调用方承担；此处仅打印。
    由 api 服务启动时起后台线程调用一次（不随循环重复）。
    """
    import time as _t
    deadline = _t.time() + 600  # 10 分钟
    while _t.time() < deadline:
        _t.sleep(15)
        if not CFG.get("bootstrap_cred"):
            return  # 已被消费（正常路径）——守护退出
    if CFG.get("bootstrap_cred"):
        consume_bootstrap_cred()
        print("[WARN] bootstrap_cred 10 分钟未消费，已自动作废"
              "（重新签发：python agent.py add-manager ...）")


# ---------------- 运维层配置（D-v3-12）：常量与取值（哈希协商共用） ----------------
# 运维层字段（允许经壳管理通道远程调整）；核心安全层 agent_token/path_boundary/
# command_blacklist/listen_port 无任何远程修改通道（现场改+重启）。
# D-v4-3：tools/tools_disclose/audit_retention_days 并入运维层（热重载生效）。
# 校验与应用（_validate_ops_value/apply_ops_config）归 policy.py——apply_ops_config
# 内部调 audit.log_execution，归 conf 将成 conf→audit→conf 环（spec R1 修正后归属）。
OPS_KEYS = ("job_timeout_minutes", "max_concurrent_jobs", "heartbeat_interval_s",
            "audit_retention_days")
_SAFE_LAYER_KEYS = ("agent_token", "path_boundary",
                    "command_blacklist", "listen_port")


def ops_config_values():
    """当前生效的运维层字段值（键名排序；cfg_hash 计算与热重载共用）。"""
    return {k: int(CFG.get(k, 0)) for k in sorted(OPS_KEYS)}


def _ops_cfg_hash():
    """运维层字段规范化 JSON（键排序）sha256 十六进制前 16 位（每轮心跳现算）。"""
    blob = json.dumps(ops_config_values(), ensure_ascii=False,
                      separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]
