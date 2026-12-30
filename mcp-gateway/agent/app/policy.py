# -*- coding: utf-8 -*-
"""policy.py — 鉴权定位与分权复核策略 + config-protected 归一化 + 运维层校验应用
（D-v4-2 拆分：agent.py 72-113 / 380-592 / 1982-2021 段机械搬家）。

归属修正说明（spec R1 微调，实现时不得再改）：
- config-protected 归一化判定（normalized_config_target/command_writes_config）
  为纯文本匹配零配置依赖，归 policy（调用方 policy 内部 + api，api→policy 单向）。
- apply_ops_config/_validate_ops_value 归 policy：apply_ops_config 内部调
  audit.log_execution——归 conf 将成 conf→audit→conf 循环导入，归 policy 则
  policy→conf/audit 单向无回边。
依赖：conf（CFG 取值/OPS_KEYS/CONFIG_PATH/_persist_config）、audit（log_execution）、
store（adb_q）。"""
import ipaddress
import json
import re
import socket
import urllib.parse
from pathlib import Path

from .audit import log_execution
from .conf import (CONFIG_PATH, OPS_KEYS, _SAFE_LAYER_KEYS, _ops_cfg_hash,
                   get_config, _persist_config)
from .cred import verify_credential
from .store import adb_q

# config-protected（D-v3-12）：config.json 不可经工具面写（读放行，管理员排障要查看）
_CONFIG_WRITE_MARKS = (
    "set-content", "out-file", "add-content", "export-", "add-",
    "dump", "copy-item", "tee-object", "new-item", ">>", " > ", ">",
    "open(", "open (", "'w'", '"w"', "'a'", '"a"', "shutil.copy", "write(",
)
# 无 $ 尾锚（文本级粗粒度）：config.json 出现在命令任意位置（不在末尾的
# "Set-Content ..\agent\config.json -Value x" 形态）同样命中——实测缺陷修复
_CONFIG_NAME_RE = re.compile(r"config\.json(\.(bak|tmp|old|orig|copy|backup))*~?",
                             re.IGNORECASE)


def _iter_decode(v):
    """URL 编码迭代解码（%2e%2e 等多层编码还原；上限 3 轮防死循环）。"""
    for _ in range(3):
        try:
            nv = urllib.parse.unquote(v)
        except Exception:
            return v
        if nv == v:
            return v
        v = nv
    return v


def normalized_config_target(text):
    """命令/路径文本归一化后判定是否引用 agent 自身 config.json（含备份变体）。

    归一化：URL 编码迭代解码 → 反斜杠统一为 / → 小写。文本级粗粒度判定：
    归一化文本含 config.json（或 .bak/.tmp 等变体）即视为目标命中。
    """
    t = _iter_decode(str(text or "")).replace("\\", "/").lower()
    return bool(_CONFIG_NAME_RE.search(t))


def command_writes_config(command):
    """config-protected 复核（spec R3）：命令文本（展开后）同时含 config.json
    引用与写语义标记 → 判为写配置（文本级粗粒度，接受罕见误杀、留审计可查）。"""
    if not normalized_config_target(command):
        return False
    low = str(command or "").lower()
    return any(m in low for m in _CONFIG_WRITE_MARKS)


# ---------------- token 与复核 ----------------

def _bearer_token(headers):
    auth = headers.get("Authorization") or ""
    if auth.startswith("Bearer "):
        return auth[7:].strip()
    return None


def _recheck_reason():
    return {"recheck": True, "error": "agent 侧复核拒绝"}


def check_manager(headers):
    """v4 鉴权（D-v4-3 R1：迁移特例已删）：Bearer 凭据按哈希比对 managers.cred_hash
    定位纳管方（enabled=1 且哈希匹配）。返回 (name, permissions_dict, mode)；
    permissions IS NULL → None（默认全拒基线，机器主人 set-perms/--role 配置后生效）。"""
    tok = _bearer_token(headers)
    if not tok:
        return None, None, None
    rows = adb_q("SELECT name, cred_hash, enabled, permissions FROM managers"
                 " WHERE enabled=1")
    for row in rows:
        if verify_credential(tok, row["cred_hash"]):
            name = row["name"]
            perms = None
            if row["permissions"] is not None:
                try:
                    import json
                    p = json.loads(row["permissions"])
                    perms = p if isinstance(p, dict) else None
                except ValueError:
                    perms = None
            return name, perms, None
    return None, None, None


def check_token(headers):
    """兼容保留（仅鉴权布尔语义；内部走 check_manager 哈希比对）。"""
    name, _perms, _mode = check_manager(headers)
    return name is not None


def cmd_write_semantic(command):
    """通用写语义形态判定（spec R3：ro 纳管方命令写复核；复用 _CONFIG_WRITE_MARKS
    判定形态但目标是通用写形态——文本级粗粒度，接受罕见误杀、审计可查）。"""
    low = str(command or "").lower()
    return any(m in low for m in _CONFIG_WRITE_MARKS)


def check_command_blacklist(command):
    """本机命令黑名单复核（字面子串匹配，不区分大小写）。返回 None 或命中条目。"""
    low = (command or "").lower()
    for item in get_config().get("command_blacklist") or []:
        if str(item).strip().lower() in low:
            return str(item)
    return None


def check_path_boundary(path):
    """路径边界复核：path 必须位于 path_boundary 白名单目录之下（空=不限）。
    返回 None=通过；str=拒绝原因。"""
    boundary = get_config().get("path_boundary") or []
    if not boundary:
        return None
    if not isinstance(path, str) or not path.strip():
        return "路径为空"
    try:
        p = Path(path).resolve()
    except (OSError, ValueError):
        return "路径解析失败"
    for b in boundary:
        try:
            bp = Path(b).resolve()
        except (OSError, ValueError):
            continue
        if p == bp or bp in p.parents:
            return None
    return f"路径越界: {path}"


def check_path_boundary_relaxed(path):
    """路径存在性/可解析性检查（不查全机白名单——由调用方先查）。"""
    if not isinstance(path, str) or not path.strip():
        return "路径为空"
    try:
        Path(path).resolve()
    except (OSError, ValueError):
        return "路径解析失败"
    return None


def check_mgr_tool(perms, family, migration_default):
    """per-manager 端点族开关检查（spec R3）。返回 None=通过；str=拒绝原因。
    migration_default=True（迁移期 default 特例）免 tools 检查。"""
    if migration_default:
        return None
    if not perms:
        return "per-manager: 未配置 permissions，默认全拒"
    tools = perms.get("tools")
    if not isinstance(tools, dict) or not tools.get(family):
        return f"per-manager: tool {family} 未授权"
    return None


def check_mgr_path(perms, path, migration_default):
    """per-manager 双层路径检查（spec R3 定案 D2：全机 boundary 先行由调用方做；
    此处做 per-manager paths_allow 第二层白名单取交 + paths_deny 黑名单优先）。"""
    if migration_default:
        return None
    if not perms:
        return None  # 无 permissions 时 check_mgr_tool 已拦
    if not isinstance(path, str) or not path.strip():
        return None
    low = str(path).replace("\\", "/").lower().rstrip("/")
    # ① paths_deny 黑名单优先（黑名单优先于白名单交集）
    for d in perms.get("paths_deny") or []:
        dl = str(d).replace("\\", "/").lower().rstrip("/")
        if dl and (low == dl or low.startswith(dl + "/")):
            return f"per-manager: 路径命中黑名单: {d}"
    # ② paths_allow 第二层白名单（空 = 不限，仅受全机 boundary 约束）
    allow = perms.get("paths_allow") or []
    if not allow:
        return None
    for a in allow:
        al = str(a).replace("\\", "/").lower().rstrip("/")
        if al and (low == al or low.startswith(al + "/")):
            return None
    return "per-manager: 路径越界（不在 paths_allow 内）: {p}".format(p=path)


def check_mgr_cmd(perms, command, migration_default):
    """per-manager 命令检查（spec R3）：cmd_deny 串联匹配（黑名单优先于 rw 判定，
    两份黑名单都过才放行；rw_level=ro 命令写形态拒绝）。"""
    if migration_default:
        return None
    if not perms:
        return None  # 无 permissions 时 check_mgr_tool 已拦
    low = str(command or "").lower()
    for d in perms.get("cmd_deny") or []:
        dl = str(d).strip().lower()
        if dl and dl in low:
            return f"per-manager: 命令命中纳管方黑名单: {d}"
    if (perms.get("rw_level") or "rw") == "ro" and cmd_write_semantic(command):
        return "per-manager: rw_level=ro 拒绝写语义命令"
    return None


def check_mgr_rw_write(perms, migration_default):
    """per-manager 写端点检查（spec R3：rw_level=ro 拒全部写语义端点）。"""
    if migration_default:
        return None
    if not perms:
        return None  # 无 permissions 时 check_mgr_tool 已拦
    if (perms.get("rw_level") or "rw") == "ro":
        return "per-manager: rw_level=ro 拒绝写端点"
    return None


# ---------------- http_fetch：URL 准入（agent 侧，逐跳重查） ----------------

def check_url_policy(url):
    """URL 准入（agent 侧纵深执行；与壳侧同语义）。

    1. scheme 白名单：仅 http/https；
    2. IP 黑名单：IP 字面量直接判定；域名 getaddrinfo 解析全部地址，
       任一落 169.254.0.0/16 即拒（含云元数据端点）；
    3. 主机名黑名单：主机名（去端口、小写化）含子串 "metadata" 即拒。
    返回 None=通过；str=拒绝原因。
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


def _validate_ops_value(key, value):
    """运维层字段合法性：正整数。返回 None=合法；str=拒绝原因。"""
    if key not in OPS_KEYS:
        return f"未知运维层字段: {key}"
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return f"{key} 必须为正整数"
    return None


def apply_ops_config(updates, client_ip=""):
    """/ops-config 下发应用：仅更新请求中出现的运维层字段并即时生效。

    请求中出现的核心安全层字段名一律忽略（SHALL NOT 应用）；非法值返回
    (False, 原因) 且原配置保持。成功则热重载生效并原子写回 config.json。
    """
    updates = updates or {}
    if not isinstance(updates, dict):
        return False, "请求体必须为 JSON 对象"
    # 先整体校验（任一非法即 400，原配置保持）
    for k, v in updates.items():
        if k in _SAFE_LAYER_KEYS:
            continue  # 核心安全层字段名：忽略不应用
        reason = _validate_ops_value(k, v)
        if reason:
            return False, reason
    # 运维层字段热重载进 CFG
    changed = {}
    cfg = get_config()
    for k, v in updates.items():
        if k in _SAFE_LAYER_KEYS or k not in OPS_KEYS:
            continue
        cfg[k] = int(v)
        changed[k] = int(v)
    if not changed:
        return True, "无可应用的运维层字段"
    _persist_config()
    log_execution(client_ip, "ops-config", "ops_config",
                  json.dumps(changed, ensure_ascii=False), "HOT RELOAD OK")
    print(f"[OK] 运维配置已热重载: "
          f"{', '.join(f'{k}={v}' for k, v in sorted(changed.items()))}")
    return True, None
