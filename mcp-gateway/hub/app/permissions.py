# -*- coding: utf-8 -*-
"""
permissions.py — 角色模板合并器 + 权限校验器（cross-host-mcp 壳）

职责（design D-v3-7 / account-permission-management spec）：
  1. merge_permissions(template, overrides)：有效权限 = 模板基线 ∪ 账户覆盖项
     （覆盖项只存差异维度，纯内存 merge）。
  2. check_*：七工具开关 / 主机白名单 / 路径归一化白黑名单 / 命令白黑名单 /
     ro-rw / 来源 IP 白名单（ipaddress CIDR）。
  3. validate_permission_input：管理页输入校验（绝对路径/禁裸 */非法 IP → 400）。

语义约定：
  - 默认全拒绝；黑名单优先于白名单；路径比较用归一化路径。
  - 命令白名单空 = 拒绝一切命令；== ["*"]（仅模板内置语义）= 命令不限。
  - allowed_ips 空/缺失 = 不限来源；IP 前置检查不计口令失败锁定。
"""

import ipaddress
import json
import os

# 九工具（MCP tools/list 与权限矩阵共用此清单）
# v3.2（D-v3-9/D-v3-11）：追加 http_fetch / tcp_tunnel（均默认关闭——内置 4 模板
# 种子不追加该两键，既有账户 tools/list 集合不变，管理员按需开覆盖项）
# D-v4-3 R3：追加 tools 查询工具（默认关闭，管理员按需开）
TOOL_KEYS = ["fs_list", "file_read", "file_write",
             "proc_exec", "proc_start", "proc_status", "hosts",
             "http_fetch", "tcp_tunnel", "tools"]

# 覆盖项八类维度（管理页 P3 添加覆盖下拉）
OVERRIDE_KEYS = ["tools", "allowed_hosts", "allowed_ips", "allowed_paths",
                 "denied_paths", "allowed_commands", "denied_commands",
                 "read_write_level", "high_level_action"]


def merge_permissions(template, overrides):
    """合并模板基线与账户覆盖项，返回有效权限 dict（深拷贝，不污染输入）。

    overrides 为 None 或空 dict → 直接返回模板深拷贝。
    overrides 中出现的维度整体覆盖模板该维度（差异语义：存哪维覆盖哪维）。
    """
    import copy
    if template:
        eff = copy.deepcopy(template)
    else:
        # 无模板（完全自定义/全默认）：默认全拒绝基线
        eff = {
            "tools": {k: False for k in TOOL_KEYS},
            "allowed_hosts": [], "allowed_ips": [],
            "allowed_paths": [], "denied_paths": [],
            "allowed_commands": [], "denied_commands": [],
            "read_write_level": "ro",
            "high_level_action": "block",
        }
    if not overrides:
        return eff
    for key, val in overrides.items():
        if key not in OVERRIDE_KEYS:
            continue
        if key == "tools" and isinstance(val, dict):
            eff.setdefault("tools", {})
            eff["tools"].update(val)  # 工具开关按键合并（部分开关覆盖）
        else:
            eff[key] = val
    return eff


def effective_permissions(account_perms_json, templates_by_name):
    """从账户 permissions_json 解析有效权限。

    account_perms_json 含 role 字段时查模板合并；role=null 或模板缺失按无模板基线
    +overrides。templates_by_name: {模板名: permissions_dict}。
    """
    perms = json.loads(account_perms_json) if isinstance(account_perms_json, str) \
        else dict(account_perms_json)
    role = perms.get("role")
    overrides = {k: v for k, v in perms.items() if k in OVERRIDE_KEYS}
    template = templates_by_name.get(role) if role else None
    return merge_permissions(template, overrides)


# ---- 路径归一化（跨平台语义按目标机平台处理）----

def normalize_path(path, platform="windows"):
    """归一化路径：resolve ..、统一分隔符、按平台处理大小写。

    返回小写规整形态（Windows 大小写不敏感；Linux 保留大小写仅规整分隔符）。
    """
    if not isinstance(path, str) or not path.strip():
        return ""
    p = path.strip()
    is_win = (platform or "windows").lower() == "windows"
    # 统一分隔符为平台风格
    p = p.replace("/", "\\") if is_win else p.replace("\\", "/")
    # 逐段 resolve .. 与 .
    segs = []
    if is_win:
        parts = p.split("\\")
        # 保留盘符前缀（如 D:）
        prefix = ""
        if parts and len(parts[0]) == 2 and parts[0].endswith(":"):
            prefix = parts[0].lower() + "\\"
            parts = parts[1:]
        for seg in parts:
            if seg in ("", "."):
                continue
            if seg == "..":
                if segs:
                    segs.pop()
                continue
            segs.append(seg)
        p = prefix + "\\".join(segs)
    else:
        parts = p.split("/")
        absolute = p.startswith("/")
        for seg in parts:
            if seg in ("", "."):
                continue
            if seg == "..":
                if segs:
                    segs.pop()          # 有可弹出段则回退一级
                elif not absolute:
                    segs.append("..")   # 相对路径越出起点保留 ..（无法归一）
                # 绝对路径已在根之上：忽略（不越出根）
                continue
            segs.append(seg)
        p = ("/" if absolute else "") + "/".join(segs)
    return p.lower() if is_win else p


def _prefix_match(norm_path, norm_base):
    """白名单前缀匹配：路径位于基目录之下（含相等）。"""
    if not norm_base:
        return False
    return norm_path == norm_base or norm_path.startswith(norm_base.rstrip("\\/")) \
        and len(norm_path) > len(norm_base.rstrip("\\/")) or norm_path == norm_base


def check_path(path, allowed, denied, platform="windows"):
    """路径白黑名单校验（黑名单优先）。

    allowed 空数组 = 不限（黑名单仍生效）。
    返回 None=通过；返回 str=拒绝原因（供 PERMISSION_DENIED rule 描述）。
    """
    norm = normalize_path(path, platform)
    if not norm:
        return "路径为空"
    # ① 黑名单优先
    for d in (denied or []):
        nd = normalize_path(d, platform)
        if nd and (norm == nd or norm.startswith(nd.rstrip("\\/") + ("\\" if is_platform_win(platform) else "/")) or norm == nd.rstrip("\\/")):
            return f"路径命中黑名单: {d}"
    # ② 白名单（空=不限）
    if not allowed:
        return None
    for a in allowed:
        na = normalize_path(a, platform)
        if not na:
            continue
        if norm == na or norm.startswith(na.rstrip("\\/") + ("\\" if is_platform_win(platform) else "/")):
            return None
    return "路径不在白名单"


def is_platform_win(platform):
    return (platform or "windows").lower() == "windows"


# ---- 命令白黑名单 ----

def sanitize_command(command):
    """注入净化：展开 $() 与反引号子命令字面量、压缩空白，供拦截器/命令匹配。

    净化只做"字面展开拼接"（把内嵌命令文本提出来参与匹配），不执行任何命令。
    """
    if not isinstance(command, str):
        return ""
    s = command
    # 迭代展开一层嵌套（最多 3 层防循环）
    for _ in range(3):
        changed = False
        out, i = [], 0
        while i < len(s):
            if s[i:] == "":
                break
            # $(...)
            if s.startswith("$(", i):
                depth, j = 1, i + 2
                while j < len(s) and depth:
                    if s[j] == "(":
                        depth += 1
                    elif s[j] == ")":
                        depth -= 1
                    j += 1
                out.append(s[i + 2:j - 1] if depth == 0 else s[i:j])
                i = j if depth == 0 else len(s)
                changed = True
                continue
            # `...`
            if s[i] == "`":
                j = s.find("`", i + 1)
                if j == -1:
                    out.append(s[i])
                    i += 1
                    continue
                out.append(s[i + 1:j])
                i = j + 1
                changed = True
                continue
            out.append(s[i])
            i += 1
        s = "".join(out)
        if not changed:
            break
    # 压缩空白（跨行命令合并为空格参与匹配）
    return " ".join(s.split())


def check_command(command, allowed, denied):
    """命令白黑名单校验（默认拒绝；黑名单优先）。

    allowed == ["*"]（模板内部语义）→ 仅黑名单生效。
    allowed 空数组 → 拒绝一切命令。
    返回 None=通过；str=拒绝原因。
    """
    from app.permissions import sanitize_command  # 本模块内引用
    s = sanitize_command(command)
    if not s:
        return "命令为空"
    low = s.lower()
    # ① 黑名单优先：黑名单条目按"首词/子串"匹配命令首词或整段
    for d in (denied or []):
        dl = str(d).lower().strip()
        if dl and (dl in low):
            return f"命令命中黑名单: {d}"
    # ② 白名单
    if allowed == ["*"]:
        return None
    if not allowed:
        return "命令白名单为空，默认拒绝（CMD_DENIED）"
    first_word = low.split()[0]
    for a in allowed:
        al = str(a).lower().strip()
        if not al:
            continue
        # 白名单条目：首词精确，或条目作为子串出现在净化命令中（支持 "git push" 形态）
        if first_word == al or low.startswith(al + " ") or low == al:
            return None
    return f"命令不在白名单（首词 {first_word}）"


# ---- 来源 IP 白名单（ipaddress 标准库）----

def check_ip_allowed(client_ip, allowed_ips):
    """来源 IP 是否在白名单（单 IP 或 CIDR）。

    空列表/None = 不限来源（返回 True）。
    IPv4 走 ipaddress（含 CIDR）；IPv6 仅字符串精确匹配。
    解析失败的条目按不匹配处理（管理页入口已 400 校验，此处防御）。
    """
    if not allowed_ips:
        return True
    if not client_ip:
        return False
    ip = client_ip.strip()
    if ":" in ip:  # IPv6 仅字符串精确匹配（design v3.1）
        return ip in [a.strip() for a in allowed_ips]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in allowed_ips:
        e = str(entry).strip()
        if not e:
            continue
        try:
            if "/" in e:
                if addr in ipaddress.ip_network(e, strict=False):
                    return True
            else:
                if addr == ipaddress.ip_address(e):
                    return True
        except ValueError:
            continue
    return False


# ---- 管理页输入校验（400 语义，不落库）----

def validate_permission_input(perms):
    """校验权限配置输入。返回 None=合法；str=错误消息（API 层转 400）。"""
    if not isinstance(perms, dict):
        return "权限配置必须是对象"
    paths_all = (perms.get("allowed_paths") or []) + (perms.get("denied_paths") or [])
    for p in paths_all:
        if not isinstance(p, str) or not p.strip():
            return f"路径不能为空: {p!r}"
        pl = p.strip()
        is_win_style = (":" in pl[:3]) or pl.startswith("\\") or pl.startswith("/")
        if not (pl.startswith("/") or (len(pl) >= 2 and pl[1] == ":")):
            if not is_win_style:
                return f"路径必须为绝对路径: {p}"
            return f"路径必须为绝对路径: {p}"
        if pl.startswith(("./", ".\\", "~")):
            return f"路径必须为绝对路径: {p}"
    for lst_name in ("allowed_ips",):
        for ip in (perms.get(lst_name) or []):
            try:
                if "/" in str(ip):
                    ipaddress.ip_network(str(ip), strict=False)
                else:
                    ipaddress.ip_address(str(ip))
            except ValueError:
                return f"非法 IP 或 CIDR: {ip}"
    for c in (perms.get("allowed_commands") or []):
        if str(c).strip() == "*":
            # 管理页输入始终拒绝裸 *；["*"] 整体语义仅存在于内置模板 DB 种子
            # （API 层校验的是用户新提交的数据，不从种子模板整体过校验）
            return "命令白名单禁止裸 *（完全不限请改用 admin-cli 模板或留空拒绝）"
        if not str(c).strip():
            return "命令白名单条目不能为空"
    for c in (perms.get("denied_commands") or []):
        if not str(c).strip():
            return "命令黑名单条目不能为空"
    rw = perms.get("read_write_level")
    if rw is not None and rw not in ("ro", "rw"):
        return f"读写等级非法: {rw}（仅 ro/rw）"
    hla = perms.get("high_level_action")
    if hla is not None and hla not in ("block", "allow"):
        return f"HIGH 行为非法: {hla}（仅 block/allow）"
    tools = perms.get("tools")
    if tools is not None:
        if not isinstance(tools, dict):
            return "tools 必须是对象"
        for k in tools:
            if k not in TOOL_KEYS:
                return f"未知工具名: {k}"
    return None


def summarize_permissions(eff):
    """权限摘要（管理页列表展示用）：'x/7 工具 · ro · 主机n · 命令n'。"""
    tools_on = sum(1 for v in (eff.get("tools") or {}).values() if v)
    hosts = eff.get("allowed_hosts") or []
    cmds = eff.get("allowed_commands") or []
    cmd_desc = "不限" if cmds == ["*"] else (f"{len(cmds)} 项" if cmds else "空(拒一切)")
    host_desc = "不限" if not hosts else f"{len(hosts)} 台"
    return (f"工具 {tools_on}/{len(TOOL_KEYS)} · {eff.get('read_write_level', 'ro')} · "
            f"主机{host_desc} · 命令{cmd_desc} · HIGH={eff.get('high_level_action', 'block')}")
