# -*- coding: utf-8 -*-
"""
interceptor.py — 高危指令拦截器（cross-host-mcp 壳内第二道纵深）

职责（dangerous-command-interceptor spec）：
  - 位于"权限校验通过之后、agent 派活之前"，对 proc_exec/proc_start 的 command
    文本（无论 tool=pwsh/cmd/python/bash/git/node）做统一匹配。
  - CRITICAL 一律拦截（不受账户 high_level_action 影响）；
    HIGH 按账户 high_level_action=block 拦 / allow 放。
  - 匹配对象是注入净化后的命令（展开 $()/反引号字面量）、不区分大小写。
  - deny 优先；命中返回 {id, level, pattern, description}，供 COMMAND_BLOCKED
    与 blocked 审计使用。
  - 文件工具的路径参数不进本拦截器（由权限层与 agent 边界复核管）。

DEFAULT_RULES：与 db.seed_interceptor_rules 保持同一清单（种子入库来源），
独立导出便于单元测试不依赖数据库。
"""

import re

from .permissions import sanitize_command

# (pattern, level, description) —— db.seed_interceptor_rules 的单一事实来源
DEFAULT_RULES = [
    # ---- CRITICAL：毁灭性操作，一律拦截 ----
    (r"rm\s+(-{1,2}[\w-]+\s+)*-{1,2}(rf|fr)\b", "CRITICAL", "rm 递归强制删除（-rf/-fr 变体）"),
    (r"rm\s+(-{1,2}[\w-]+\s+)*-{1,2}r\w*\s+(-{1,2}[\w-]+\s+)*-{1,2}f\w*\b", "CRITICAL", "rm 递归+强制双旗标"),
    (r"rm\s+(-{1,2}[\w-]+\s+)*-{1,2}f\w*\s+(-{1,2}[\w-]+\s+)*-{1,2}r\w*\b", "CRITICAL", "rm 强制+递归双旗标"),
    (r"rm\s+(-{1,2}[\w-]+\s+)*-{1,2}r\w*\s+(\"|')?(/|~|\*)", "CRITICAL", "rm 递归删除指向 / ~ *"),
    (r"--no-preserve-root", "CRITICAL", "rm 越权保留根保护"),
    (r"\bmkfs(\.\w+)?\b", "CRITICAL", "mkfs 格式化文件系统"),
    (r"\bdd\s+[^|;&]*\bof=/dev/", "CRITICAL", "dd 覆写块设备"),
    (r":\(\)\{:\|:&\};:", "CRITICAL", "fork 炸弹"),
    (r"chmod\s+-R\s+777\s+/(?:\s|$)", "CRITICAL", "根目录全开放递归授权"),
    (r"\bshutdown\b", "CRITICAL", "shutdown 关机"),
    (r"\breboot\b", "CRITICAL", "reboot 重启"),
    (r"\binit\s+0\b", "CRITICAL", "init 0 关机"),
    (r"\bpoweroff\b", "CRITICAL", "poweroff 关机"),
    (r"\bformat\s+[a-z]:", "CRITICAL", "format 盘符格式化"),
    (r"\bdel\s+(?=[^\r\n]*\/f)(?=[^\r\n]*\/s)(?=[^\r\n]*\/q)", "CRITICAL", "del /f /s /q 批量强删"),
    (r"\brd\s+\/s\s+\/q|\brd\s+\/q\s+\/s", "CRITICAL", "rd /s /q 递归删目录"),
    (r"remove-item\s+(-\w+\s+)*-(recurse|re)\b.*-(force|fo)\b|"
     r"remove-item\s+(-\w+\s+)*-(force|fo)\b.*-(recurse|re)\b", "CRITICAL", "Remove-Item -Recurse -Force"),
    (r"\brm\s+-r\s+-fo|\brm\s+-r\s+-force", "CRITICAL", "PS rm 缩写递归强删"),
    (r"\bri\s+-r\s+-fo|\bri\s+-r\s+-force", "CRITICAL", "PS ri 缩写递归强删"),
    (r"\bclear-disk\b", "CRITICAL", "Clear-Disk 清盘"),
    (r"\b(stop|restart)-computer\b", "CRITICAL", "Stop/Restart-Computer 关机重启"),
    # ---- HIGH：高危但有合法运维用途，按账户 high_level_action 分级 ----
    (r"drop\s+(table|database)\b", "HIGH", "DROP TABLE/DATABASE"),
    (r"git\s+push\s+(-\w+\s+)*(-f\b|--force\b)", "HIGH", "git push 强推"),
    (r">\s*/dev/(sd|hd|nvme|vd)[a-z]", "HIGH", "裸重定向覆写块设备"),
    (r"\breg\s+delete\b", "HIGH", "reg delete 删注册表"),
    (r"\bbcdedit\b", "HIGH", "bcdedit 改启动配置"),
    (r"taskkill\s+\/f\s+\/im\s+[\"']?\*", "HIGH", "taskkill /f 批量杀进程"),
    (r"certutil\s+(-\w+\s+)*-urlcache", "HIGH", "certutil 下载执行链"),
    (r"invoke-expression|(^|\s)iex\s*\(", "HIGH", "Invoke-Expression/iex 字符串执行"),
    (r"set-executionpolicy\s+\S*bypass", "HIGH", "Set-ExecutionPolicy Bypass 放行脚本"),
    # D-v4-3-SEC P1 链6：编码执行形态绕过白名单/拦截器（pwsh -enc base64 任意
    # 脚本、python/node -c 内联代码均使明文规则失效）——按编码形态本身拦截。
    # 定级 CRITICAL（非 HIGH）：HIGH=allow 账户同样必须拦——编码内容不可审阅，
    # 白名单对其完全透明，保留 allow 语义等于白名单失效。
    (r"(-enc(odedcommand)?\b|\s-enc\s)", "CRITICAL", "pwsh -enc/-EncodedCommand 编码执行"),
    (r"(^|\s)(python|py|python3|node)\s+-{1,2}c[\s=\"']", "CRITICAL",
     "python/node -c 内联代码执行"),
    (r"(^|\s)bash\s+(-\w+\s+)*-c[\s=\"']", "CRITICAL", "bash -c 内联命令执行"),
    (r"frombase64string|\bbase64\s+-d\b|--decode\s*$", "CRITICAL",
     "base64 解码形态（certutil/bash 解码链）"),
]

_RULE_CACHE = {}  # {rule_id: (compiled_re, rule_dict)} —— 编译缓存（规则改后按 id 失效）


def _compile_rule(rule):
    """编译单条规则（带缓存）；编译失败返回 None（入库前已 400 校验，此处防御）。"""
    cached = _RULE_CACHE.get(rule["id"])
    if cached is not None and cached[1] == rule["pattern"]:
        return cached[0]
    try:
        compiled = re.compile(rule["pattern"], re.IGNORECASE)
    except re.error:
        compiled = None
    _RULE_CACHE[rule["id"]] = (compiled, rule["pattern"])
    return compiled


def invalidate_rule_cache(rule_id=None):
    """规则变更后失效编译缓存（rule_id=None 清全部）。"""
    if rule_id is None:
        _RULE_CACHE.clear()
    else:
        _RULE_CACHE.pop(rule_id, None)


def check_command_against_rules(command, rules, high_level_action):
    """对净化后的命令执行规则匹配，返回命中规则 dict 或 None（放行）。

    顺序（deny 优先）：
      ① CRITICAL 命中即拦（无视 high_level_action）
      ② HIGH：high_level_action=block 时命中即拦；=allow 时放行
    rules 形态：[{id, pattern, level, enabled, description}, ...]
    """
    sanitized = sanitize_command(command)
    if not sanitized:
        return None
    hit = None
    for rule in rules or []:
        if not rule.get("enabled"):
            continue
        compiled = _compile_rule(rule)
        if compiled is None:
            continue
        if compiled.search(sanitized):
            if rule.get("level") == "CRITICAL":
                return {"id": rule["id"], "level": rule["level"],
                        "pattern": rule["pattern"],
                        "description": rule.get("description") or ""}
            if rule.get("level") == "HIGH":
                # HIGH 级：记下第一个命中，但需先确认没有 CRITICAL（继续扫描）
                if hit is None:
                    hit = {"id": rule["id"], "level": rule["level"],
                           "pattern": rule["pattern"],
                           "description": rule.get("description") or ""}
    return hit  # HIGH 命中是否拦截由调用方按账户 high_level_action 决定——见下


def check_command(command, rules, high_level_action):
    """完整拦截判定入口（含 HIGH 分级行为）。

    返回 None=放行；dict=拦截（供 COMMAND_BLOCKED 与 blocked 审计）。
    """
    # 先扫 CRITICAL（一律拦）
    critical = _scan_level(command, rules, "CRITICAL")
    if critical:
        return critical
    # 再扫 HIGH，按账户策略
    if (high_level_action or "block") == "block":
        high = _scan_level(command, rules, "HIGH")
        if high:
            return high
    return None


def _scan_level(command, rules, level):
    """仅扫指定级别规则，返回首个命中或 None。"""
    sanitized = sanitize_command(command)
    if not sanitized:
        return None
    for rule in rules or []:
        if not rule.get("enabled"):
            continue
        if rule.get("level") != level:
            continue
        compiled = _compile_rule(rule)
        if compiled is None:
            continue
        if compiled.search(sanitized):
            return {"id": rule["id"], "level": level, "pattern": rule["pattern"],
                    "description": rule.get("description") or ""}
    return None


# 兼容旧名（tests 直接调 check_command_against_rules 时走 deny-优先完整语义）
check_command_against_rules = check_command
