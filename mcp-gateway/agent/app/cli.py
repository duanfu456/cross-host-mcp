# -*- coding: utf-8 -*-
"""cli.py — CLI 与组合根（D-v4-2 拆分：agent.py 2263-2388 段机械搬家）。

组合根允许引用全部模块（依赖分层 conf ← store ← cred ← audit ← policy ←
runner ← uplink ← api ← cli，cli 是终点，禁止任何模块反向 import cli）。
全局单例写入全部经归属模块访问函数（CFG_HUB_DATA_HOST 经 runner.set_hub_data_host、
_MGR_CRED_PLAIN 经 cred.cache_manager_credential）。"""
import json
import os
import sys
import threading
import time
import urllib.parse
from http.server import ThreadingHTTPServer

from . import AGENT_VERSION
from .api import AgentHandler, mgr_manager_add
from .audit import log_execution
from .conf import (JOBS_DIR, LOGS_DIR, CONFIG_PATH, get_config, load_config,
                   load_config_quiet, bootstrap_cred_ttl_guard,
                   generate_default_config, _persist_config, _python_exe,
                   ensure_users_dir, list_user_templates,
                   find_user_template, save_user_template, USERS_DIR)
from .cred import cache_manager_credential
from .policy import _validate_ops_value
from .runner import (detect_capabilities, recover_jobs_on_startup,
                     set_hub_data_host)
from .store import adb_init, adb_q
from .uplink import heartbeat_loop


def _cli_add_manager():
    """CLI 子命令（D-v4-3 R4）：python agent.py add-manager <name>
    [--permissions <json文件>] [--role readonly|ops|full] [--hub-url <url>]——
    生成随机凭据打印一次（不落盘明文），managers 表新增记录
    （--role 模板映射预设 permissions；显式 --permissions 覆写模板）。"""
    argv = sys.argv[2:]
    name = None
    permissions = None
    role = None
    hub_url = ""
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--permissions" and i + 1 < len(argv):
            try:
                with open(argv[i + 1], "r", encoding="utf-8-sig") as f:
                    permissions = json.load(f)
            except (OSError, ValueError) as e:
                print(f"[FATAL] permissions 文件读取/解析失败: {e}")
                sys.exit(1)
            i += 2
            continue
        if a == "--role" and i + 1 < len(argv):
            role = (argv[i + 1] or "").strip().lower()
            i += 2
            continue
        if a == "--hub-url" and i + 1 < len(argv):
            hub_url = argv[i + 1]
            i += 2
            continue
        if name is None and not a.startswith("--"):
            name = a.strip()
        i += 1
    if not name:
        print("用法: python agent.py add-manager <name> [--role readonly|ops|full]"
              " [--permissions <json文件>] [--hub-url <url>]")
        sys.exit(1)
    load_config_quiet()
    adb_init()
    from .api import mgr_manager_add
    okc, cred, err = mgr_manager_add(name, permissions, hub_url)
    if not okc:
        print(f"[FATAL] 创建纳管方失败: {err}")
        sys.exit(1)
    # --role 模板：显式 --permissions 优先；无显式则套角色模板
    if permissions is None and role:
        tpl = mgr_role_template(role)
        if tpl is None:
            print(f"[FATAL] 未知角色: {role}（允许 readonly|ops|full）")
            sys.exit(1)
        from .store import adb_ex
        adb_ex("UPDATE managers SET permissions=? WHERE name=?",
               (json.dumps(tpl, ensure_ascii=False), name))
        print(f"[i] 角色模板已应用: {role}")
    cache_manager_credential(name, cred)
    print(f"[OK] 纳管方已创建: {name}")
    print(f"凭据(仅显示一次,请立即保存): {cred}")
    print("[i] 文件系统任何位置不出现凭据明文（agent.db 仅存哈希）")


def mgr_role_template(role):
    """角色模板映射（D-v4-3 R4，归属 api.py 供 shim re-export；本处转发别名）。"""
    from .api import mgr_role_template as _tpl
    return _tpl(role)



def _cli_init(argv):
    """init 子命令（D-v4-3-SEC-UX）：首次配置引导。
    交互形态：python agent.py init
    非交互：python agent.py init --port 9701 --boundary "C:////data,C:////logs" \
            --blacklist "format , shutdown" --retention 90
    config.json 已存在时拒绝覆盖（--force 覆写）。"""
    import shutil as _sh
    if CONFIG_PATH.exists() and "--force" not in argv:
        print(f"[i] config.json 已存在: {CONFIG_PATH}")
        print("    如需重新生成：删除该文件后重跑 init，或加 --force 覆写")
        return
    def _arg(name, default=None):
        if name in argv:
            i = argv.index(name)
            if i + 1 < len(argv):
                return argv[i + 1]
        return default
    force = "--force" in argv
    port = _arg("--port", "9701")
    boundary_raw = _arg("--boundary",
                        "C:////agent-data" if os.name == "nt" else "/opt/agent-data")
    blacklist_raw = _arg("--blacklist",
                         "format , reg delete, shutdown" if os.name == "nt"
                         else "mkfs, dd of=/dev/, shutdown, reboot")
    retention = _arg("--retention", "90")
    try:
        port = int(port); assert 1 <= port <= 65535
        retention = max(1, int(retention))
    except (ValueError, AssertionError):
        print("[FATAL] --port 须为 1-65535 整数；--retention 须为正整数")
        sys.exit(1)
    boundary = [p.strip() for p in str(boundary_raw).split(",") if p.strip()]
    blacklist = [b.strip() for b in str(blacklist_raw).split(",") if b.strip()]
    auto_detect = "--auto-detect" in argv
    cfg = generate_default_config(path_boundary=boundary,
                                  command_blacklist=blacklist,
                                  auto_detect=auto_detect)
    cfg["listen_port"] = port
    cfg["audit_retention_days"] = retention
    _persist_config(cfg)  # 显式传 cfg（cli 与 conf 全局命名空间隔离）
    py = (cfg.get("tools") or {}).get("python", {}).get("path", "（未探测到）")
    n_tools = len(cfg.get("tools") or {})
    print(f"[OK] config.json 已生成: {CONFIG_PATH}")
    print(f"     端口={port} 红线={boundary or '不限'} 黑名单={len(blacklist)} 条 "
          f"留存={retention} 天 python={py}")
    if auto_detect:
        print(f"     自动发现工具: {n_tools} 个已写入 config.tools")
    print("     下一步: python agent.py add-manager <名称> --role full 生成接入凭据")



def _cli_user(argv):
    """user 子命令组（D-v4-4）：users/ 用户模板管理。
    list / show <file> / add <file> [--template <t>|--k <k>] / remove <file>
    `_` 前缀内置模板不可删；hub 接入时按「文件名+k」完全对应匹配。"""
    ensure_users_dir()
    if not argv or argv[0] == "list":
        rows = list_user_templates()
        print(f"用户模板（{USERS_DIR}）: {len(rows)} 项")
        for r in rows:
            print(f"  {r['file']:<18} k={'✓' if r['k_set'] else '—'}  {r['desc']}")
        print("接入口径: hub 管理页填「文件名(含后缀) + 该文件内 k」完全对应即接入")
        return
    cmd = argv[0]
    name = argv[1] if len(argv) > 1 else ""
    if cmd == "show" and name:
        tpl = find_user_template(name)
        if tpl is None:
            print(f"[FATAL] 模板不存在: {name}")
            sys.exit(1)
        print(json.dumps(tpl, ensure_ascii=False, indent=2))
        return
    if cmd == "add" and name:
        if not name.endswith(".json") or "/" in name or "\\" in name or ".." in name:
            print("[FATAL] 文件名必须为 <name>.json（不含路径）")
            sys.exit(1)
        if find_user_template(name) is not None and "--force" not in argv:
            print(f"[FATAL] 模板已存在: {name}（--force 覆写）")
            sys.exit(1)
        tpl_file = _arg_value(argv, "--template")
        if tpl_file:
            base = find_user_template(tpl_file)
            if base is None:
                print(f"[FATAL] 参照模板不存在: {tpl_file}")
                sys.exit(1)
            tpl = dict(base)
            tpl["name"] = name[:-5]
        else:
            tpl = {"name": name[:-5], "desc": "",
                   "permissions": {"tools": {}, "paths_allow": [], "paths_deny": [],
                                    "cmd_deny": [], "rw_level": "rw"},
                   "k": None}
        k = _arg_value(argv, "--k")
        if k is not None:
            tpl["k"] = k
        save_user_template(name, tpl)
        print(f"[OK] 模板已写入: users/{name}")
        print(f"     k={'已配置（固定凭据）' if tpl.get('k') else '未配置（add-manager 随机模式）'}")
        print("     hub 接入口径: 文件名 + k 完全对应")
        return
    if cmd == "remove" and name:
        if name.startswith("_"):
            print("[FATAL] 内置模板不可删除")
            sys.exit(1)
        f = USERS_DIR / name
        if not f.exists():
            print(f"[FATAL] 模板不存在: {name}")
            sys.exit(1)
        os.remove(f)
        print(f"[OK] 已删除: users/{name}")
        return
    print("用法: python agent.py user [list | show <file> | add <file> ... | remove <file>]")
    sys.exit(2)


def _arg_value(argv, flag):
    if flag in argv:
        i = argv.index(flag)
        if i + 1 < len(argv):
            return argv[i + 1]
    return None


def main():
    # v4 CLI 子命令分派（spec R2）：python agent.py add-manager <name>
    if len(sys.argv) > 1 and sys.argv[1] == "add-manager":
        _cli_add_manager()
        return
    # v4.2 帮助参数（R5 新增面白名单：仅显式传参时生效；零参默认路径=启动服务）
    if len(sys.argv) > 1 and sys.argv[1] == "--version":
        print(f"cross-host-mcp agent v{AGENT_VERSION}（纯标准库）")
        return
    if len(sys.argv) > 1 and sys.argv[1] == "--help":
        print("用法: python agent.py [add-manager <name> | user <cmd> | init | --version | --help]")
        print("  add-manager <name> [--role readonly|ops|full] [--hub-url <url>]")
        print("                    生成纳管方凭据（打印一次）")
        print("  init              首次配置引导（无 config 时服务启动也会自动进入；"
              "非交互形态见 init --noninteractive）")
        print("  （无参数 = 启动 agent 服务；无 config 自动进入引导）")
        return
    if len(sys.argv) > 1 and sys.argv[1] == "init":
        _cli_init(sys.argv[2:])
        return
    if len(sys.argv) > 1 and sys.argv[1] == "user":
        _cli_user(sys.argv[2:])
        return
    print(f"cross-host-mcp agent v{AGENT_VERSION}（纯标准库）")
    load_config()
    cfg = get_config()
    JOBS_DIR.mkdir(exist_ok=True)
    LOGS_DIR.mkdir(exist_ok=True)
    adb_init()
    # D-v4-4：users/ 用户模板播种（幂等：内置模板文件存在即跳过）
    ensure_users_dir()
    # D-v4-3 R1（纯被动收养）：无注册出站——启动即监听等收养。
    # 纳管方为空时按 users/ 模板批量播种用户组（k 非空=固定凭据直接落哈希；
    # k null=随机生成打印一次），不再只提示手工 add-manager。
    n_mgr = len(adb_q("SELECT name FROM managers"))
    if n_mgr == 0:
        from .api import mgr_manager_add
        seeded = []
        for tpl in list_user_templates():
            fname = tpl["file"]
            data = find_user_template(fname)
            if not data:
                continue
            perms = data.get("permissions") or None
            k = data.get("k")
            okc, cred, err = mgr_manager_add(
                data.get("name") or fname[:-5], perms,
                fixed_cred=k if k else None,
                template_source=fname)
            if okc:
                seeded.append((fname, cred if not k else f"(模板k:{k[:4]}…)"))
        if seeded:
            print(f"[SETUP] 已按用户模板播种 {len(seeded)} 个纳管方：")
            for fname, cred in seeded:
                print(f"    {fname:<18} 凭据: {cred}")
            print("    （固定 k 组凭据=模板内 k；随机组凭据请立即保存，仅显示一次）")
        else:
            print("[SETUP] 无纳管方（等待收养模式）。创建首个纳管方："
                  "python agent.py add-manager <name> --role ops"
                  "（或 python agent.py user add <name>.json 先建模板）")
    recover_jobs_on_startup()
    caps = detect_capabilities()
    print(f"[i] 能力清单: {', '.join(sorted(caps.keys())) or '（无可用解释器）'}")
    # listen_port=0 自动端口：bind 空闲端口拿实际值
    server = None
    actual_port = None
    if cfg.get("_auto_port"):
        try:
            server = ThreadingHTTPServer(("0.0.0.0", 0), AgentHandler)
            actual_port = server.server_address[1]
            cfg["listen_port"] = actual_port
            print(f"[OK] 自动端口 bind 成功: 0.0.0.0:{actual_port}")
        except OSError as e:
            print(f"[FATAL] 自动端口 bind 失败: {e}")
            sys.exit(1)
    if n_mgr > 0:
        print(f"[i] {n_mgr} 个纳管方已配置，心跳循环启动")
    else:
        print("[WAIT] 未被纳管，监听 0.0.0.0:"
              f"{cfg['listen_port'] or actual_port or 9701} 等待壳接入"
              "（管理 API: /manager/*）")
    threading.Thread(target=heartbeat_loop, daemon=True).start()
    # 端口重试：前一 agent 刚停时 TIME_WAIT 可能占用（WinError 10048/10013），
    # 有限重试而非即死（保持"等待收养/心跳常驻"语义）
    if server is None:
        for attempt in range(1, 6):
            try:
                server = ThreadingHTTPServer(("0.0.0.0", int(cfg["listen_port"])),
                                             AgentHandler)
                break
            except OSError as e:
                print(f"[WARN] 监听 {cfg['listen_port']} 失败（第 {attempt}/5 次）: {e}")
                time.sleep(2)
    if server is None:
        print("[FATAL] 端口持续占用，放弃启动（壳侧将因心跳超时转 offline）")
        sys.exit(1)
    print(f"[OK] 监听 0.0.0.0:{server.server_address[1]}（防火墙仅允许 hub 机源 IP 访问）")
    # D-v4-3-SEC 批次四：bootstrap_cred 10 分钟未消费自动作废守护（明文残留面收口）
    if get_config().get("bootstrap_cred"):
        threading.Thread(target=bootstrap_cred_ttl_guard, daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[i] 退出")
