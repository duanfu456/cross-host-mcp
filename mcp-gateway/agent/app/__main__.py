# -*- coding: utf-8 -*-
"""zipapp / `python -m app` 入口（D-v4-2 拆分映射表：新增模块）。

zipapp.create_archive(main="app.__main__:main") 与 `python -m app` 均落到
本模块的 main()。--version/--help 属 R5 新增面白名单；零参默认路径为启动服务。
"""
import sys


def main():
    argv = sys.argv[1:]
    if "--version" in argv:
        from . import AGENT_VERSION
        print(f"cross-host-mcp agent v{AGENT_VERSION}（纯标准库）")
        return
    if "--help" in argv:
        print("用法: python agent.pyz [add-manager <name> | --version | --help]")
        print("  （无参数 = 启动 agent 服务；add-manager 用法见 README）")
        return
    from .cli import main as cli_main
    cli_main()


if __name__ == "__main__":
    main()
