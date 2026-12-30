# -*- coding: utf-8 -*-
"""build_pyz.py — 组装 agent/app/ 包为 zipapp（agent.pyz）并自检。

用法：python agent/build_pyz.py
产物：agent/agent.pyz（单文件，zipapp 形态；interpreter=None 不带 shebang，
Windows 由 start-agent.bat 以解释器启动）。

入口：pyz 内 app/__main__.py（main="app.__main__:main"）。
自检：构建后以当前解释器运行 `python agent.pyz --version`，退出码 0 且含版本号。
"""
import pathlib
import shutil
import subprocess
import sys
import tempfile
import zipfile

import zipapp

HERE = pathlib.Path(__file__).resolve().parent
APP = HERE / "app"
OUT = HERE / "agent.pyz"


def main():
    if not APP.is_dir():
        print(f"[FATAL] 未找到包目录: {APP}")
        sys.exit(1)
    with tempfile.TemporaryDirectory() as td:
        src = pathlib.Path(td) / "app"
        shutil.copytree(APP, src,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        # app/ 包内已含 __main__.py——zipapp 源不能是含 __main__.py 的目录
        # （ZipAppError）。改为：以 app 为包、zipapp 根放一个转发 __main__.py：
        #   from app.__main__ import main; main()
        root = pathlib.Path(td) / "_pyz"
        root.mkdir()
        shutil.copytree(APP, root / "app",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (root / "__main__.py").write_text(
            "from app.__main__ import main\nmain()\n", encoding="utf-8")
        zipapp.create_archive(str(root), target=str(OUT), interpreter=None)
    # 结构自检：pyz 内应含 app/ 全部模块 + zipapp 根 __main__.py
    names = zipfile.ZipFile(OUT).namelist()
    mods = [n for n in ("app/__init__.py", "app/conf.py", "app/store.py",
                        "app/cred.py", "app/policy.py", "app/audit.py",
                        "app/runner.py", "app/api.py", "app/uplink.py",
                        "app/cli.py", "app/__main__.py", "__main__.py")]
    missing = [n for n in mods if n not in names]
    if missing:
        print(f"[FATAL] pyz 缺文件: {missing}")
        sys.exit(1)
    # 运行自检：--version 打印版本退出 0（版本号从 app 包读取，不硬编码）
    sys.path.insert(0, str(APP.parent))
    from app import AGENT_VERSION as _v
    sys.path.pop(0)
    r = subprocess.run([sys.executable, str(OUT), "--version"],
                       capture_output=True, timeout=30)
    out = r.stdout.decode("utf-8", "replace")
    if r.returncode != 0 or _v not in out:
        print(f"[FATAL] pyz 自检失败: exit={r.returncode} out={out[:120]} "
              f"err={r.stderr.decode('utf-8', 'replace')[:200]}")
        sys.exit(1)
    size_kb = OUT.stat().st_size / 1024
    print(f"[OK] agent.pyz 构建完成: {OUT.name} ({size_kb:.1f}KB, "
          f"{len(names)} 文件) 自检 --version 退出 0")


if __name__ == "__main__":
    main()
