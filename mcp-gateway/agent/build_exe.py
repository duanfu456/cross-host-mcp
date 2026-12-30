# -*- coding: utf-8 -*-
r"""build_exe.py — 构建 agent Windows 单文件 exe（构建期工具，运行时仍零依赖）。

用法（在 mcp-gateway 目录下）:
    D:\python\python\python.exe agent\build_exe.py

行为:
    1. 调用 PyInstaller（本解释器已安装）构建:
       python -m PyInstaller --onefile --console --name agent
           --paths agent --distpath dist --workpath build --specpath build
           agent\agent.py
    2. 产物校验: dist/agent.exe 存在且 <15MB。

说明:
    - D-v4-2 拆分后入口 agent.py 是兼容 shim（`from app.cli import main`），
      PyInstaller modulegraph 经静态 import 链应能自动收集 app 包全部子模块；
      --paths agent 使 shim 顶部 sys.path 自举之外的 import 分析也能命中。
      若运行时仍报 ModuleNotFoundError: app（modulegraph 漏收集），追加:
        --hidden-import app --hidden-import app.conf --hidden-import app.store
        --hidden-import app.cred --hidden-import app.audit --hidden-import app.policy
        --hidden-import app.runner --hidden-import app.uplink --hidden-import app.api
        --hidden-import app.cli
      （预案，默认不加——加了会引入未使用模块告警噪音）
    - exe 运行时 config/jobs/logs/agent.db 均相对 exe 所在目录（app/conf.py 的
      locate_base_dir 在 sys.frozen 态取 sys.executable 目录），
      部署 = exe + config.json 同目录。
"""
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent          # mcp-gateway/
EXE = BASE / "dist" / "agent.exe"
SIZE_LIMIT = 15 * 1024 * 1024                          # 15MB 上限


def main():
    cmd = [sys.executable, "-m", "PyInstaller",
           "--onefile", "--console", "--name", "agent",
           "--paths", "agent",
           "--distpath", "dist", "--workpath", "build", "--specpath", "build",
           str(BASE / "agent" / "agent.py")]
    print("[build]", " ".join(cmd))
    r = subprocess.run(cmd, cwd=str(BASE))
    if r.returncode != 0:
        print(f"[FATAL] PyInstaller 构建失败，退出码 {r.returncode}")
        sys.exit(1)
    if not EXE.exists():
        print(f"[FATAL] 产物不存在: {EXE}")
        sys.exit(1)
    size = EXE.stat().st_size
    print(f"[OK] 构建完成: {EXE}  {size / 1024 / 1024:.1f} MB")
    if size >= SIZE_LIMIT:
        print(f"[FATAL] exe 超过 15MB 上限（{size} 字节）")
        sys.exit(1)
    # 冒烟:--version 走 shim→app 包链,能打印版本即模块收集完整。
    # 输出按 GBK/UTF-8 双解码容错（frozen 控制台随系统代码页）；版本号取 app 包
    # 实际 AGENT_VERSION 比对（不硬编码——D-v4-3 曾因 3.3.0 硬编码误报失败）。
    import re as _re
    sys.path.insert(0, str(BASE / "agent"))
    from app import AGENT_VERSION as _v
    sys.path.pop(0)
    smoke = subprocess.run([str(EXE), "--version"], capture_output=True, timeout=60)
    raw = smoke.stdout or smoke.stderr or b""
    out = None
    for enc in ("utf-8", "gbk"):
        try:
            out = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if out is None:
        out = raw.decode("utf-8", "replace")
    m = _re.search(r"v?(\d+\.\d+\.\d+)", out)
    reported = m.group(1) if m else ""
    if smoke.returncode != 0 or reported != _v:
        print(f"[FATAL] exe 冒烟失败: exit={smoke.returncode} out={out[:120]} "
              f"err={smoke.stderr.decode('utf-8', 'replace')[:200]}")
        print("[HINT] 若 err 含 ModuleNotFoundError: app,按文件头预案追加 hiddenimports 重建")
        sys.exit(1)
    print(f"[OK] exe 冒烟通过: v{reported}（期望 {_v}）")


if __name__ == "__main__":
    main()
