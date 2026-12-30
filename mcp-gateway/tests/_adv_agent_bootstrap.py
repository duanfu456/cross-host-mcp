# -*- coding: utf-8 -*-
"""测试引导 shim（不修改产品代码）：
跳过 WSL bash.exe 能力探测——本沙箱安全策略将 wsl.exe 列入程序黑名单，
agent 探测 `bash --version` 时经 System32\bash.exe 拉起 wsl.exe 会被拦截。
其余行为与 agent.py 完全一致（build_argv("bash") 回退 cmd /c，本测试不使用 bash 工具）。
"""
import runpy
import shutil
from pathlib import Path

_real_which = shutil.which


def _which(name, *a, **k):
    if str(name).lower() == "bash":
        return None
    return _real_which(name, *a, **k)


shutil.which = _which

AGENT = Path(__file__).resolve().parent.parent / "agent" / "agent.py"
runpy.run_path(str(AGENT), run_name="__main__")
