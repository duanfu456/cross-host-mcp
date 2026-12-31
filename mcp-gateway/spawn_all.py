# -*- coding: utf-8 -*-
"""壳+agent 一键引导:以净化环境启动(管控沙箱会话下使用)。"""
import os
import sys
import subprocess
import time

BASE = os.path.dirname(os.path.abspath(__file__))
env = {k: v for k, v in os.environ.items()
       if not k.upper().startswith(("CODEBUDDY_", "CLAUDE_"))}
env.pop("PYTHONHOME", None)
env.pop("PYTHONPATH", None)
pk = next((k for k in env if k.upper() == "PATH"), "PATH")
env[pk] = os.pathsep.join(
    p for p in env.get(pk, "").split(os.pathsep)
    if p and not any(f in p.lower()
                     for f in ("sandbox-center-runtime-kit", "safe-bin", "workbuddy")))
env["PYTHONIOENCODING"] = "utf-8"

hub = subprocess.Popen([sys.executable, "server.py"], env=env, cwd=os.path.join(BASE, "hub"))
agt = subprocess.Popen([sys.executable, "agent.py"], env=env,
                       cwd=os.path.join(BASE, "agent"))
time.sleep(5)
print(f"hub pid={hub.pid}  agent pid={agt.pid}")
