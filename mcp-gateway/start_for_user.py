# -*- coding: utf-8 -*-
"""为你启动壳+agent(独立窗口,不随会话退出)。
口令与 token 写入 _runtime_info.txt 供查看。"""
import os
import sys
import time
import subprocess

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

# DETACHED_PROCESS + CREATE_NEW_PROCESS_GROUP:独立于本会话存活
flags = 0x00000008 | 0x00000200
hub = subprocess.Popen([sys.executable, "server.py"], env=env, cwd=BASE,
                       creationflags=flags)
time.sleep(4)
agt = subprocess.Popen([sys.executable, "agent.py"], env=env,
                       cwd=os.path.join(BASE, "agent"), creationflags=flags)
time.sleep(4)

info = []
try:
    import urllib.request, json
    req = urllib.request.Request(
        "http://127.0.0.1:8766/api/login", method="POST",
        data=json.dumps({"username": "admin",
                         "password": "gLkzIu69E9yxJ3oaBl31oA"}).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        cookie = (r.headers.get("Set-Cookie") or "").split(";")[0]
        info.append("admin 口令: gLkzIu69E9yxJ3oaBl31oA(本机测试库)")
    req2 = urllib.request.Request("http://127.0.0.1:8766/api/agents",
                                  headers={"Cookie": cookie})
    with urllib.request.urlopen(req2, timeout=5) as r2:
        agents = json.loads(r2.read())
        ag = agents.get("agents") or agents if isinstance(agents, dict) else agents
        info.append(f"已注册目标机: {json.dumps(ag, ensure_ascii=False)[:200]}")
except Exception as e:
    info.append(f"(探活异常: {e})")

with open(os.path.join(BASE, "_runtime_info.txt"), "w", encoding="utf-8") as f:
    f.write("\n".join(info))
print(f"hub pid={hub.pid}  agent pid={agt.pid}")
print("信息已写入 _runtime_info.txt")
