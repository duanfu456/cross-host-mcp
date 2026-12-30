# -*- coding: utf-8 -*-
"""e2e 残留账户清理(幂等辅助,可重复运行)。"""
import json
import re
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ports import ADMIN  # 端口集中定义（CHM_ADMIN_PORT 环境变量可覆盖）

BASE = ADMIN
PWD = "gLkzIu69E9yxJ3oaBl31oA"

src = open(r"C:\Users\duanf\WorkBuddy\2026-12-28-21-42-24\mcp-gateway\tests\test_e2e.py",
           encoding="utf-8").read()
names = sorted(set(re.findall(r'"username":\s*"([^"]+)"', src)))
names = [n for n in names if n != "admin"]
print("e2e 账户名单:", names)

req = urllib.request.Request(
    f"{BASE}/api/login", method="POST",
    data=json.dumps({"username": "admin", "password": PWD}).encode(),
    headers={"Content-Type": "application/json"})
with urllib.request.urlopen(req) as r:
    cookie = (r.headers.get("Set-Cookie") or "").split(";")[0]

req2 = urllib.request.Request(f"{BASE}/api/accounts", headers={"Cookie": cookie})
with urllib.request.urlopen(req2) as r2:
    accounts = json.loads(r2.read())["accounts"]

for a in accounts:
    if a["username"] in names:
        d = urllib.request.Request(
            f"{BASE}/api/accounts/{a['id']}", method="DELETE",
            headers={"Cookie": cookie})
        urllib.request.urlopen(d)
        print("已删残留:", a["username"])
print("清理完成")
