# -*- coding: utf-8 -*-
"""交付打包:应用 + 管理页 + 测试 + README + VERIFICATION + spec 全量。"""
import zipfile
import os
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
STAMP = "20261229"
ZIP = os.path.join(os.path.dirname(BASE), f"cross-host-mcp-v3.1.1-{STAMP}.zip")
SPEC = os.path.abspath(os.path.join(BASE, "..", ".devforge", "spec",
                                    "changes", "cross-host-mcp"))

if os.path.exists(ZIP):
    os.remove(ZIP)

zf = zipfile.ZipFile(ZIP, "w", zipfile.ZIP_DEFLATED)

# 应用主体(排除运行态与缓存;下划线前缀为临时/运行日志文件,一律不入包)
for root, dirs, files in os.walk(BASE):
    dirs[:] = [d for d in dirs if d not in ("__pycache__", "jobs", "logs")]
    for f in files:
        if f.endswith((".pyc", ".db", ".db-shm", ".db-wal")) or f.startswith("_"):
            continue
        fp = os.path.join(root, f)
        zf.write(fp, os.path.relpath(fp, BASE))

# 规格文档(docs/spec/ 相对路径)
for root, dirs, files in os.walk(SPEC):
    dirs[:] = [d for d in dirs if d != "__pycache__"]
    for f in files:
        fp = os.path.join(root, f)
        zf.write(fp, os.path.join("docs", "spec",
                                  os.path.relpath(fp, SPEC)))
zf.close()

# 校验
z = zipfile.ZipFile(ZIP)
names = z.namelist()
tests = [
    ("server.py", any(n.endswith("server.py") for n in names)),
    ("agent/agent.py", any(n.endswith("agent.py") and "agent/" in n for n in names)),
    ("web/index.html", any(n.endswith("index.html") for n in names)),
    ("README.md", any(n.endswith("README.md") for n in names)),
    ("VERIFICATION.md", any(n.endswith("VERIFICATION.md") for n in names)),
    ("run_matrix.py", any(n.endswith("run_matrix.py") for n in names)),
    ("7 个测试文件", sum(1 for n in names
                     if n.replace("\\", "/").startswith("tests/") and n.endswith(".py")) >= 7),
    ("spec 8 文件", sum(1 for n in names if "docs/spec" in n.replace("\\", "/")) >= 8),
]
print(f"打包完成: {ZIP}")
print(f"包大小: {round(os.path.getsize(ZIP) / 1024, 1)} KB | 文件数: {len(names)}")
all_ok = True
for name, ok in tests:
    print(f"  [{'OK' if ok else 'MISSING'}] {name}")
    if not ok:
        all_ok = False
print("PACKAGE:", "COMPLETE" if all_ok else "INCOMPLETE")
