# -*- coding: utf-8 -*-
"""交付前全量检查:代码编译 + 591 项测试 + 交付物完整性 + 敏感信息扫描。

D-v4-3-SEC 重组后说明:本脚本为"发货前最后一道关"。日常回归请用
tests/run_matrix.py（七套件 591 断言+自动清理）;本脚本额外覆盖
交付物清单/spec 完整性/敏感信息扫描三个维度。"""
import subprocess
import sys
import os
import time
import json
import urllib.request
import py_compile

BASE = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE)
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

# 壳需要 uvicorn(第三方):优先用当前解释器,若本解释器 import uvicorn 失败
# 则回退到 PATH 清洗后可用的系统 python(与 agent 同源探测逻辑)
try:
    import uvicorn  # noqa: F401
    HUB_PY = sys.executable
except ImportError:
    # 壳需要 uvicorn:回退到已知安装了依赖的系统 python(D:\python)
    import shutil
    HUB_PY = shutil.which("python") or sys.executable
    # which 找到的可能仍缺 uvicorn(WorkBuddy 内置 python),再探测一遍
    probe = subprocess.run([HUB_PY, "-c", "import uvicorn"],
                           capture_output=True, env=env)
    if probe.returncode != 0:
        for cand in (r"D:\python\python\python.exe",):
            if os.path.exists(cand):
                probe2 = subprocess.run([cand, "-c", "import uvicorn"],
                                        capture_output=True, env=env)
                if probe2.returncode == 0:
                    HUB_PY = cand
                    break
print(f"[i] 壳解释器: {HUB_PY}")

results = []

def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))

print("== 1. 代码编译 ==")
compile_ok = True
for f in ("hub/server.py", "hub/app/admin_api.py", "hub/app/auth.py",
          "hub/app/permissions.py", "hub/app/interceptor.py",
          "hub/app/scheduler.py", "hub/app/tools.py", "hub/app/db.py",
          "hub/app/config.py", "hub/app/agent_version.py",
          os.path.join("agent", "agent.py")):
    try:
        py_compile.compile(f, doraise=True)
    except py_compile.PyCompileError as e:
        compile_ok = False
        print(f"  编译失败: {f}: {e}")
check("11 个 Python 文件编译通过", compile_ok)

print("== 2. 交付物完整性 ==")
# hub 目录化+app 包化（D-v4-3-SEC 重组）：hub 交付物全部在 hub/ 下
required = [os.path.join("hub", "server.py"),
            os.path.join("hub", "app", "admin_api.py"),
            os.path.join("hub", "app", "auth.py"),
            os.path.join("hub", "app", "permissions.py"),
            os.path.join("hub", "app", "interceptor.py"),
            os.path.join("hub", "app", "scheduler.py"),
            os.path.join("hub", "app", "tools.py"),
            os.path.join("hub", "app", "db.py"),
            os.path.join("hub", "app", "config.py"),
            os.path.join("hub", "config.json"),
            os.path.join("hub", "requirements.txt"),
            "README.md", os.path.join("tests", "run_matrix.py"), "spawn_all.py",
            os.path.join("docs", "VERIFICATION.md"),
            os.path.join("hub", "web", "index.html"),
            os.path.join("agent", "agent.py"), os.path.join("agent", "config.json"),
            os.path.join("tests", "test_e2e.py"),
            os.path.join("tests", "test_agent_live.py"),
            os.path.join("tests", "test_permissions.py"),
            os.path.join("tests", "test_interceptor.py"),
            os.path.join("tests", "test_auth.py"),
            os.path.join("tests", "test_adversarial.py"),
            os.path.join("tests", "cleanup_e2e.py")]
missing = [f for f in required if not os.path.exists(os.path.join(BASE, f))]
check(f"交付物清单 {len(required)} 项", not missing, f"缺失: {missing}" if missing else "全部存在")

spec_base = os.path.abspath(os.path.join(BASE, "..", ".devforge", "spec", "archive", "2026-12-30-cross-host-mcp-full"))
spec_files = ["proposal.md", "design.md", "tasks.md"]
spec_ok = all(os.path.exists(os.path.join(spec_base, s)) for s in spec_files) and \
    all(os.path.exists(os.path.join(spec_base, "specs", c, "spec.md"))
        for c in ("account-permission-management", "dangerous-command-interceptor",
                  "remote-tool-execution", "target-agent", "audit-logging"))
check("规格 v3.1.1 三件套+5 capability 完整", spec_ok,
      "" if spec_ok else f"spec_base={spec_base}")

print("== 3. 敏感信息扫描 ==")
sensitive = []
# 排除检查脚本自身(内含测试凭据字面量属预期)与运行态/测试产物
skip_files = {"prepackage_check.py", os.path.join("tests", "run_matrix.py")}
skip_prefix = ("tests/", "tests\\")
for root, dirs, files in os.walk(BASE):
    dirs[:] = [d for d in dirs if d not in ("__pycache__", "jobs", "logs", "tests")]
    for fn in files:
        if fn.endswith((".pyc", ".db", ".db-shm", ".db-wal")):
            continue
        fp = os.path.join(root, fn)
        rel = os.path.relpath(fp, BASE)
        if rel in skip_files or rel.replace("\\", "/").startswith(tuple(p.replace("\\", "/") for p in skip_prefix)):
            continue
        try:
            content = open(fp, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        for pat in ("gLkzIu69E9yxJ3oaBl31oA", "reg_718aee531de0fd03130435f61390ac68",
                    "agt_e5423b0c"):
            if pat in content:
                sensitive.append(f"{rel}: 含测试凭据/_TOKEN 明文 {pat[:12]}…")
check("产品文件无明文凭据残留", not sensitive,
      "; ".join(sensitive[:3]) if sensitive else "产品代码/配置扫描干净(测试脚本自身含字面量属预期)")

print("== 4. 运行时全量测试(壳+agent 引导后,委托 tests/run_matrix 七套件 591 断言)==")
# D-v4-3-SEC 重组后：六套件驱动已统一收敛到 tests/run_matrix.py（七套件
# 591 断言 + admin-api smoke + 回归后自动清理）——此处委托执行，避免双份
# 驱动逻辑漂移（旧内联版断言数/口令/端口均已过时）。
hub = subprocess.Popen([HUB_PY, "server.py"], env=env, cwd=os.path.join(BASE, "hub"))
agt = subprocess.Popen([sys.executable, "agent.py"], env=env,
                       cwd=os.path.join(BASE, "agent"))
time.sleep(6)


def run(script, args=None):
    r = subprocess.run([sys.executable, script] + (args or []),
                       capture_output=True, timeout=600, cwd=BASE, env=env)
    out = r.stdout.decode("utf-8", "replace").strip().splitlines()
    tail = out[-1] if out else "(no output)"
    print(f"  [{'PASS' if r.returncode == 0 else 'FAIL'}] {script} — exit={r.returncode} :: {tail}")
    if r.returncode != 0:
        err = r.stderr.decode("utf-8", "replace").strip()
        for ln in out[-8:] + (err.splitlines()[-4:] if err else []):
            print(f"      {ln}")
    return r.returncode


rc = run("tests/run_matrix.py")
check("七套件全部 exit=0(run_matrix:resilience/sovereignty/adversarial/matrix 五联/fetch/tunnel/help)",
      rc == 0, f"累计失败退出码 {rc}" if rc else "591 项断言全绿")

hub.kill()
agt.kill()

print("== 5. 汇总 ==")
fails = [r for r in results if not r[1]]
total = len(results)
print(f"检查项 {total},通过 {total - len(fails)},失败 {len(fails)}")
for name, _, detail in fails:
    print(f"  FAIL: {name} {detail}")
print("VERDICT:", "PACK_READY" if not fails else "NOT_READY")
