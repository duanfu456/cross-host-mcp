# -*- coding: utf-8 -*-
r"""start_hub.pyw — pythonw 无控制台启动壳（管理端便捷入口，标准库实现）。

用法（在 mcp-gateway 目录）:
    pythonw start_hub.pyw        # 或资源管理器双击

行为:
    1. 后台启动 server.py（与前台 python server.py 完全一致的双端口壳），
       控制台输出重定向到 hub_console.txt（含 admin 默认口令/register_token/
       实际端口——pyw 无控制台，这些信息不能丢）。
    2. PID 写入 hub.pid，stop-hub.bat 读它 taskkill 精准停止。
    3. 弹一个 tkinter 提示框告知凭据文件位置（首次启动数据库不存在时，
       提示内容附上首启的 admin 默认口令）。

环境说明: 默认用当前解释器（pythonw 同解释器）启动壳；若该解释器缺
fastapi/uvicorn（壳侧 pip 依赖），自动探测 D:\python\python\python.exe 等
已知候选（与 run_matrix.py 同款逻辑）。
"""
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent
PID_FILE = BASE / "logs" / "hub.pid"
CONSOLE_FILE = BASE / "logs" / "hub_console.txt"
CONFIG_FILE = BASE / "config.json"

# 沙箱/AI 会话环境净化（与 agent child_env、run_matrix 同款）
_ENV = {k: v for k, v in os.environ.items()
        if not k.upper().startswith(("CODEBUDDY_", "CLAUDE_"))}
_ENV.pop("PYTHONHOME", None)
_ENV.pop("PYTHONPATH", None)
_PK = next((k for k in _ENV if k.upper() == "PATH"), "PATH")
_ENV[_PK] = os.pathsep.join(
    p for p in _ENV.get(_PK, "").split(os.pathsep)
    if p and not any(f in p.lower()
                     for f in ("sandbox-center-runtime-kit", "safe-bin", "workbuddy")))
_ENV["PYTHONIOENCODING"] = "utf-8"

# 端口读取（只关心 config.json 里配置的目标端口，缺省 18765/18766；
# 本项目当前部署为 18765/18766，README 历史值为 8765/8766）
def _ports():
    try:
        import json
        cfg = json.loads(CONFIG_FILE.read_text(encoding="utf-8-sig"))
        return int(cfg.get("mcp_port", 18765)), int(cfg.get("admin_port", 18766))
    except (OSError, ValueError):
        return 18765, 18766


def _hub_python():
    """壳解释器：当前解释器有 fastapi/uvicorn 直接用；否则探测已知候选。"""
    try:
        import fastapi  # noqa
        import uvicorn  # noqa
        return sys.executable
    except ImportError:
        pass
    for exe in (r"D:\python\python\python.exe",
                r"C:\Program Files\Python312\python.exe",
                r"C:\Program Files\Python311\python.exe",
                r"C:\Python312\python.exe"):
        try:
            r = subprocess.run([exe, "-c", "import uvicorn, fastapi, bcrypt, httpx"],
                               capture_output=True, timeout=20, env=_ENV)
            if r.returncode == 0:
                return exe
        except (OSError, subprocess.TimeoutExpired):
            continue
    return sys.executable


def _port_open(port):
    """端口瞬时探测：立即连一次，连上即认为有壳在监听。"""
    import socket
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=2)
    except OSError:
        return False
    s.close()
    return True


def _wait_port(port, timeout_s=25):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if _port_open(port):
            return True
        time.sleep(0.5)
    return False


def _first_run():
    """首启判定：gateway.db 不存在（首次启动才会打印默认口令）。"""
    db_path = BASE / "gateway.db"
    try:
        import json
        cfg = json.loads(CONFIG_FILE.read_text(encoding="utf-8-sig"))
        p = cfg.get("db_path") or "gateway.db"
        if not Path(p).is_absolute():
            p = str(BASE / p)
        db_path = Path(p)
    except (OSError, ValueError):
        pass
    return not db_path.exists()


def _alert(msg):
    try:
        import tkinter.messagebox as mb
        from tkinter import Tk
        root = Tk()
        root.withdraw()
        mb.showinfo("cross-host-mcp 壳已启动", msg)
        root.destroy()
    except Exception:
        pass  # 无 GUI 环境静默（凭据已落文件）


def main():
    mcp_port, admin_port = _ports()
    first = _first_run()
    # 二次启动防护：同目录已有活壳（端口在监听）不再重复拉起
    if _port_open(admin_port):
        _alert(f"检测到壳已在运行（管理页端口 {admin_port} 已监听），本次未重复启动。\n"
               f"凭据与日志见 {CONSOLE_FILE}")
        return
    logf = open(CONSOLE_FILE, "w", encoding="utf-8")
    proc = subprocess.Popen([_hub_python(), "server.py"], cwd=str(BASE),
                            env=_ENV, stdout=logf, stderr=subprocess.STDOUT)
    PID_FILE.write_text(str(proc.pid), encoding="utf-8")
    ok = _wait_port(admin_port, timeout_s=30)
    msg = (f"壳已后台启动（PID {proc.pid}）。\n\n"
           f"  管理页: http://127.0.0.1:{admin_port}\n"
           f"  MCP 端点端口: {mcp_port}\n\n"
           f"admin 口令 / register_token / 实际端口见:\n"
           f"  {CONSOLE_FILE}\n\n"
           f"停止: 运行 stop-hub.bat")
    if first and ok:
        # 首启：把默认口令一并从 console 文件摘出来提示（找不到就不附加）
        try:
            txt = CONSOLE_FILE.read_text(encoding="utf-8", errors="replace")
            line = next((l.strip() for l in txt.splitlines()
                         if "默认凭据" in l), None)
            if line:
                msg = f"首次启动已创建管理员: {line}\n\n" + msg
        except OSError:
            pass
    if not ok:
        msg += ("\n\n[!] 等待超时：管理页端口未就绪，请查看 hub_console.txt 排错")
    logf.close()
    _alert(msg)


if __name__ == "__main__":
    main()
