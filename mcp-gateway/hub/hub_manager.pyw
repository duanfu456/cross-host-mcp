# -*- coding: utf-8 -*-
"""cross-host-mcp 管理端启停器 —— 纯管理端单页图形工具(pythonw 双击运行,无控制台)
启动/停止壳 + 凭据查看(admin 口令/register_token/实际端口)+ 日志
风格参照 db_manager.pyw:状态灯 + 启停按钮 + 深色日志区 + 自动刷新
"""
import json
import os
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk

APP_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(APP_DIR, 'config.json')
CREATE_NO_WINDOW = 0x08000000

LOGS_DIR = os.path.join(APP_DIR, 'logs')  # hub 目录化：运行态统一 logs/
os.makedirs(LOGS_DIR, exist_ok=True)
HUB_LOG = os.path.join(LOGS_DIR, 'hub_runtime.log')
HUB_PID = os.path.join(LOGS_DIR, 'hub.pid')
HUB_CONSOLE = os.path.join(LOGS_DIR, 'hub_console.txt')

DEFAULTS = {
    'mcp_port': 18765,
    'admin_port': 18766,
}


def load_hub_ports():
    """从 config.json 读壳端口(0=自动,显示为'自动')"""
    try:
        with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
            cfg = json.load(f)
        return (int(cfg.get('mcp_port', DEFAULTS['mcp_port'])),
                int(cfg.get('admin_port', DEFAULTS['admin_port'])))
    except Exception:
        return DEFAULTS['mcp_port'], DEFAULTS['admin_port']


def tcp_ok(host, port, timeout=1.5):
    try:
        with __import__('socket').create_connection((host, int(port)),
                                                    timeout=timeout):
            return True
    except Exception:
        return False


def hub_pid_alive():
    """hub.pid 存在且进程活着,返回 PID;否则 None"""
    try:
        with open(HUB_PID, 'r', encoding='utf-8') as f:
            pid = int(f.read().strip())
        import ctypes
        kernel32 = ctypes.windll.kernel32
        h = kernel32.OpenProcess(0x1000, False, pid)
        if h:
            kernel32.CloseHandle(h)
            return pid
    except Exception:
        pass
    return None


def read_tail(path, n=300):
    try:
        size = os.path.getsize(path)
        with open(path, 'rb') as f:
            f.seek(max(0, size - 200000))
            data = f.read()
        return '\n'.join(data.decode('utf-8', errors='replace').splitlines()[-n:])
    except FileNotFoundError:
        return '(日志文件尚未生成: %s)' % path
    except Exception as e:
        return '(读取失败: %s)' % e


def hub_credentials():
    """从 hub_console.txt 抽取 admin 口令与 register_token"""
    try:
        with open(HUB_CONSOLE, 'r', encoding='utf-8', errors='replace') as f:
            text = f.read()
    except FileNotFoundError:
        return '(尚未启动过)', '(尚未启动过)'
    pwd = reg = '(未找到)'
    for line in text.splitlines():
        if '默认口令' in line or '随机口令' in line:
            pwd = line.strip()
        if line.strip().startswith('reg_'):
            reg = line.strip()
    return pwd, reg


def clean_env():
    env = dict(os.environ)
    for k in list(env):
        if k.upper().startswith(('CODEBUDDY_', 'CLAUDE_')):
            env.pop(k, None)
    env.pop('PYTHONHOME', None)
    env.pop('PYTHONPATH', None)
    pk = next((k for k in env if k.upper() == 'PATH'), 'PATH')
    env[pk] = os.pathsep.join(
        p for p in env[pk].split(os.pathsep)
        if p and not any(x in p.lower() for x in
                         ('sandbox-center-runtime-kit', 'safe-bin', 'workbuddy')))
    env['PYTHONIOENCODING'] = 'utf-8'
    return env


def find_python():
    """优先当前解释器;缺 uvicorn 时探测常见安装"""
    try:
        import uvicorn  # noqa: F401
        return sys.executable
    except ImportError:
        pass
    for cand in (r'D:\python\python\python.exe',):
        if os.path.exists(cand):
            try:
                r = subprocess.run([cand, '-c', 'import uvicorn'],
                                   capture_output=True, timeout=10,
                                   creationflags=CREATE_NO_WINDOW)
                if r.returncode == 0:
                    return cand
            except Exception:
                pass
    return sys.executable


def start_hub():
    """python 启动壳;输出进 hub_runtime.log;PID 落 hub.pid"""
    env = clean_env()
    logf = open(HUB_LOG, 'ab')
    p = subprocess.Popen([find_python(), 'server.py'],
                         cwd=APP_DIR, env=env,
                         stdout=logf, stderr=subprocess.STDOUT,
                         creationflags=CREATE_NO_WINDOW)
    logf.close()
    with open(HUB_PID, 'w', encoding='utf-8') as f:
        f.write(str(p.pid))


def stop_hub():
    pid = hub_pid_alive()
    if pid:
        subprocess.run(['taskkill', '/T', '/F', '/PID', str(pid)],
                       capture_output=True, timeout=15,
                       creationflags=CREATE_NO_WINDOW)
    try:
        os.remove(HUB_PID)
    except OSError:
        pass


# ---------------- UI ----------------

STATUS_TEXT = {True: '运行中', False: '已停止'}


class HubManager(tk.Tk):
    GREEN = '#16a34a'
    GRAY = '#9ca3af'
    YELLOW = '#d97706'

    def __init__(self):
        super().__init__()
        self.title('cross-host-mcp 管理端')
        self.geometry('760x580')
        self.minsize(660, 480)

        self.running = None
        self.busy = False
        self.var_status = tk.StringVar(value='检测中…')
        self.var_info = tk.StringVar(value='')

        self._build()
        self.refresh_loop()

    def refresh_loop(self):
        """每 3 秒自动探测状态"""
        self.refresh()
        self.after(3000, self.refresh_loop)

    def _build(self):
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)

        top = ttk.Frame(self)
        top.grid(row=0, column=0, sticky='ew', padx=10, pady=(10, 8))
        top.columnconfigure(4, weight=1)

        self.light = tk.Label(top, text='●', font=('Segoe UI', 14), fg=self.GRAY)
        self.light.grid(row=0, column=0, rowspan=2, padx=(0, 6))
        ttk.Label(top, text='管理端(壳 server.py)',
                  font=('Microsoft YaHei', 11, 'bold')).grid(row=0, column=1,
                                                             sticky='w')
        ttk.Label(top, textvariable=self.var_status,
                  foreground='#555').grid(row=1, column=1, sticky='w')

        btns = ttk.Frame(self)
        btns.grid(row=1, column=0, sticky='w', padx=10, pady=(0, 6))
        self.btn_start = ttk.Button(btns, text='启动', width=10,
                                    command=self.on_start)
        self.btn_start.pack(side='left', padx=(0, 6))
        self.btn_stop = ttk.Button(btns, text='停止', width=10,
                                   command=self.on_stop)
        self.btn_stop.pack(side='left', padx=(0, 6))
        ttk.Button(btns, text='刷新状态', width=10,
                   command=self.refresh).pack(side='left', padx=(0, 6))
        ttk.Button(btns, text='刷新日志', width=10,
                   command=self.load_log).pack(side='left')
        ttk.Button(btns, text='打开管理页',
                   command=self.open_admin).pack(side='left')

        infobox = ttk.LabelFrame(self, text=' 凭据 / 地址 ', padding=6)
        infobox.grid(row=2, column=0, sticky='ew', padx=10, pady=(0, 8))
        infobox.columnconfigure(0, weight=1)
        self.info_text = tk.Text(infobox, height=7, wrap='word',
                                 font=('Consolas', 9), bg='#f8f9fa',
                                 fg='#1b1b1f', relief='flat')
        self.info_text.grid(row=0, column=0, sticky='ew')

        logbox = ttk.LabelFrame(self, text=' 日志(尾部 300 行) ', padding=4)
        logbox.grid(row=3, column=0, sticky='nsew', padx=10, pady=(0, 10))
        logbox.rowconfigure(0, weight=1)
        logbox.columnconfigure(0, weight=1)
        self.log_text = tk.Text(logbox, height=11, wrap='none',
                                font=('Consolas', 9), bg='#1e1e1e',
                                fg='#d4d4d4')
        scroll = ttk.Scrollbar(logbox, orient='vertical',
                               command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.grid(row=0, column=0, sticky='nsew')
        scroll.grid(row=0, column=1, sticky='ns')

        bottom = ttk.Frame(self)
        bottom.grid(row=4, column=0, sticky='w', padx=10, pady=(0, 8))
        ttk.Label(bottom, foreground='#888',
                  text='  agent 部署在目标机:用 agent-win / agent-linux 包,不在本机启动').pack(side='left')

    def open_admin(self):
        import webbrowser
        _, adm = load_hub_ports()
        webbrowser.open('http://127.0.0.1:%s' % adm)

    def set_info(self, text):
        self.info_text.configure(state='normal')
        self.info_text.delete('1.0', 'end')
        self.info_text.insert('end', text)
        self.info_text.configure(state='disabled')

    def load_info(self):
        mcp, adm = load_hub_ports()
        mcp_s = '空闲分配(见启动日志)' if mcp == 0 else mcp
        pwd, reg = hub_credentials()
        return ('管理页   : http://127.0.0.1:%s\n'
                'MCP 端点 : 0.0.0.0:%s\n'
                '管理员   : admin\n'
                '口令     : %s\n'
                'register_token:\n  %s\n'
                '停止     : 本页「停止」按钮或 stop-hub.bat'
                % (adm, mcp_s, pwd, reg))

    def refresh(self):
        if self.busy:
            return
        threading.Thread(target=self._probe, daemon=True).start()

    def _probe(self):
        _, adm = load_hub_ports()
        ok = tcp_ok('127.0.0.1', adm)
        self.after(0, lambda: self._apply_status(ok))

    def _apply_status(self, ok):
        self.running = ok
        self.light.configure(fg=self.GREEN if ok else self.GRAY)
        self.var_status.set(STATUS_TEXT[ok])
        self.btn_start.configure(state='disabled' if ok else 'normal')
        self.btn_stop.configure(state='normal' if ok else 'disabled')
        try:
            self.set_info(self.load_info())
        except Exception as e:
            self.set_info('(信息读取失败: %s)' % e)
        self.load_log()

    def on_start(self):
        if self.busy:
            return
        self.busy = True
        self.light.configure(fg=self.YELLOW)
        self.var_status.set('启动中…')
        self.btn_start.configure(state='disabled')
        threading.Thread(target=self._do_start, daemon=True).start()

    def _do_start(self):
        try:
            start_hub()
        except Exception as e:
            self.after(0, lambda: self.var_status.set('启动失败: %s' % e))
        for _ in range(45):
            time.sleep(2)
            _, adm = load_hub_ports()
            if tcp_ok('127.0.0.1', adm):
                break
        self.after(0, self._finish)

    def on_stop(self):
        if self.busy:
            return
        self.busy = True
        self.light.configure(fg=self.YELLOW)
        self.var_status.set('停止中…')
        self.btn_stop.configure(state='disabled')
        threading.Thread(target=self._do_stop, daemon=True).start()

    def _do_stop(self):
        try:
            stop_hub()
        except Exception as e:
            self.after(0, lambda: self.var_status.set('停止失败: %s' % e))
        for _ in range(15):
            time.sleep(2)
            _, adm = load_hub_ports()
            if not tcp_ok('127.0.0.1', adm):
                break
        self.after(0, self._finish)

    def _finish(self):
        self.busy = False
        self._probe()

    def load_log(self):
        content = read_tail(HUB_LOG)
        self.log_text.configure(state='normal')
        self.log_text.delete('1.0', 'end')
        self.log_text.insert('end', content)
        self.log_text.see('end')
        self.log_text.configure(state='disabled')


if __name__ == '__main__':
    HubManager().mainloop()
