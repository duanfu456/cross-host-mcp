# -*- coding: utf-8 -*-
"""make_split_packages.py — 生成两个独立交付包:
1. cross-host-mcp-hub-v3.4.0-<日期>.zip      管理端全量(部署到 hub 机)
2. agent-win-v3.4.0-<日期>.zip               agent Windows 轻量包(agent.exe/agent.py
                                              + config.json 模板 + start-agent.bat + 说明)
3. agent-linux-v3.4.0-<日期>.zip             agent Linux 轻量包(源码 + 部署说明)

v3.4.0(D-v4-3 纯被动收养):删除整条主动注册协议(/register、register_token、
allowed_hostnames)——agent 零配置装好即待收养,唯一接入 = 壳侧 adopt;
新增 tools 声明(desc 必填)/三层披露/壳侧 tools 工具面/每用户 limits+log_policy/
审计溯源(client_ip/request_id/留存清理)/角色模板/配置导入导出。
agent 包的 config.json 是"纯净模板":无注册引导字段;tools 示例带 desc;
不含运行态字段。hub 包内含 start_hub.pyw / hub_manager.pyw / stop-hub.bat。
agent-win 包含 start-agent.bat;若 mcp-gateway/dist/agent.exe 已构建则一并打入。
"""
import json
import os
import zipfile
from datetime import date

BASE = os.path.dirname(os.path.abspath(__file__))
STAMP = date.today().strftime("%Y%m%d")
VER = "v3.4.0"
OUT = os.path.join(os.path.dirname(BASE), "release", VER)  # 直接写 release/<ver>/ 分享目录

SPEC = os.path.join(os.path.dirname(BASE), ".devforge", "spec", "archive",
                    "2026-12-30-cross-host-mcp-full")

AGENT_EXE = os.path.join(BASE, "dist", "agent.exe")

START_AGENT_BAT = os.path.join(BASE, "agent", "start-agent.bat")  # 项1：agent 专属启动器归位
# hub 目录化（D-v4-3-SEC 重组）：hub 启动器移入 hub/
START_HUB_PYW = os.path.join(BASE, "hub", "start_hub.pyw")
STOP_HUB_BAT = os.path.join(BASE, "hub", "stop-hub.bat")
# 便捷启停脚本走包 1 末尾显式 add,walk 时跳过防重复条目
_ADDON_FILES = {os.path.basename(START_AGENT_BAT),
                os.path.basename(START_HUB_PYW),
                os.path.basename(STOP_HUB_BAT),
                "hub_manager.pyw"}

# ---------- agent 纯净配置模板(按平台) ----------

def agent_config(platform):
    if platform == "win":
        boundary = ["C:\\agent-data"]
        firewall = "netsh advfirewall firewall add rule name=\"cross-host-mcp-agent\" dir=in action=allow protocol=TCP localport=9701 remoteip=<hub机IP>"
        start = "python agent.py"
        py = "Python 3.8+（windows python.org 安装包或已有环境）"
    else:
        boundary = ["/opt/agent-data"]
        firewall = "sudo ufw allow from <hub机IP> to any port 9701 proto tcp   # 或 firewalld: firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=<hub机IP> port port=9701 protocol=tcp accept' && sudo firewall-cmd --reload"
        start = "python3 agent.py   # 或 nohup python3 agent.py & 常驻"
        py = "Python 3.8+（系统自带通常满足，python3 --version 确认）"
    return {
        "listen_port": 9701,
        "path_boundary": boundary,
        "command_blacklist": ["format ", "reg delete", "shutdown"] if platform == "win"
                             else ["mkfs", "dd of=/dev/", "shutdown", "reboot"],
        "job_timeout_minutes": 120,
        "max_concurrent_jobs": 3,
        "heartbeat_interval_s": 30,
        "audit_retention_days": 90,
        "tools_disclose": "all",
        "tools": {
            "python": {"path": "D:\\python\\python\\python.exe" if platform == "win"
                       else "/usr/bin/python3",
                       "desc": "Python 解释器（路径指配示例,按实际改）"},
        },
    }, firewall, start, py


def agent_readme(platform):
    cfg, firewall, start, py = agent_config(platform)
    plat_name = "Windows" if platform == "win" else "Linux"
    firewall_hub = ("管理端(A 机)防火墙放行 18765 入站（供本机注册与心跳出站访问）:\n"
                    "  netsh advfirewall firewall add rule name=\"cross-host-mcp-hub\" dir=in action=allow protocol=TCP localport=18765"
                    if platform == "win" else
                    "管理端(A 机)防火墙放行 18765 入站（供本机注册与心跳出站访问）:\n"
                    "  sudo ufw allow 18765/tcp")
    # Windows 包附 exe 双击启动方案；exe 存在时 agent.py 为源码回退项
    exe_note = ""
    if platform == "win":
        exe_note = f"""
## exe 双击启动（Windows 包特有，免装 Python）

包内已含 `agent.exe`（单文件，内嵌 Python 运行时）与 `start-agent.bat`:

1. 改 config.json（同上 2 处必改）
2. 防火墙放行（同上第 3 步）
3. **双击 `start-agent.bat`** → 看到 `[OK] 注册成功` 即接入完成

- config.json / jobs / logs 均相对 agent.exe 所在目录，exe 与配置同目录放置即可
- 包内无 agent.exe 时（源码分发形态）: 安装 Python 3.8+ 后按下方「部署 5 步」第 4 步
  用 `python agent.py` 启动；bat 会自动回退到 python 方式
- 自行构建 exe: 在源码目录执行 `python agent\\build_exe.py`（需 pip install pyinstaller）
"""
    return f"""# cross-host-mcp agent({plat_name} 版)部署包

被管理端轻量包:只有 2 个文件,零 pip 依赖,目标机有 {py.split('（')[0]} 即可。
{exe_note}
## 包内容

| 文件 | 说明 |
|---|---|
| agent.py | agent 本体(纯 Python 标准库,不装任何第三方包) |
| config.json | 配置模板(零必填,可选改 path_boundary/tools 声明,见下) |
{'| agent.exe | agent 单文件可执行(内嵌 Python,目标机免装 Python) |' if platform == 'win' else ''}{'| start-agent.bat | 双击启动(pyz 优先,回退 exe/python) |' if platform == 'win' else ''}

## 部署 5 步（D-v4-3 纯被动收养：agent 零配置，接入在管理端完成）

1. **（可选）调 `path_boundary`**:agent 允许读写的路径边界,默认 `{cfg['path_boundary'][0]}`,按需改成业务目录
2. **（可选）声明 tools**:config.json `tools` 段声明自定义工具(path+desc 必填)或指配工具路径;
   `tools_disclose`: all=探测+声明全上报 / declared-only=仅上报声明段(严格机器)
3. **防火墙放行 9701 入站,且仅限管理端来源**:
   ```
   {firewall}
   ```
   {firewall_hub}
4. **创建首个纳管方**(生成凭据,打印一次):
   ```
   python agent.py add-manager ops1 --role ops
   ```
5. **管理端接入**:管理端管理页「目标机」→「接入已有 agent」输 agent 地址(http://<本机IP>:9701)+
   纳管方名称+凭据 → 接入完成,状态 online

## 启动后发生什么

- agent 监听 9701 等待收养（零出站连接——管理端地址由壳侧保存,agent 不主动外呼）
- 被 adopt 后每 {cfg['heartbeat_interval_s']} 秒向该管理端心跳;掉线超 3 周期管理端标 offline
- 每条指令执行前本机二次复核(凭据+纳管方权限+命令黑名单+路径边界),拒绝回传并在审计标 agent-recheck
- 长任务(最长 {cfg['job_timeout_minutes']} 分钟)落盘 jobs/<job_id>.log,管理端增量拉取,agent 重启不丢已落盘作业

## v3.4.0 主权化能力

- **多管理端纳管**：本 agent 可同时被多个管理端调用（managers 表每壳一行,权限独立）
- **每用户配置**：权限五维(tools/路径白黑名单/命令黑名单/读写级) + limits 限额
  (exec_timeout_s/job_timeout_min/max_concurrent,只能收紧) + log_policy
  (all/fail-only/none——none 仅限机器主人自用,审计线不可被纳管方关闭)
- **tools 声明**：自定义工具 path+desc 声明即插;desc 必填让 AI 知道工具是干啥的
- **本地审计溯源**：所有指令在 agent.db audit 表留痕（谁/何时/什么命令/来源壳/结果）,
  `GET /manager/audit?name=<纳管方>` 查询;留存默认 90 天自动清理
- **角色模板**：--role readonly|ops|full 一键配权限
- **配置导入导出**：/manager/export 导出人可读 JSON;/manager/import 回灌

## 安全注意

- 凭据泄露 = 该纳管方入口暴露：凭据仅创建时打印一次,agent.db 仅存哈希;注意文件权限
- 本机命令黑名单({', '.join(cfg['command_blacklist'])})可按需增删;高危指令另有管理端拦截层兜底
- 常驻方式建议:Windows 用计划任务/服务(注意公司管控机策略),Linux 用 systemd/nohup;不要写注册表 Run 键(管控机拦截)

## 故障排查

| 现象 | 处置 |
|---|---|
| 管理页 adopt 报"agent 不可达" | 9701 入站未放行或 remoteip 未含管理端 IP |
| adopt 报凭据校验失败 | 凭据与 agent 侧 managers 表哈希不匹配;rotate 后更新壳侧 |
| 心跳正常但派活 401 | 纳管方 enabled=0 或凭据已 rotate;管理页/agent 侧核对 |
| python 子进程异常退出无输出 | 确认用干净终端启动(非 AI 沙箱会话继承污染环境) |
"""


def add(zf, src, arc):
    zf.write(src, arc)


# ---------- 包 1:管理端全量 ----------
# D-v4-3-SEC 重组：hub 后端 py + web/ + 启动器全部来自 hub/ 子目录，
# 包内布局保持根平铺（部署侧解压即用不变）。
hub_zip = os.path.join(OUT, f"cross-host-mcp-hub-{VER}-{STAMP}.zip")
zf = zipfile.ZipFile(hub_zip, "w", zipfile.ZIP_DEFLATED)
for root, dirs, files in os.walk(os.path.join(BASE, "hub")):
    # hub 目录化：排除 data/（运行库+密钥）与 logs/（pid/console）——部署侧
    # 首启自动重建，绝不含旧数据/密钥分发。app/（后端包）随 walk 自动进包。
    dirs[:] = [d for d in dirs if d not in ("__pycache__", "jobs", "logs",
                                            "data", "build", "dist", "_archive")]
    for f in files:
        if f.endswith((".pyc", ".db", ".db-shm", ".db-wal", ".key")) or f.startswith("_"):
            continue  # .key：凭据恢复密钥（hub_secret.key）绝不随包分发
        if f in _ADDON_FILES:
            continue
        fp = os.path.join(root, f)
        rel = os.path.relpath(fp, os.path.join(BASE, "hub"))
        zf.write(fp, rel)
for root, dirs, files in os.walk(SPEC):
    dirs[:] = [d for d in dirs if d != "__pycache__"]
    for f in files:
        fp = os.path.join(root, f)
        zf.write(fp, os.path.join("docs", "spec", os.path.relpath(fp, SPEC)))
# 便捷启停脚本（hub/ 内文件走显式 add 补入包根）
add(zf, START_HUB_PYW, "start_hub.pyw")
add(zf, os.path.join(BASE, "hub", "hub_manager.pyw"), "hub_manager.pyw")
add(zf, STOP_HUB_BAT, "stop-hub.bat")
zf.close()  # 项1：start-agent.bat 归 agent/ 包，hub 包不再含

# ---------- 包 2/3:agent 双平台轻量包 ----------
agent_files = []
for f in ("agent.py", "config.json"):
    fp = os.path.join(BASE, "agent", f)
    agent_files.append(fp)

results = [hub_zip]
AGENT_PYZ = os.path.join(BASE, "agent", "agent.pyz")
APP_DIR = os.path.join(BASE, "agent", "app")
for platform in ("win", "linux"):
    name = f"agent-{platform}-{VER}-{STAMP}.zip"
    zp = os.path.join(OUT, name)
    cfg_tpl, _, _, _ = agent_config(platform)
    zf = zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED)
    add(zf, agent_files[0], "agent.py")
    zf.writestr("config.json", json.dumps(cfg_tpl, ensure_ascii=False, indent=2) + "\n")
    zf.writestr("README-部署说明.md", agent_readme(platform))
    # v4 D-v4-2：zipapp 产物（已构建时）+ app/ 源码目录（多模块包）
    if os.path.exists(AGENT_PYZ):
        add(zf, AGENT_PYZ, "agent.pyz")
    if os.path.isdir(APP_DIR):
        for root, dirs, files in os.walk(APP_DIR):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for f in files:
                if f.endswith(".pyc"):
                    continue
                fp = os.path.join(root, f)
                zf.write(fp, os.path.relpath(fp, os.path.join(BASE, "agent")))
    # D-v4-4：users/ 用户模板目录（4 内置模板随包分发）
    USERS_SRC = os.path.join(BASE, "agent", "users")
    if os.path.isdir(USERS_SRC):
        for f in os.listdir(USERS_SRC):
            if f.endswith(".json"):
                zf.write(os.path.join(USERS_SRC, f), os.path.join("users", f))
    if platform == "win":
        # 双击启动脚本 + 已构建的 exe（源码分发形态则跳过 exe，bat 回退 python）
        add(zf, START_AGENT_BAT, "start-agent.bat")
        if os.path.exists(AGENT_EXE):
            add(zf, AGENT_EXE, "agent.exe")
    zf.close()
    results.append(zp)

# ---------- 校验 ----------
print("== 三个包生成完毕 ==")
for p in results:
    z = zipfile.ZipFile(p)
    names = z.namelist()
    size = round(os.path.getsize(p) / 1024, 1)
    print(f"  {os.path.basename(p)}  {len(names)} 文件  {size}KB")
    if "agent" in os.path.basename(p):
        plat = "win" if "win" in name else "linux"
        cfg = json.loads(z.read("config.json").decode("utf-8"))
        # D-v4-3：纯被动收养——模板无注册引导字段；tools 示例在位（带 desc）
        assert "hub_url" not in cfg and "register_token" not in cfg, "模板含已废注册字段!"
        assert "agent_token" not in cfg and "capabilities" not in cfg, "含运行态字段!"
        assert isinstance(cfg.get("tools"), dict) and cfg["tools"], "tools 示例缺失!"
        for v in cfg["tools"].values():
            assert v.get("desc"), "tools 示例缺 desc!"
        assert os.path.basename(p).startswith("agent-")
        if os.path.exists(AGENT_PYZ):
            assert "agent.pyz" in names, "agent.pyz 已构建但未打入 agent 包"
            assert any(n.startswith("app/") for n in names), "缺 app/ 源码目录"
        if plat == "win":
            assert "start-agent.bat" in names, "win 包缺 start-agent.bat"
            if os.path.exists(AGENT_EXE):
                assert "agent.exe" in names, "dist/agent.exe 存在但未打入 win 包"
        print(f"    config 平台检查: path_boundary={cfg['path_boundary']}, 黑名单={len(cfg['command_blacklist'])} 条 ✓")
    else:
        assert any(n.endswith("server.py") for n in names)
        # hub 目录化+app 包化：hub 包含 server.py 入口 + app/ 后端包
        assert "agent.py" not in names, "重组后 hub 包不应含 agent/ 源码"
        assert sum(1 for n in names if n.startswith("app/")) >= 10, "hub 包缺 app/ 后端包"
        assert sum(1 for n in names if "docs/spec" in n.replace("\\", "/")) >= 8
        assert "start_hub.pyw" in names and "stop-hub.bat" in names, "hub 包缺便捷启停脚本"
        assert "web/index.html" in names, "hub 包缺管理页前端（web/index.html）"
        assert "requirements.txt" in names, "hub 包缺 requirements.txt（已随 hub/ 走）"
        assert not any(n.startswith("data/") for n in names), "运行库/密钥绝不入包"
        print("    管理端全量: server+app/+web+docs+pyw/bat+requirements ✓")
    # junk 过滤豁免包结构件（app/__init__.py、app/__main__.py、zipapp 根 __main__.py）
    junk = [n for n in names
            if os.path.basename(n).startswith("_") and "bootstrap" not in n
            and not (n.startswith("app/") or n == "__main__.py"
                     or n.endswith("/__init__.py")
                     or n.startswith("users/_"))]  # D-v4-4：内置用户模板结构件
    assert not junk, f"垃圾混入: {junk}"
    z.close()
print("SPLIT PACKAGE: COMPLETE")
