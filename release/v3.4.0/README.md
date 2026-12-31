# cross-host-mcp v3.4.0 发布包（2026-12-31）

> 三个交付包 + SHA256 校验值。分发给对应机器的对应人。

## 包清单与去向

| 包 | 内容 | 给谁 | 放到哪台机器 |
|---|---|---|---|
| `cross-host-mcp-hub-v3.4.0-20261231.zip` | 管理端全量：server 入口 + app/ 后端包 + web 管理页 + spec 文档 + 启停脚本（32 文件） | hub 机管理员 | hub 机（A 机/你的机器） |
| `agent-win-v3.4.0-20261231.zip` | agent Windows 轻量包：agent.exe + agent.pyz + app/ + config 模板 + start-agent.bat（17 文件） | Windows 目标机主人 | 每台 Windows 目标机 |
| `agent-linux-v3.4.0-20261231.zip` | agent Linux 轻量包：源码 + config 模板 + 部署说明（15 文件） | Linux 目标机主人 | 每台 Linux 目标机 |

## SHA256 校验（分发前核对，防传输损坏/调包）

```
cross-host-mcp-hub-v3.4.0-20261231.zip  fcfebb023f469a2ad20e0bddca057e15e658a5d9a0bfcae9b0dec18f3a152cf7
agent-win-v3.4.0-20261231.zip           e8b5c387f2bd4806d9969a57990b92ffb9149b578e30890a781ebf6ed2f9cea9
agent-linux-v3.4.0-20261231.zip         b41ab6516458323e2b6017f89adf0190017d45a49c939eb2df088f5e87280bbe
```

> 重打说明：2026-12-31 由最新代码（D-v4-4 用户模板体系 + hub 首启自愈补丁
> + 接入弹窗/双校验接线修复 + 接入单值口径 + 管理页六项优化 + 用户组短名
> 口径）生成；hub 包 32 文件；agent 包含 users/ 4 内置用户模板。
> 接入组名写短名即可（模板 ops.json → 填 ops，带后缀也识别）；接入凭据
> 即模板 k（固定 k 组同一值过两道校验；随机组填 add-manager 打印值）。
> **首启自愈补丁**：hub/app/db.py 在连接前自动创建 db_path 父目录——发布包按安全
> 口径不含 data/，此前首启会因父目录缺失报 `sqlite3.OperationalError: unable to
> open database file`，现已修复（解压后直接 `python server.py` 即可）。

核对命令（Windows PowerShell）：
`Get-FileHash <zip文件> -Algorithm SHA256`

## 三步接入（详细见各包内 README）

1. **hub 机**：解压 hub 包 → `cd hub` → `pip install -r requirements.txt` → `python server.py`
   （首启 admin/Admin@123，登录后立即改密——未改密前管理端点 423 锁定）
2. **目标机**：解压 agent 包 → 双击 `start-agent.bat`（或 `python agent.py`）→
   `python agent.py add-manager <名称> --role full` 生成纳管方凭据（打印一次立即保存）
3. **收养**：hub 管理页「接入已有 agent」填 agent 地址 + 纳管方名 + 凭据 + hostname

## 安全提醒

- 包内**不含**任何运行库/密钥/口令（`data/`、`logs/`、`hub_secret.key` 均已排除）——
  首次启动自动生成，密钥不出本机
- 首启默认口令是公开知识，**部署后第一件事就是改密**
- agent 凭据仅打印一次，agent.db 只存哈希；rotate 后用 `POST /api/agents/credential` 更新壳侧

## 源码与文档

- 源码仓库：https://github.com/duanfu456/cross-host-mcp （20 commits 全历史）
- 规格与设计：仓库内 `docs/spec/`（15 项：proposal/design/tasks/11 份能力规格/安全评审）
- agent CLI 手册：仓库内 `docs/CLI-manual.md`
- 本地源码：`../mcp-gateway/`（与包内容一一对应）
- **接入口径速览**：组名 = users/ 模板短名（ops.json → `ops`）；接入凭据 = 模板 k
  （固定 k 组）或 add-manager 打印值（随机组）；rotate 凭据按「主机+组」同步
