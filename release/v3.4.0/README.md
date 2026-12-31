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
cross-host-mcp-hub-v3.4.0-20261231.zip  ed7b544b2895a59e819066034f8030a2082bb425fbf6df681f91b8c3458d39af
agent-win-v3.4.0-20261231.zip           5b30cfd9f3d443b91fc60fcb388ce04b1b59b3e4199bd3ab556fa24aa8e9e756
agent-linux-v3.4.0-20261231.zip         535a2cb6006b68f51c8e38aa226f19cb1484904da82eb122d6201d5575cd8fa7
```

> 重打说明：2026-12-31 由最新代码（git e25314e，D-v4-4 用户模板体系）生成；
> hub 包 32 文件；agent 包含 users/ 4 内置用户模板（hub 接入按「文件名+k」对应）。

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

- 源码仓库：https://github.com/duanfu456/cross-host-mcp （14 commits 全历史）
- 规格与设计：仓库内 `docs/spec/`（15 项：proposal/design/tasks/11 份能力规格/安全评审）
- 本地源码：`../mcp-gateway/`（与包内容一一对应，git 654df95）
