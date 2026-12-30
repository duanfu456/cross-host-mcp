# Proposal: cross-host-mcp（跨主机 MCP 远程受控执行平台）

> v3.1 (2026-12-28) Supersedes v3 —— 新增：角色模板+覆盖项权限模型（D-v3-7，role_templates 表+4 内置模板）、来源 IP 白名单（访问控制三要素：账号+口令+IP）、管理页 P2/P3/P3b 改版（Ardot 原型已出）

## Why

用户在 B 电脑（Windows 公司管控机）使用 WorkBuddy（腾讯 AI 工作台），需要远程操作多台常开机器上的文件与命令。v2 采用"自研权限壳 + 社区开源 ssh-winrm-mcp 执行核"的混合架构，v3 因执行核选型不成立而改版：

1. **执行核成熟度不达标（v2 选型撤回）**：指定采用的 ssh-winrm-mcp 经用户复核为 ★2 + 仓库 404（撤回依据），不可作为安全敏感链路的执行基座；SSH 类最佳替代 classfang 也仅 ★1.2k，且只覆盖 SSH、无 WinRM 通道——没有任何社区组件能同时满足"SSH + WinRM 双通道 + 持久作业 + 可审计"的成熟度要求。
2. **HTTP agent 统一跨平台**：与其在 hub 机上适配两种异构协议（SSH/WinRM，凭据形态、编码、host key 各一套坑），不如把执行点下沉到目标机：每台目标机装一个**纯标准库 HTTP agent**（零 pip 依赖、拷过去就能跑），壳与所有 agent 之间用**同一种协议（HTTP + Bearer token）**通信。跨平台统一后，壳的转发逻辑只有一条路径，Windows/Linux 差异被 agent 内部消化。
3. **v2 安全体系全量平移**：用户名密码鉴权（bcrypt + 失败锁定 + 每条消息重验）、每账户权限集、高危指令拦截器、全字段审计、管理页——五项 v2 已定稿的安全能力在新架构中一个不少，且拦截与审计覆盖范围不变。

v3 架构一句话：**自研"权限壳"（hub 机，FastAPI/uvicorn）负责鉴权、权限、拦截、审计、管理页与工具面；自研"目标机 agent"（纯标准库）负责注册、心跳、能力探测、复核与实际执行；壳被动派活，agent 复核后执行，纵深防御。** Windows 目标机先发（P0），Linux 通道 P2 预留接口不实现。

没有权限管理、没有拦截层的远程命令执行等价于"把 hub 机和所有目标机的 shell 交给 B 机"——在公司内网环境下不可接受。审计与拦截是可追溯、可防呆的底线要求；agent 侧复核是壳被绕过/误配时的最后一道闸。

## What Changes

1. **撤回执行核接入**：不再依赖 ssh-winrm-mcp（或任何第三方执行组件），无 uvx、无 8767 执行核端口、无 inventory profile——v2 的"本地代理转发"与"执行核部署"两组条目整体删除。
2. **改造壳层**：壳监听 `0.0.0.0:8765`，仍为对外唯一 MCP 入口（SSE 传输），HTTP Basic 用户名密码鉴权（每条 JSON-RPC 消息重验）不变；壳新增 **agent 注册与调度模块**（agent 注册表、token 签发、能力路由、REST 客户端）；解释器参数化——`proc_exec` 新增 `tool` 参数（pwsh|cmd|python|bash|git|node），PowerShell 为 Windows 一等解释器。
3. **新增 target-agent 能力（v3 核心）**：每台 Windows 目标机部署轻量 Python agent（Python 标准库 `http.server.ThreadingHTTPServer` + `subprocess`，`pathlib` 跨平台就绪，零 pip 依赖）；启动时向壳注册（主机名/OS/能力清单：`shutil.which` 探测 python/git/node/pwsh/cmd 等 + 注册 token）；壳被动派活 HTTP+token，agent 侧白名单复核（命令黑白名单 + 路径边界二次检查）后执行；agent 常驻 = 手动启动 + 可选 schtasks（管控机约束延续，不碰注册表 Run/启动文件夹）。
4. **新增作业模式（agent 侧落盘）**：`proc_start` 不阻塞，作业输出落 agent 侧 `jobs/<job_id>.log`，壳按偏移增量拉取；作业总超时默认 120 分钟可配，超时 kill 并落审计；每账户并发作业上限默认 3。
5. **改造工具面（6+1）**：六工具 fs_list / file_read / file_write / proc_exec（同步 ≤120s）/ proc_start / proc_status（status|log 增量|result|cancel）语义保留、映射目标从执行核改为 agent；新增第 7 个工具 **`hosts`**（列出已注册目标机与各自能力清单，供 B 机选择 host 与解释器）。
6. **改造数据库**：三表（accounts/audit_log/interceptor_rules）保留，新增 **agents 注册表**（主机名/token/能力清单/心跳时间/在线状态）。
7. **安全体系从 v2 平移（零削弱）**：每账户权限集 permissions_json 六维不变；高危拦截器 CRITICAL/HIGH 两级不变、管理页维护即时生效不变、deny 优先不变；审计四态 ok/denied/blocked/error 不变、IP+账户双维查询不变；新增 agent 本地执行日志回传入审计（执行明细双向留痕）。
8. **通道安全新增纵深**：壳→agent 每请求 Bearer token（注册时壳签发）；agent 对壳白名单复核；agent 仅监听目标机指定端口（默认 9701，可按部署定），防火墙仅 hub 机可达；agent 对外不开其他端口。
9. **改造管理页**：五个页面（登录页 / 账户管理页 / 权限矩阵编辑页 / 拦截规则页 / 审计查询页），仍仅绑 `127.0.0.1:8766`；新增 agents 在线状态展示。线框图见 design §9。
10. **Linux 通道 P2 预留**：HTTP agent 直接复用（推荐）或 SSH 通道（paramiko）二选一，接口预留不实现，不进本批交付。

## Capabilities

| Capability | 说明 |
|---|---|
| `account-permission-management` | Web 管理页（5 页）+ 账户 CRUD/解锁 + 每账户权限集（六工具开关/主机白名单/路径白黑名单/命令白黑名单/ro-rw/high_level_action）+ HTTP Basic 鉴权 + 失败锁定（v2 平移 + hosts 工具纳管） |
| `dangerous-command-interceptor` | 壳内高危指令拦截层：CRITICAL/HIGH 两级正则黑名单、deny 优先、按账户配置 HIGH 行为、命中落 blocked 审计、管理页即时生效（v2 平移，补 PowerShell/pwsh 场景） |
| `remote-tool-execution` | B 机 WorkBuddy 经壳（SSE+Basic）接入 6+1 工具；壳按 agents 注册表做**能力路由**派活到目标机 agent；解释器参数化（tool 参数）；作业模式（job_id/增量日志/超时/并发上限） |
| `target-agent` | **v3 新增**：目标机轻量 HTTP agent——注册/心跳/能力探测（shutil.which）/token 校验/白名单复核/subprocess 执行/jobs 落盘/断线标记/本地执行日志回传 |
| `audit-logging` | 每次调用的全字段审计（账户/IP/工具/命令行/目标主机/job_id/四态结果）+ 管理页 IP+账户双维度查询 + agent 本地执行日志回传入审计（v2 平移 + 回传增强） |

## Impact

- **新增目录**：hub 机项目目录 `mcp-gateway/`（壳：server/web/db/agent-scheduler 模块）；**每台目标机**一个 agent 目录（建议 `mcp-agent/`，仅 `agent.py` + `config.json` 两个文件 + 运行期生成 `jobs/` 与 `logs/`）。
- **依赖**：hub 机 Python 3.10+，壳依赖 fastapi/uvicorn/bcrypt（pip）；**agent 零 pip 依赖**（纯标准库：http.server / subprocess / pathlib / shutil / threading / json / hashlib），但目标机需预装 Python 3.8+ 解释器来跑 agent 本体。
- **网络**：壳监听 `0.0.0.0:8765`（唯一对外 MCP 入口）、管理页 `127.0.0.1:8766`；agent 监听目标机 `0.0.0.0:9701`（默认，可按部署改），防火墙规则**仅允许 hub 机 IP 访问 9701**；壳向 agent 发起 HTTP 出站（壳→agent 单向，agent 不回连壳的任何监听口以外的端口——agent 主动调用壳的 8765 端点完成注册/心跳）。
- **数据变更**：SQLite 数据文件（accounts 表、audit_log 表、interceptor_rules 表、**新增 agents 表**）；v2 规格未部署，无存量数据迁移。
- **外部依赖**：目标机前提——Windows 目标机预装 Python 3.8+ 且 hub 机可达其 9701 端口（放行防火墙）；不再依赖 WinRM/PS Remoting/sshd。
- **破坏性变更**：对 v2 设计的破坏性替换——执行核链路（8767/uvx/inventory profile）整体移除，`host` 参数语义从 profile 名改为 agents 注册表主机名；v2 未部署，无存量用户受影响。
- **安全影响面**：**攻击面从 1 台 hub 机扩展到 N 台目标机**（每台 agent 都是"可被远程执行命令"的入口）——依赖五层缓解：Basic 鉴权 → 账户权限白名单 → 高危拦截 → agent 侧复核（token + 命令/路径二次校验）→ 审计（壳+agent 双侧留痕）；agent 端口防火墙仅 hub 可达，凭据（agent token）仅存壳侧与该 agent 本机配置。

## Non-Goals

- **不做 TLS**：默认全链路 HTTP 明文（内网直连场景），壳↔agent 链路的 HTTPS 留 Open Question 由用户拍板。
- **不做公网暴露 / 内网穿透**：不提供 frp、ngrok、Cloudflare Tunnel 等任何穿透方案。
- **不做跨机批量编排**：一次调用只到达一台目标机；不提供"对 N 台主机同时执行同一命令"的编排能力。
- **不做单请求内多命令并行**：单次 proc_exec 顺序执行一条命令；进程内并行（`&`、`Start-Job`）由命令自身语义决定，壳不感知不管理。
- **不做 agent 自动升级**：agent 版本更新靠人工拷贝替换，壳不下发、不校验、不重启 agent。
- **不修改 WorkBuddy 本体**：只追加用户级 `~/.workbuddy/mcp.json` 条目。
- **不做 OAuth 动态授权**：鉴权只用 HTTP Basic 用户名密码。
- **不做图形界面远程操作**：不提供截屏、鼠标键盘控制等 GUI 级远程桌面能力。
- **不做管理页面公网访问**：管理页永远只绑 `127.0.0.1`。
- **不做 Windows 服务安装**：不写注册表 Run、不进启动文件夹（管控机已验证拦截），常驻为手动启动 + 可选计划任务（需用户自测）。
- **不做口令过期轮换**：只提供手动禁用/解锁；不做密码到期自动失效。
- **不做 Linux 通道（本批）**：P2 预留接口，HTTP agent 复用或 paramiko 二选一，选型留 P2 期决策。
