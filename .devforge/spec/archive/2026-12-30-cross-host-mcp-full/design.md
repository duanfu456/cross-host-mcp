# Design: cross-host-mcp（跨主机 MCP 远程受控执行平台）

> v3.1 (2026-12-28) Supersedes v3 —— 新增：角色模板+覆盖项权限模型（D-v3-7，role_templates 表+4 内置模板）、来源 IP 白名单（访问控制三要素：账号+口令+IP）、管理页 P2/P3/P3b 改版（Ardot 原型已出）

## Context

### 现状（已查证事实）

- **v2 设计已定稿但未部署**：自研权限壳（Python 3.10+ / FastAPI / SQLite WAL，8765/8766 双端口，HTTP Basic + bcrypt，四类工具）+ 社区执行核 ssh-winrm-mcp 的混合架构。v3 保留壳的全部安全设计，**撤回执行核选型**。
- **执行核撤回依据（用户确认可信）**：ssh-winrm-mcp 为 ★2 + 仓库 404，成熟度不可作为安全链路基座；SSH 类最佳社区替代 classfang 为 ★1.2k，仅覆盖 SSH、无 WinRM——"SSH+WinRM 双通道"在开源市场没有同时达标的现成组件。
- **B 机**：Windows 公司管控机，运行 WorkBuddy。`~/.workbuddy/mcp.json` 社区实测支持远程 SSE 型条目（`"type":"sse"+"url"`）；自定义 header 支持性为推断，需实测（v2 遗留验证项，v3 备路径覆盖）。
- **管控环境约束**：HKCU Run 注册表写入被拒、启动文件夹拦可执行项、schtasks 需自测——部署不得依赖注册表/启动文件夹（v2 已验证，v3 延续，且适用于壳与 agent 两端）。
- **网络**：hub 机、B 机、目标机同一内网，直连即可，无穿透需求。
- **目标机现状**：Windows 目标机（P0 首发对象）可登录、可装 Python；无既有 agent 体系，属绿地。

### v3 需求变更（用户已拍板）

1. 执行核路线撤回，改为**自研壳 + 自研目标机 HTTP agent**，全 HTTP 通信。
2. Windows 目标机先发（P0）；Linux 通道 P2 预留接口不实现。
3. agent 纯标准库零 pip 依赖；注册制（主机名/OS/能力清单）+ 心跳 + 侧复核，纵深防御。
4. 工具面 6+1：新增 `hosts` 工具；`proc_exec` 新增 `tool` 参数（解释器参数化），PowerShell 为 Windows 一等解释器。
5. 作业模式落 agent 侧（`jobs/<job_id>.log`），壳增量拉取；总超时默认 120 分钟；每账户并发作业上限默认 3。
6. v2 安全体系（Basic+bcrypt+锁定/权限集/拦截器/审计/管理页）全量平移零削弱。

### 拓扑与数据流

**术语**：hub 机 = 壳所在机器（不绑死 A/B）；目标机 = 装了 agent 的受控机器；壳 = 自研权限壳（MCP 端点 + 管理页 + agent 调度）。

**新拓扑：壳 ↔ 多 agent 星型**

```
┌───────────── B 机（Windows 管控机）─────────────┐
│  WorkBuddy                                       │
│  mcp.json: {"type":"sse","url":                  │
│    "http://<hubIP>:8765/sse?auth=base64(u:p)"}   │
└──────────────────────┬───────────────────────────┘
            内网 TCP 8765（唯一对外 MCP 入站）
┌───────────── hub 机（= A 机）──────────▼────────┐
│                                                  │
│  ┌────────────── 权限壳（自研）───────────┐      │
│  │ :8765  MCP SSE 端点 ◄─①Basic 鉴权       │      │
│  │           ▼                             │      │
│  │  ②账户权限校验（工具/主机/路径/命令/rw）│      │
│  │           ▼                             │      │
│  │  ③危险指令拦截器（CRITICAL/HIGH）       │      │
│  │           ▼                             │      │
│  │  ④能力路由：查 agents 表选目标机        │      │
│  │     + 校验 tool 解释器在该机能力清单内   │      │
│  │           │     ⑤审计写入（每步落库）    │      │
│  │  :127.0.0.1:8766 管理页（5 页）◄─⑥账户/  │      │
│  │     权限矩阵/拦截规则/审计查询/agent 状态 │      │
│  │           ▼                             │      │
│  │  ⑦REST 客户端：HTTP + Bearer token       │      │
│  │     → 各 agent 的 /exec /job/* /fs/*     │      │
│  │  :8765 同时接 agent 的 /register /heartbeat│    │
│  └───────────┼─────────────────────────────┘      │
│              │ 出站 HTTP（每请求 Bearer token）     │
└──────────────┼──────────────────────────────────────┘
               ▼ 内网 TCP 9701（防火墙仅 hub 机可达）
   ┌── Windows 目标机 1 ──┐   ┌── Windows 目标机 2 ──┐
   │ mcp-agent/           │   │ mcp-agent/           │
   │  agent.py（纯标准库）│   │  …同左               │
   │  config.json(hub+tok)│   │                      │
   │  :9701 ThreadingHTTP │   │                      │
   │  ②复核：token+命令/  │   │                      │
   │    路径边界二次校验   │   │                      │
   │  subprocess 执行      │   │                      │
   │  jobs/<job_id>.log    │   │                      │
   │  本地执行日志→回传壳  │   │                      │
   └──────────────────────┘   └──────────────────────┘
   （Linux 目标机：P2 预留，同 agent 或 SSH 通道，本批不实现）
```

**一次远程调用的数据流（v3）**：

```
WorkBuddy(B) ─ tools/call ─► SSE 端点 ─► ①Basic 鉴权（每次 JSON-RPC 均验）
   ▲                                  │失败→401/AUTH_FAILED+审计 denied(connect)
   │                                  ▼通过
   │                       ②账户权限校验（工具开关→主机→tool 解释器→路径/命令→读写等级）
   │                                  │不通过→PERMISSION_DENIED+审计 denied
   │                                  ▼通过
   │                       ③拦截器（CRITICAL/HIGH 正则，deny 优先）
   │                                  │命中→COMMAND_BLOCKED+审计 blocked
   │                                  ▼放行
   │                       ④能力路由（agents 表：主机存在？在线？tool 在能力清单？）
   │                                  │不满足→EXEC_ERROR(agent offline / unsupported tool)
   │                                  ▼通过
   │                       ⑤HTTP + Bearer token → agent :9701
   │                                  ▼
   │                  ⑥agent 复核（token 有效？命令黑白名单？路径边界？）
   │                                  │复核不过→agent 拒绝执行，壳落审计 denied
   │                                  ▼复核通过
   │                  subprocess 执行（同步≤120s / 作业落 jobs/<job_id>.log）
   │                                  ▼
   └──────── 结果 ◄──── 壳归一出参 ◄── 执行结果 / 增量日志 / 退出码
                                      │
                                      ▼
                            ⑦审计终态写入（ok/denied/blocked/error）
                            + agent 本地执行明细日志回传入审计
```

**agent 生命周期数据流**：

```
agent 启动 ─► POST /register（主机名/OS/能力清单/注册 token）─► 壳验证注册 token
             ─► 壳签发 agent token（agents 表）─► agent 存 config.json
agent 常驻 ─► 心跳（默认每 30s）─► 壳更新 agents 表 last_heartbeat
壳侧     ─► 心跳超时（默认 3 个周期）→ 标记 offline（管理页可见）
agent 掉线恢复 ─► 重注册（同主机名）→ 壳重签 token → 旧 token 失效
```

## Goals / Non-Goals

**Goals**

1. B 机 WorkBuddy 通过唯一入口（壳，SSE + Basic 认证）调用 6+1 工具，实际执行到达多台 Windows 目标机上的 agent（Linux 通道 P2）。
2. 每账户独立权限集，服务端每次调用强制校验，默认全拒绝。
3. 高危指令（CRITICAL 级）一律拦截，HIGH 级按账户策略拦截或放行，拦截有据可查；agent 侧二次复核形成纵深。
4. 审计覆盖账户/来源 IP/工具/命令行/目标主机/job_id/四态结果，agent 本地执行日志回传留痕，管理页 IP+账户双维度查询。
5. agent 零 pip 依赖、拷贝即用；注册-心跳-离线标记生命周期完整可观测。
6. 部署全程不依赖被管控机拦截的机制；防火墙仅放行 8765（hub）与 9701（agent，限 hub 源 IP）。

**Non-Goals**

见 proposal.md Non-Goals 一节（不做 TLS、不做穿透、不做跨机批量编排、不做单请求内多命令并行、不做 agent 自动升级、不改 WorkBuddy、不做 OAuth、不做 GUI 远程、管理页不对外、不做 Windows 服务、不做口令轮换、Linux 通道本批不做）。

## Decisions

### D1（v2 保留，平移）鉴权方案：用户名密码（HTTP Basic + bcrypt）取代 token

**决策内容**：壳的 MCP 端点用 HTTP Basic 风格鉴权（`Authorization: Basic base64(username:password)`，同时接受 URL query 等价形式），SSE 连接与**每次 JSON-RPC 消息**均重新校验。accounts 表存 bcrypt 口令哈希。连续失败 N=5 次锁 M=60 分钟。

**理由**：
- 用户明确要求"用户名密码鉴权"，多账户模型天然映射"每账户权限集"需求，审计按账户名归因可读。
- Basic 是 HTTP 原生机制，SSE 客户端零集成成本；每消息重验使禁用/锁定**即时生效**。
- bcrypt 自带盐与可调代价因子，失败锁定防在线暴力破解。

**为什么不用另一种**：
- *token 鉴权（v1 形态）*：被用户需求直接否决；无人类可读身份，权限配置辨识度差。
- *JWT / 表单会话*：见 D4。
- *摘要认证（Digest）*：要求服务端能算出 HA1，与 bcrypt 存储不兼容，安全性建立在弱前提上。

### D4（v2 保留，平移）鉴权机制细节：Basic + bcrypt + 失败锁定，而非 JWT / 表单会话

**决策内容**：Basic 凭据每次随请求/消息携带；服务端 bcrypt 校验（cost=10）；失败计数与锁定时间存 accounts 表（`failed_attempts`、`locked_until`），跨重启有效。

**理由**：
- SSE 长连接上多次 JSON-RPC——只在连接时验一次会让"禁用/锁定"对已建连接失效，违背即时生效原则；Basic 无状态，每消息重验成本为本地 bcrypt 比对（约 100ms 级；若实测成瓶颈可降为"连接时 bcrypt + 每消息查启用/锁定状态"的折中）。
- 失败锁定落库而非内存，服务重启不清零，防"重启清计数"绕过。

**为什么不用另一种**：
- *JWT*：签发/刷新/吊销三套机制，MCP SSE 客户端对 refresh 流程支持参差；吊销要么黑名单（回到有状态）要么等过期（违背即时生效）。
- *表单登录 + session cookie（MCP 端）*：协议客户端不走表单流程，无法注入 cookie；session cookie 仅用于管理页（127.0.0.1 本地）。
- *API key per account*：与"用户名密码"需求形不符。

### D-v3-1（v3 新）执行通道：自研 HTTP agent 替代 SSH/WinRM/第三方执行核

**决策内容**：抛弃 SSH/WinRM 双协议与第三方执行核（ssh-winrm-mcp），改为自研壳 + 自研目标机 HTTP agent：agent 以纯标准库 `http.server` 提供 REST 端点，壳经 HTTP + Bearer token 派活，跨平台用同一协议。

**理由**：
- **执行核撤回是硬前提**：ssh-winrm-mcp ★2 + 仓库 404，成熟度不达标（用户复核确认撤回）——安全敏感链路不能压在疑似弃坑的单人项目上。
- **无替代组件**：SSH 类最佳 classfang ★1.2k，但只有 SSH 通道、无 WinRM——Windows 目标机（本次 P0 对象）覆盖不了；组合两个不同项目又回到双协议复杂度，不如一个自研。
- **协议统一收益**：壳的转发、错误归一、超时、重试只写一条 HTTP 路径；SSH 的 host key/通道复用坑与 WinRM 的编码/NTLM 坑全部消失，Windows 差异被 agent 的 subprocess 调用形态（见 D-v3-3）消化。
- **纵深防御需要 agent 这个落点**：v2 架构下目标机零安装，壳是唯一检查点；v3 的 agent 天然承接"复核"职责（token + 命令/路径二次校验），壳被绕过或误配时仍有最后一道闸。

**为什么不用另一种**：
- *继续 SSH/WinRM 双协议自研*：等于自研两套客户端（paramiko + WinRM 库），凭据形态、编码、host key、断线语义各一套，工作量与出错面均数倍于单协议 HTTP；且 Windows 目标机需开 PS Remoting（5985/5986）暴露面更大。
- *回到 ssh-winrm-mcp 并帮其修复*：用户明令禁止修改第三方本体（v2 Non-Goal 延续）；★2+404 也无"上游修复"可言。
- *Ansible/其他编排框架*：引入重量级依赖与控制机概念，运维成本与个人工具定位不符，且审计/权限粒度不可控。

**代价**：自研 agent 的开发与维护成本（本规格测算：agent 单文件数百行，协议面 7 个端点，见 Interfaces 3）；目标机需要装 Python（比"零安装"的 v2 多一步部署前提）。

### D-v3-2（v3 新）agent 形态：纯标准库零依赖，而非 FastAPI agent

**决策内容**：agent 用 Python 标准库 `http.server.ThreadingHTTPServer` + `subprocess` 实现，每请求一线程；`pathlib`/`shutil` 跨平台就绪；**零 pip 依赖**，整个 agent = `agent.py` + `config.json`，拷贝到目标机即可运行。

**理由**：
- **部署即拷贝**：公司管控机上 pip 源可达性不可假设（v2 R4 的教训移到 agent 侧就是不可接受），零依赖使"装一台新目标机"的成本 = 拷两个文件 + 一条命令。
- **ThreadingHTTPServer 够用**：agent 并发场景是"壳一次派一个活 + 心跳"，`threading` + `subprocess timeout` 已满足；无路由/中间件/序列化复杂度需要框架。
- **与壳分层**：复杂度（async、鉴权、DB、UI）集中在壳，agent 保持 dumb-and-simple——代码越简单越难藏后门，审计越容易。

**为什么不用另一种**：
- *FastAPI/uvicorn agent*：目标机要建 venv + pip install 一串依赖（fastapi/pydantic/uvicorn 及其编译依赖），管控机环境安装失败即阻断；框架带来的类型校验/自动文档对 7 个端点收益不成比例。
- *Flask agent*：仍是 pip 依赖（flask/werkzeug），且同步 WSGI 模型对长作业拉日志并无优势。
- *Windows 原生服务（Windows Service / WMI 监听）*：触碰管控机红线（服务注册被拦），且开发语言/调试链复杂度飙升。

**代价**：无请求体 schema 自动校验（壳侧已校验过一次，agent 复核聚焦安全边界而非格式）；http.server 的健壮性弱于生产级服务器——以"仅 hub 可达 + 短请求 + 超时兜底"限定其暴露面。

### D-v3-3（v3 新）解释器参数化：proc_exec 单工具 + tool 参数，而非每解释器一个工具

**决策内容**：`proc_exec` / `proc_start` 新增 `tool` 参数（`pwsh` | `cmd` | `python` | `bash` | `git` | `node`），壳按目标机能力清单校验该解释器存在后，把 command 以对应解释器的执行形态下发给 agent（PowerShell 一等：`powershell.exe -Command` / `pwsh -File|-Command`；python：`python -c`；cmd：直接 shell）；不指定时 Windows 默认 `pwsh`（无 pwsh 则 `cmd`）。

**理由**：
- **工具面稳定**：6+1 固定工具 = 权限矩阵固定 7 行、B 机工具选择体验稳定；若每解释器一个工具（proc_powershell/proc_cmd/proc_python/…），权限矩阵与 tools/list 会随解释器清单膨胀，审计枚举发散。
- **能力路由闭环**：`hosts` 工具暴露每台目标机的 `shutil.which` 探测结果，B 机先查 hosts 再选 tool，"该机有没有 node"由 agent 实测回答而非壳猜测。
- **拦截器单点覆盖**：无论哪种解释器，命令文本都过同一个拦截器（PowerShell 形态同样过 `Remove-Item -Recurse` 等规则），不因解释器分叉出现拦截盲区。

**为什么不用另一种**：
- *每解释器一个 MCP 工具*：工具数 × 解释器数组合爆炸；账户"能不能用 python"与"能不能执行"在权限模型里被迫拆成两套开关，配置复杂度转嫁给管理员。
- *自由字符串解释器（tool 任意传）*：等于把命令注入面扩大到解释器名本身（`tool: "cmd /c del …"`）；枚举白名单 + 能力清单校验收敛此面。

**代价**：命令的跨解释器转义由壳负责（PowerShell 引号转义、cmd 的 `%VAR%` 等），转义规则按解释器各写一小段；多解释器命令（一条里混 pwsh+python）不支持（Non-Goal：单请求内多命令并行/混编不涉及）。

### D-v3-4（v3 新）作业状态归属：存 agent 侧 jobs/ 目录，壳增量拉取

**决策内容**：`proc_start` 返回 job_id 后，作业的 stdout/stderr/退出码/超时状态全部落 **agent 侧** `jobs/<job_id>.log` 与内存作业表；壳不持久化作业状态，`proc_status` 时实时向 agent 查询，日志按壳持有的偏移量增量拉取（agent 返回 `offset` 起的新增内容与新偏移）；作业总超时（默认 120 分钟，可配）由 agent 侧计时器执行，超时 kill 进程并标记状态，壳拉到终态后落审计。

**理由**：
- **壳无状态化**：壳重启不丢作业、不产生"壳认为在跑/agent 已结束"的脑裂；作业事实只在执行点存在一份。
- **大输出不冲壳内存**：长作业（构建/日志跟踪）输出可能数十 MB，agent 落盘 + 增量拉取使壳内存占用与"本次拉取量"成正比而非与"作业总输出"成正比。
- **崩溃一致性**：agent 重启后 jobs/ 文件仍在磁盘，`proc_status` 能报出终态（或标记 lost），审计可补记。

**为什么不用另一种**：
- *作业状态存壳侧（壳轮询 agent 后写自己的 DB）*：壳与 agent 双写必然出现不一致窗口；壳重启丢状态违背"作业跨壳重启存活"；壳内存持有大输出违背个人工具的轻量定位。
- *作业状态存壳侧 SQLite*：多一个表与同步逻辑，换来的只有"壳侧历史作业列表"——该需求由审计表（含 job_id）覆盖，不必双份。

**代价**：agent 端口不可达时作业状态暂时不可查（下次心跳恢复后可查）；`proc_status` 每次都是一次跨机 HTTP（可接受：轮询频率低）。

### D-v3-5（v3 新）安全纵深：agent 侧复核，而非仅壳单点校验

**决策内容**：agent 收到执行请求后**独立复核**：① Bearer token 与本机 config.json 中登记的 token 一致；② 命令不命中本机命令黑名单；③ 文件路径不越出本机路径边界配置。复核不过即拒绝并回传原因，壳落 `denied` 审计（来源标 `agent-recheck`）。

**理由**：
- **纵深防御**：壳校验的是"账户意图"，agent 复核的是"本机边界"——两套规则、两个进程、两台机器，任一层被绕过（壳误配、壳漏洞、内网直连 agent 的误操作）另一层仍在。
- **agent 是本机主人**：哪些路径绝不能碰（如 `C:\Windows`、目标机自身配置目录）只有目标机视角知道；把本机红线写进 agent 配置比全部堆在壳侧权限集里更贴合部署事实。
- **满足用户明确拍板**："壳被动派活 HTTP+token，agent 复核后执行"是 v3 定案原文。

**为什么不用另一种**：
- *仅壳单点校验*：单点失守即全线失守；v2 架构下无 agent 不得已单点，v3 既然有 agent 落点，复核成本极低（两个列表比对）而收益是体系性的。
- *agent 复核替代壳校验*：倒置——壳校验承载账户级细粒度权限（六维权限集），agent 只做粗粒度边界；把全部逻辑塞 agent 会使每台目标机都要同步全部账户权限，配置爆炸且审计割裂。

**代价**：agent 配置多一份命令黑名单与路径边界（与壳侧拦截器可能重复定义）——文档约定"agent 黑名单只放本机绝对红线，细粒度规则归壳"；极端情况壳放行但 agent 拒绝，用户会看到 denied 且 rule_hit 标注 agent-recheck，语义清晰。

### D-v3-6（v3 新）壳技术栈：FastAPI + uvicorn（async），而非 Flask 多线程

**决策内容**：壳用 Python 3.10+ 的 FastAPI + uvicorn（asyncio）实现 MCP SSE 端点、管理页 API 与 agent 调度客户端；壳→agent 的出站 HTTP 用 `httpx.AsyncClient`。

**理由**：
- **SSE 长连接是 async 的主场**：多账户长连接挂起 + 每消息鉴权，线程模型下每连接一线程在连接数增长时浪费；async 单事件循环挂起数百连接无压力。
- **并发扇出**：一次管理页操作（如审计查询）与多路 agent 调用并存，uvicorn 天然并发处理；壳→多 agent 的并行派活（不同账户各自调用不同目标机）用 asyncio.gather 直观实现。
- **v1 骨架延续**：v2 已定 FastAPI/uvicorn/SQLite WAL 骨架，v3 只增不改，保留决策减少返工。

**为什么不用另一种**：
- *Flask + 多线程*：SSE 需要额外的线程管理与响应流 hack；每连接一线程在长连接场景下资源模型差；无原生 async 出站客户端，agent 调度要另引入线程池。
- *纯标准库壳（与 agent 同栈）*：壳的复杂度（SSE、bcrypt、SQLite、管理页 5 页、审计）远超 agent，标准库裸写成本失控；壳所在 hub 机 pip 可控（v2 已验证），依赖负担可接受。

**代价**：壳有 pip 依赖（fastapi/uvicorn/httpx/bcrypt）——hub 机一次性 `pip install`，v2 已论证管控机可行（hub 机非管控机的场景由部署探测确认）。

### D6（v1 保留，适配）数据库：SQLite WAL 单库多表

**决策内容**：单 SQLite 文件（`gateway.db`，WAL 模式）承载壳侧全部状态，**v3 为四表**：

```
accounts(
  id, username UNIQUE, password_hash,          -- bcrypt
  enabled, failed_attempts, locked_until,
  created_at, last_used_at,
  permissions_json)                             -- 权限集，见下

audit_log(
  id, ts, account_id, username, client_ip,
  tool_name, command_line,                      -- 截断 2000 字符
  target_host,                                  -- agents 表主机名；壳内事件记 'hub'
  job_id,                                       -- 作业模式可空
  result_status,                                -- ok/denied/blocked/error
  rule_hit,                                     -- denied/blocked 时记命中规则（含 agent-recheck 来源）
  error_message, duration_ms)

interceptor_rules(
  id, pattern, level,                           -- CRITICAL / HIGH
  action,                                       -- deny / allow_override(仅HIGH)
  description, enabled, created_at)

agents(                                         -- v3 新增：目标机注册表
  id, hostname UNIQUE, os,                      -- 注册时上报
  capabilities_json,                            -- shutil.which 探测结果 + 版本
  token_hash,                                   -- 签发的 agent token 哈希（不存明文）
  registered_at, last_heartbeat,
  status)                                       -- online / offline / disabled

role_templates(                                 -- v3.1 新增（D-v3-7）：角色模板
  id, name UNIQUE,                              -- readonly / builder / deployer / admin-cli / 自建名
  description, is_builtin,                      -- 内置 4 模板不可删，可另存副本
  permissions_json)                             -- 模板基线（结构与账户 permissions_json 相同、无 role 字段）
```

`permissions_json` 结构（每账户一份，管理页矩阵直读直写；v3 与 v2 相同）：

```json
{
  "role": "readonly",                           // v3 新增：继承的角色模板名（null=完全自定义）
  "tools": {"fs_list": true, "file_read": true, "file_write": false,
             "proc_exec": false, "proc_start": false, "proc_status": true},
  "allowed_hosts": ["win-build-01"],
  "allowed_ips": ["192.168.1.50", "10.0.8.0/24"],  // v3.1 新增：来源 IP 白名单（单 IP 或 CIDR），空 = 不限
  "allowed_paths": ["D:\\projects"],
  "denied_paths": ["D:\\projects\\secrets"],
  "allowed_commands": ["git", "python"],
  "denied_commands": ["passwd"],
  "read_write_level": "ro",
  "high_level_action": "block"
}
```

### 访问控制三要素：账号 + 口令 + 来源 IP（v3.1 明确）

鉴权顺序与语义（SSE 连接期与每条 JSON-RPC 消息一致）：

1. **IP 前置检查**（先于口令校验，快速失败）：账户配置了 `allowed_ips` 且来源 IP（直连 RemoteAddr，**不信任** X-Forwarded-For）不在白名单（`ipaddress` 标准库解析单 IP/CIDR）→ 直接 `403 IP_DENIED`，**不计入口令失败锁定计数**（防 IP 伪造者锁死合法账户），审计落 `connect` + `denied`（rule_hit="IP 不在白名单"）。
2. **口令校验**：bcrypt 匹配 + enabled + 未锁定；失败计锁定。
3. 二者皆过 → 进入权限校验链。

- `allowed_ips` 为空数组或缺失 = 不限来源（默认，兼容既有账户与只读类角色）。
- 内置模板默认值：readonly/builder/deployer = 不限；**admin-cli 建议部署时配 B 机 IP**（文档标注）。
- 覆盖维度：`allowed_ips` 可作为账户覆盖项（P3 覆盖下拉第九类），也可在角色模板层配置全局生效。
- IPv4 为主（内网场景）；IPv6 仅做字符串精确匹配不做 CIDR 展开。

### D-v3-7（v3 新）权限管理：角色模板 + 继承覆盖，而非逐账户手配七维

**决策内容**：新增第五张表 `role_templates`（内置 4 个预置角色 + 用户自建），账户的 `permissions_json` 增加 `role` 字段引用模板。**有效权限 = 模板基线 + 账户覆盖项**（override 只存差异）。管理页交互随之分层：P2 账户列表行内直接**切换角色下拉**（零配置 即时生效）；P3 权限矩阵页改为「模板基线（只读展示）+ 覆盖项（可编辑）」两段式，仅当用户主动点「脱离模板自定义」时才展开全部七维控件。

```sql
role_templates(
  id, name UNIQUE,                              -- readonly / builder / deployer / admin-cli / 自建
  description, is_builtin,                      -- 内置模板不可删除，可"另存为副本"修改
  permissions_json)                             -- 与账户同结构（无 role 字段）
```

内置预置模板（首启种子）：

| 模板 | 工具 | 主机/路径/命令 | 语义 |
|---|---|---|---|
| **readonly** 只读巡检 | fs_list / file_read / proc_status / hosts | 主机不限；路径不限；命令白名单空(只读工具不受命令白名单约束) | 「看看而已」——最常用，90% 场景选它 |
| **builder** 构建调试 | 七工具全开(除 file_write) | 主机白名单需填；路径白名单需填；命令白=git/python/npm/pwsh | 「能跑构建，不能改文件」 |
| **deployer** 部署运维 | 七工具全开 | 主机白名单需填；路径白名单需填；命令白=git/python/npm/pwsh/curl；HIGH=block | 「能写文件能部署，高危仍拦」 |
| **admin-cli** 完全信任 | 七工具全开 | 主机不限；路径不限；命令白名单不限(仍过 CRITICAL 拦截器)；HIGH=allow | 「自己人」——仅限管理员自用账户 |

**交互流变化**：新建账户 → 选角色模板(下拉 4 个内置 + 自建) → 填主机白名单(模板要求为空时才必填) → 完成。日常调整 90% 情况 = P2 列表里换个下拉值。只有「这个账户要单独加一个路径」这类例外才进 P3,且 P3 顶部明确显示「继承自 readonly 模板,已覆盖 1 项」。

**理由**：
- 用户实测反馈：「权限矩阵多了不好管理」——七维 × 每账户逐项手配在账户数增长后不可维护，角色是权限管理的标准解法（RBAC 的简化形态）。
- 个人工具的账户数量少（2-5 个），但**用途差异高度模式化**（只读的 CI 账户、自用的管理员、偶尔给同事开的临时部署）——预置 4 个模板覆盖 90%+ 场景，剩余用覆盖项表达。
- 模板修改全局生效：把 builder 模板的命令白名单加一个 `dotnet`，所有 builder 账户立即获得——批量调整从「逐账户点开」变成「改一处」。

**为什么不用另一种**：
- *维持逐账户七维手配*：正是用户否决的现状。
- *完整 RBAC（角色+用户组+权限点三层）*：个人工具无组织架构，三层抽象纯增负担；「模板+覆盖」两层刚好。
- *只做模板不给覆盖*：模板稍不合用就要改模板，而改内置模板会波及其他账户——覆盖项是「个体例外」的正确表达。

**代价**：校验链多一步解析（合并模板与覆盖，纯内存 JSON merge，纳秒级）；P3 页 UI 复杂度略增（区分基线/覆盖两段）；模板删除时需先检查引用（有引用则拒绝或提示「转为自定义」）。

**理由**：单库零运维、事务一致、WAL 足以覆盖个人工具并发；agents 独立成表使注册/心跳/能力路由成为简单 CRUD + 索引查询；`capabilities_json` 与注册上报结构一一对应，路由校验直读。

**为什么不用另一种**：
- *权限拆独立表*：v2 已否决（JSON 文档与权限矩阵 UI 一一对应），v3 沿用。
- *agents 信息写配置文件*：注册是**运行时动态事件**（agent 随时来去），配置文件模型不适配；且能力清单需要壳运行期更新。
- *PostgreSQL*：个人单机工具引入独立数据库服务违背零运维原则。
- *纯文件日志*：v2 已否决，v3 审计维度不变。

### D7（v1 保留，适配）端口与网络：壳 8765/8766、agent 9701，防火墙精确放行

**决策内容**：
- hub 机 `0.0.0.0:8765` —— 壳的 MCP SSE 端点 + agent 注册/心跳端点，**对外唯一 MCP 入口**；
- hub 机 `127.0.0.1:8766` —— 管理页（5 页）；
- 各目标机 `0.0.0.0:9701`（默认，可按部署改）—— agent REST 端点，防火墙入站规则**仅允许 hub 机 IP** 访问；agent 对外不开其他端口；
- agent 主动出站访问壳 8765 完成注册与心跳（agent 不需要壳能连回它以外的任何东西）。

**理由**：三面（协议/管理/agent 通道）各自绑点，攻击面精确收敛；9701 虽绑 0.0.0.0 但防火墙白名单将其可达范围收敛到 hub 单源；8766 只在回环上。

**为什么不用另一种**：
- *agent 也绑 127.0.0.1*：壳（跨机）根本连不上，不可行——这正是需要防火墙白名单而非回环的原因。
- *agent 端口不设防火墙*：内网任何机器都能直连 agent 绕过壳——绝对禁止，部署文档必须验证"非 hub 源 IP 访问 9701 被拒"。
- *壳与 agent 共端口（agent 挂壳下反代）*：agent 在另一台机器，共端口无意义。
- *8766 对外*：v2 已否决（管理页对外即把账户/权限/审计暴露给内网），v3 沿用仅回环。

### D8（v1 保留，适配）部署方式：手动启动为主，不依赖注册表/启动文件夹

**决策内容**：
- 壳：hub 机 `python server.py` 前台启动（读 `config.json`）。
- agent：目标机手动 `python agent.py` 前台启动（读同目录 `config.json`：hub URL + 注册 token + 本机端口/边界配置）；可选 schtasks 计划任务（标注需自测）。
- 两侧均不写注册表 Run、不进启动文件夹；配置与数据全随项目目录，删除目录即完全卸载。

**理由**：与管控环境约束一一对应（壳侧 v2 已验证；agent 目标机若同为管控机，同一约束适用）；手动启动的代价（重启后要人工拉起）对常开个人机器可接受。

**为什么不用另一种**：*NSSM/WinSW 服务注册*、*Docker*、*注册表 Run*——v2 已论证在管控机不可行/不可假设；v3 目标机 agent 面临同样环境，沿用同一结论。

## Interfaces

### 1. 壳对 B 机的 MCP 端点（:8765）

| 端点 | 方法 | 鉴权 | 说明 |
|---|---|---|---|
| `/sse?auth=<base64(user:pass)>` | GET | Basic（query 等价形式） | SSE 长连接建立，鉴权失败 401 |
| `/sse` + `Authorization: Basic …` header | GET | Basic（标准形式） | 同上，备路径用 |
| `/messages/?session_id=…` | POST | Basic（**每次消息都验**） | MCP 消息通道 |
| `/register`（agent 用） | POST | 注册 token（一次性） | agent 注册 |
| `/heartbeat`（agent 用） | POST | agent token | 心跳上报 |

MCP 方法：`initialize`、`tools/list`（只返回该账户 allowed 的工具）、`tools/call`（鉴权→权限→拦截→路由→派活→审计）、`ping`。

**壳工具入出参（6+1）**：

```
hosts        入:{}                                    出:{agents:[{hostname, os, status,
                                                        capabilities:[{tool, path, version?}]}]}
             -- capabilities 元素形如 {"tool":"pwsh","path":"C:\\...\\pwsh.exe","version":"7.4.1"}

fs_list      入:{host, path}                          出:{entries:[{name,type,size,mtime}]}
file_read    入:{host, path}                          出:{content_base64|text, truncated}
file_write   入:{host, path, content, overwrite?}     出:{written_bytes}
proc_exec    入:{host, command, tool?, timeout_s?≤120} 出:{exit_code, stdout, stderr, truncated}
             -- tool ∈ pwsh|cmd|python|bash|git|node，缺省按目标机默认解释器
proc_start   入:{host, command, tool?}                出:{job_id}
proc_status  入:{host, job_id, action?:"status"|"log"|"result"|"cancel",
                 log_offset?:0}
                                                      出:{state, exit_code?, log_chunk?,
                                                          next_offset?, output?, cancelled?,
                                                          timed_out?}
```

`tool` 枚举说明：`bash`/`git`/`node` 在 Windows 目标机上由能力清单决定可用性（agent 探测到才有）；壳在能力路由时校验"请求的 tool ∈ 该机 capabilities"，否则 `EXEC_ERROR(unsupported tool on host)`。

错误约定：
- 鉴权失败：HTTP 401（连接期）或 JSON-RPC 错误 `AUTH_FAILED` / `ACCOUNT_LOCKED`（消息期，锁定时附剩余秒数）。
- 权限拒绝：`PERMISSION_DENIED` + `rule`（命中规则描述），审计 denied。
- 拦截命中：`COMMAND_BLOCKED` + `rule`（命中黑名单正则与级别），审计 blocked。
- agent 侧复核拒绝：`PERMISSION_DENIED` + `rule`（含 `agent-recheck` 来源标注），审计 denied。
- agent/目标机错误：`EXEC_ERROR` + 原始错误摘要（含 agent offline / unsupported tool / 超时 kill），审计 error。

### 2. 壳管理 REST API（127.0.0.1:8766，session cookie）

| 端点 | 方法 | 说明 |
|---|---|---|
| `/api/login` | POST | `{username,password}` 管理员登录；连续 5 次失败锁 60 秒 |
| `/api/accounts` | GET/POST | 列表（无口令哈希，含 role 名/覆盖计数/锁定态/最近使用）/ 创建（username+password+role+可选 allowed_hosts） |
| `/api/accounts/{id}` | PATCH/DELETE | 改 role/overrides/启用态/口令；删除账户及其权限 |
| `/api/accounts/{id}/unlock` | POST | 清零 failed_attempts 与 locked_until |
| `/api/role-templates` | GET/POST | 模板列表（含引用计数）/ 新建（必须 copy_from 起步，禁全空白） |
| `/api/role-templates/{id}` | PATCH/DELETE | 改模板（响应含影响账户数 N 供前端确认）/ 删除（仅自建，引用中 409） |
| `/api/interceptor-rules` | GET/POST | 黑名单列表（含最近命中次数）/ 新增（pattern+level+action） |
| `/api/interceptor-rules/{id}` | PATCH/DELETE | 改 pattern/level/action/enabled / 删除，**即时生效** |
| `/api/audit` | GET | `?username=&client_ip=&tool=&status=&host=&from=&to=&limit=` 双维度过滤 |
| `/api/audit/purge` | POST | 按时间清理，二次确认，落审计 |
| `/api/agents` | GET | 注册表列表（主机名/OS/能力清单/心跳/状态） |
| `/api/agents/{id}/disable` | POST | 手动禁用某目标机（路由层拒绝派活） |

错误码：401 未登录/口令错；429 登录锁定；400 参数不合法；404 不存在；403 session 过期。

### 3. 壳 ↔ agent REST 契约（agent :9701；壳为客户端，每请求 Bearer token）

所有请求头：`Authorization: Bearer <agent_token>`；所有响应 JSON；agent 校验 token 失败统一 401（壳视为 `EXEC_ERROR(auth)` 并触发告警日志）。

| 端点 | 方法 | 入参 | 出参 | 说明 |
|---|---|---|---|---|
| `/ping` | GET | - | `{ok, hostname, os, version}` | 壳侧健康探测（管理页"测试连接"用） |
| `/exec` | POST | `{request_id, tool, command, timeout_s≤120, cwd?}` | `{exit_code, stdout, stderr, truncated, duration_ms}` | 同步执行；agent 侧超时 kill 并返回 |
| `/job/start` | POST | `{job_id, tool, command, cwd?}` | `{accepted, job_id}` | 异步作业受理（agent 侧并发上限满时 `accepted=false`） |
| `/job/status` | GET | `?job_id=` | `{state: running\|done\|killed_timeout\|cancelled\|lost, exit_code?, started_at, finished_at?}` | 作业状态 |
| `/job/log` | GET | `?job_id=&offset=` | `{chunk, next_offset, done}` | 增量拉日志（从 agent 侧 jobs/<job_id>.log） |
| `/job/cancel` | POST | `{job_id}` | `{cancelled, state}` | kill 作业进程树 |
| `/fs/list` | POST | `{path}` | `{entries:[{name,type,size,mtime}]}` | 列目录 |
| `/fs/read` | POST | `{path}` | `{content_base64, truncated}` | 读文件（单次上限 1MB） |
| `/fs/write` | POST | `{path, content_base64, overwrite}` | `{written_bytes}` | 写文件 |

说明：
- `request_id`/`job_id` 由壳生成（uuid），贯穿审计；agent 落盘文件名即 job_id。
- agent 每次执行（无论成败）写本地 `logs/executions.log`（时间/来源 IP/request_id/tool/完整命令/结果），并随响应回传执行明细（壳写入审计 `rule_hit`/`error_message` 附注或独立审计行）。
- 心跳不上表：agent 主动调壳的 `/heartbeat`（见 Interfaces 1），方向相反。
- token 失效/重签：agent 重注册后旧 token 全部失效（壳侧覆盖 agents 表 token_hash）。

**agent 配置样例（目标机 `config.json`）**：

```json
{
  "hub_url": "http://192.168.x.x:8765",
  "register_token": "reg_xxxxxxxx",
  "listen_port": 9701,
  "path_boundary": ["D:\\", "C:\\Users\\agent"],
  "command_blacklist": ["format ", "reg add HKLM", "Remove-Item -Recurse -Force C:\\"],
  "job_timeout_minutes": 120,
  "max_concurrent_jobs": 3,
  "heartbeat_interval_s": 30
}
```

（`register_token` 为壳首启生成、管理员拷贝到目标机的引导凭据；注册成功后 agent 存壳签发的 agent token，register_token 可在壳侧轮换作废。）

### 4. B 机 WorkBuddy 接入配置样例

主路径（query 形式）：

```json
{
  "mcpServers": {
    "remote-hub": {
      "type": "sse",
      "url": "http://192.168.x.x:8765/sse?auth=<base64(username:password)>"
    }
  }
}
```

备路径（header 形式，WorkBuddy 不支持 query 参数或实测失败时）：

```json
{
  "mcpServers": {
    "remote-hub": {
      "type": "sse",
      "url": "http://192.168.x.x:8765/sse",
      "headers": { "Authorization": "Basic <base64(username:password)>" }
    }
  }
}
```

（若两者皆败，降级为 mcp-remote stdio 桥接：`npx -y mcp-remote http://…:8765/sse --header "Authorization: Basic …"`。）

风险标注：query/base64 凭据会进壳访问日志与 B 机 mcp.json 明文——服务端日志脱敏（审计只记 username 不记完整凭据串），文档提示 mcp.json 勿外传。

## Risks / Trade-offs

| # | 风险 | 等级 | 缓解 |
|---|---|---|---|
| R1 | WorkBuddy SSE 条目无法携带 Basic 凭据（query/headers 均不支持） | 中 | mcp-remote 桥接备路径已设计；两者皆败则阻断并回报用户 |
| R2 | 拦截器正则误报（如 `echo "rm -rf is dangerous"` 被拦） | 中 | spec 明确误报修正场景：规则管理页可改/禁用单条规则，命中审计带规则 id；HIGH 级默认可放行策略兜底 |
| R3 | 拦截器绕过（编码/别名/变量拼接，如 `powershell -enc …`、`$(echo rm) -rf /`） | 高 | 拦截前注入净化（展开 `$()`/反引号后重扫、拦 base64 解码类标志）；文档明示拦截器是纵深而非沙箱；命令白名单与 agent 复核是主防线 |
| R4 | **Windows subprocess 编码**：GBK 控制台代码页与 UTF-8 输出混杂，stdout 乱码或解码异常 | 高 | 壳与 agent 约定显式编码：agent 用 `subprocess` 时显式 `encoding`/`errors="replace"`，pwsh/cmd 输出按目标机代码页（`chcp`）探测解码，UTF-8 优先（`PYTHONIOENCODING=utf-8` 注入 python 子进程）；乱码不致命（errors=replace 保底），spec 含中文输出场景验收 |
| R5 | **agent 掉线检测盲区**：心跳正常但进程假死（如 http.server 卡死） | 中 | 心跳（30s）+ 壳侧派活超时兜底：`/exec`/`/job/*` 请求设连接超时，超时即 `EXEC_ERROR` + 标记 agent suspicious（管理页可见）；心跳超时 3 周期标 offline |
| R6 | **agent token 泄露**：目标机 config.json 明文 token 被本机其他进程/人读取 | 中 | token 仅对该目标机有效（单机 scope），泄露只危及该机且路径边界/命令黑名单仍拦；重注册即轮换；文档要求 config.json 权限收紧（用户目录 ACL） |
| R7 | **长作业僵尸**：agent 与壳失联期间作业无人拉取、进程常驻 | 中 | agent 侧作业总超时（默认 120 分钟）强制 kill 落终态；壳侧 proc_status 可 cancel；作业数超上限拒新作业（默认 3/账户） |
| R8 | **防火墙/管控弹窗**：目标机首次监听 9701、壳首启监听 8765 可能触发管控软件拦截 | 中 | 部署首步实测（tasks 含探测任务）；文档记录放行步骤；被拦则阻断并回报用户（不做穿透类绕过） |
| R9 | hub 摆放二（hub=B 机）下凭据与审计落在公司管控机上 | 中 | design 已标注利弊，由用户拍板摆放方式；两种摆放代码零差异，可随时迁移 |
| R10 | SSE 空闲断连 | 低 | 心跳事件 + 客户端自动重连（v2 R10 延续） |
| R11 | SQLite 写并发 | 低 | WAL + 短事务（v2 R11 延续） |
| R12 | bcrypt cost=10 每消息校验的吞吐开销 | 低 | spec 允许折中优化（连接时 bcrypt + 每消息查状态）；个人并发量级远未达瓶颈 |
| R13 | agent 版本漂移（多台目标机 agent 版本不一） | 低 | `/ping` 返回 version；管理页 agents 列表显示版本；Non-Goal 明确不做自动升级，人工巡检 |

## §9 管理页线框图（5 页）

> 全部页面仅绑 `127.0.0.1:8766`，session cookie 鉴权；线框用 ASCII 呈现，控件以文字标注。生效时机统一约定：账户/权限/拦截规则变更**保存即生效**（无需重启壳或重连 agent）；审计清理**确认后立即执行**。

### P1 登录页

**目的**：管理员身份入口；防护暴力破解，首启交付随机口令。

```
┌────────────────────────────────────────────┐
│  cross-host-mcp 管理页                      │
│                                            │
│  用户名: [__________________]              │
│  口  令: [__________________]              │
│                                            │
│         [ 登  录 ]                         │
│                                            │
│  (错误提示区: "用户名或口令错误"/           │
│   "失败次数过多，已锁定 60 秒")             │
└────────────────────────────────────────────┘
```

**控件清单**：用户名输入框、口令输入框（password 型）、登录按钮、错误提示区（含剩余锁定秒数倒计时）。

**交互流**：
1. 提交 → `POST /api/login {username,password}`。
2. 成功 → 种 session cookie → 跳转 P2 账户管理页。
3. 失败 → 错误提示区显示"用户名或口令错误"；同一来源连续失败 5 次 → 后续请求返回 429，提示区显示 60 秒倒计时，倒计时结束恢复输入。
4. 首启：壳检测库中无管理员 → 生成随机口令打印控制台（含"请保存"提示），本页无注册入口（管理员唯一，不给自助注册）。

### P2 账户管理页（v3.1 改版：角色下拉进列表，权限矩阵退居例外）

**目的**：接入账户的总览与生命周期操作台（CRUD/启停/解锁），**角色即权限**——列表行内下拉切角色即时生效；新建账户三步完成（用户名/口令/选角色）。

```
┌──────────────────────────────────────────────────────────────────┐
│ [账户管理] [角色模板] [拦截规则] [审计查询] [目标机]      │  ← 导航(权限矩阵并入角色模板页)
├──────────────────────────────────────────────────────────────────┤
│                                              [ + 新建账户 ]      │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ 用户名   │ 角色(下拉)      │ 启用 │ 锁定态 │ 最近使用 │ 操作  │ │
│ ├──────────────────────────────────────────────────────────────┤ │
│ │ b-work   │ [readonly ▾]   │ ✔   │ —      │ 10:32    │ [解锁]│ │
│ │          │  +1 项覆盖      │      │        │          │ [权限→]│ │
│ │──────────────────────────────────────────────────────────────│ │
│ │ ci-bot   │ [builder  ▾]   │ ✘   │ 锁42min│ 09:15    │ [启用]│ │
│ │          │                │      │        │          │ [解锁]│ │
│ │──────────────────────────────────────────────────────────────│ │
│ │ tmp-dep  │ [deployer ▾]   │ ✔   │ —      │ 从未     │ [停用]│ │
│ │          │                │      │        │          │ [删除]│ │
│ │──────────────────────────────────────────────────────────────│ │
│ │ dev-me   │ [自定义  🔧]    │ ✔   │ —      │ 08:03    │ [停用]│ │
│ │          │ (脱离模板)      │      │        │          │ [权限→]│ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

**控件清单**：顶部导航（5 页：账户管理/角色模板/拦截规则/审计查询/目标机——原「权限矩阵」入口并入「角色模板」）、新建账户按钮、账户表格（用户名/**角色下拉（行内直改，即时生效）**/覆盖摘要（`+N 项覆盖` 蓝色小标，无覆盖不显示）/启用开关/锁定态/最近使用/操作组）、新建账户弹窗（用户名、口令、**角色下拉（4 内置+自建）**、模板要求主机白名单时才出现主机多选）。

**交互流（v3.1 重排）**：
1. 进入 → `GET /api/accounts`（含 role 名与 override 计数）。
2. **切换角色下拉** → `PATCH /api/accounts/{id} {role:"builder", overrides:{}}` → 即时生效（覆盖项清空重置为模板基线；二次确认弹窗：「切换角色将重置该账户的自定义覆盖项」）。
3. 新建账户 → 弹窗：用户名+口令+角色下拉 → 若所选模板声明需要主机白名单（builder/deployer）→ 追加主机多选行（从 agents 表在线主机勾选）→ `POST /api/accounts {username,password,role,allowed_hosts?}`。
4. 「权限→」仅两种入口语义：① 有覆盖项 → 跳 P3 查看与编辑覆盖项；② 无覆盖 → 跳 P3 时页面以「模板基线预览 + 添加第一条覆盖」模式打开。
5. 「自定义 🔧」标识脱离模板的账户（role=null），点击权限→ 进入全功能编辑。

### P3 权限矩阵编辑页（v3.1 改版：基线 + 覆盖两段式，默认折叠）

**目的**：管理「继承模板 + 覆盖差异」——默认展示模板基线（只读）与已有覆盖项（可编辑）；「脱离模板自定义」是主动的、可撤销的例外操作，不是默认路径。

```
┌──────────────────────────────────────────────────────────────────┐
│ 权限编辑 — 账户: b-work   继承自: [readonly ▾]      [← 返回列表] │
├──────────────────────────────────────────────────────────────────┤
│ ▌模板基线（readonly，只读预览，改模板请去「角色模板」页）          │
│ │ 工具: fs_list ✓  file_read ✓  proc_status ✓  hosts ✓          │
│ │ 主机: 不限 · 路径: 不限 · 命令: 不限 · ro · HIGH 拦截           │
│ │                                          [查看完整基线 ▸]      │
├──────────────────────────────────────────────────────────────────┤
│ ▌覆盖项（1 项）                                                  │
│ │ + 路径白名单追加: D:\reports                                   │
│ │   [删除此覆盖]                                                 │
│ │                                                                │
│ │ + [添加覆盖项 ▾]（下拉：工具开关/主机/路径白/路径黑/命令白/     │
│ │    命令黑/读写等级/HIGH 行为）                                  │
│ │                                                                │
│ │ [ 保存覆盖 ]  [ 全部还原为模板 ]                               │
│ └────────────────────────────────────────────────────────────────┘
│ 脱离模板: ( ) 保持继承   (●) 完全自定义（展开全部七维编辑器）    │
└──────────────────────────────────────────────────────────────────┘
```

**控件清单**：继承模板下拉（切换=重置覆盖，同 P2 语义）、模板基线只读摘要卡（工具勾选摘要+四行概要+「查看完整基线」抽屉）、覆盖项列表（类型徽标+内容+删除）、添加覆盖项下拉（八类覆盖维度）、保存/还原按钮、「脱离模板」单选（选「完全自定义」才展开 v2 式全功能七维编辑器）。

**交互流（v3.1 重排）**：
1. 进入 → `GET /api/accounts/{id}?expand=effective` → 返回 `{template:{...}, overrides:{...}, effective:{...}}` 三段渲染。
2. 添加覆盖项 → 选维度（如「路径白名单追加」）→ 输入值 → 保存 → `PATCH {overrides:{allowed_paths:["D:\\reports"]}}` → 即时生效；有效权限=模板∪覆盖。
3. 删除覆盖项 → 该维回退到模板基线。
4. 「完全自定义」→ `PATCH {role:null}` → 页面切换为 v2 式全功能七维编辑器（七组控件全部可编辑，等同复制当前有效权限为起点）；随时可切回「保持继承」→ 覆盖项清空、回到模板。
5. 校验规则不变：路径须绝对路径、命令白名单禁裸 `*`，非法输入 400 不落库。

### P3b 角色模板页（v3.1 新增：模板的集中管理，替代原「权限矩阵」入口）

**目的**：4 内置模板 + 自建模板的集中查看与调整——改一处，所有继承该模板的账户全局生效；这是日常权限管理的主页面。

```
┌──────────────────────────────────────────────────────────────────┐
│ 模板列表                                  [ + 新建模板(复制…) ]  │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ readonly  只读巡检   内置 │ 工具4/7 · ro      │ 被2账户引用    │ │
│ │ builder   构建调试   内置 │ 工具6/7 · rw      │ 被1账户引用    │ │
│ │ deployer  部署运维   内置 │ 工具7/7 · rw      │ 被1账户引用    │ │
│ │ admin-cli 完全信任   内置 │ 工具7/7 · rw·HIGH放│ 被0账户引用   │ │
│ │ stg-dep   预发部署   自建 │ 工具7/7 · 路径限E:\ │ 被0账户引用  │ │
│ └──────────────────────────────────────────────────────────────┘ │
│  行内: [编辑] [复制为新模板] [删除(仅自建,引用中禁用)]            │
│  编辑弹窗 = v2 式全功能七维编辑器（同 P3 自定义模式控件）         │
└──────────────────────────────────────────────────────────────────┘
```

**交互流**：编辑内置模板 → 提示「将影响 N 个继承账户」确认后 `PATCH /api/role-templates/{id}` → 所有继承账户即时生效；删除自建模板 → 引用中则 409 拒绝并提示先切换那些账户的角色；新建模板 → 必须从现有模板「复制」起步（不允许全空白新建——防呆）。

**控件清单**：模板表格（名称/描述/来源内置·自建/权限摘要/引用计数/操作）、新建（复制起步）、编辑弹窗（七维编辑器复用）、删除。

### P4 拦截规则页

**目的**：高危指令黑名单的集中维护（CRITICAL/HIGH 两级），规则变更即时生效，命中情况可观测。

```
┌──────────────────────────────────────────────────────────────┐
│ [账户管理] [权限矩阵] [拦截规则] [审计查询] [目标机]      │
├──────────────────────────────────────────────────────────────┤
│ 级别筛选: [全部 ▾]  启用筛选: [全部 ▾]     [ + 新增规则 ]    │
│ ┌──────────────────────────────────────────────────────────┐ │
│ │ pattern                  │ 级别     │ 描述         │ 命中 │ 操作      │ │
│ ├──────────────────────────────────────────────────────────┤ │
│ │ rm\s+-[rf]{2}.*\s(/|~|\*)│ CRITICAL│ 毁灭性删除   │ 12  │ [编辑]    │ │
│ │                          │         │              │      │ [禁用]    │ │
│ │                          │         │              │      │ [删除]    │ │
│ │──────────────────────────────────────────────────────────│ │
│ │ git\s+push\s+--force     │ HIGH    │ 强推分支     │ 3   │ [编辑]    │ │
│ │                          │         │              │      │ [启用]    │ │
│ │                          │         │              │      │ [删除]    │ │
│ └──────────────────────────────────────────────────────────┘ │
│  编辑/新增弹窗:                                               │
│   pattern [__________________]  级别 (●)CRITICAL ( )HIGH     │
│   描述   [__________________]   启用 [x]                     │
│   [ 保存 ]  [ 取消 ]   (非法正则提示区: "正则编译失败")       │
└──────────────────────────────────────────────────────────────┘
```

**控件清单**：级别/启用下拉筛选、新增规则按钮、规则表格（pattern/级别徽标/描述/最近命中次数（可选增强，取自审计 rule_hit 聚合）/操作：编辑、启停、删除）、新增/编辑弹窗（pattern 输入、级别单选、描述、启用勾选、非法正则提示区）。

**交互流**：
1. 进入 → `GET /api/interceptor-rules`。
2. 新增/编辑 → 弹窗提交 `POST /api/interceptor-rules` 或 `PATCH /api/interceptor-rules/{id}` → 服务端先编译正则，编译失败 400 弹提示区，成功即落库 → **即时生效**（下一条命令按新规则匹配）。
3. 启停 → `PATCH … {enabled}` → 禁用的规则立即退出匹配，其余规则（含 CRITICAL）不受影响。
4. 删除 → 二次确认 → `DELETE /api/interceptor-rules/{id}` → 原命中该规则的命令立即不再被它拦。
5. 命中次数列（可选增强）：前端聚合 `GET /api/audit?status=blocked` 的 rule_hit 计数展示；无此增强时列隐藏，不影响主流程。

### P5 审计查询页

**目的**：安全事件追溯的检索台——账户+IP 双维度过滤、完整命令行回看、按需清理。

```
┌──────────────────────────────────────────────────────────────┐
│ [账户管理] [权限矩阵] [拦截规则] [审计查询] [目标机]      │
├──────────────────────────────────────────────────────────────┤
│ 过滤区:                                                       │
│  账户 [____▾]  来源IP [__________]  工具 [____▾]             │
│  状态 [x]ok [x]denied [x]blocked [x]error   目标机 [____▾]   │
│  时间 从 [2026-12-28 00:00] 至 [2026-12-28 23:59]            │
│  [ 查询 ]                          [ 导出 CSV ]  [ 清理… ]   │
├──────────────────────────────────────────────────────────────┤
│ ┌──────────────────────────────────────────────────────────┐ │
│ │ 时间   │ 账户   │ IP          │ 工具       │ 主机       │ 结果    │ │
│ ├──────────────────────────────────────────────────────────┤ │
│ │ 10:32  │ b-work │ 192.168.1.50│ proc_exec  │win-build-01│ ok     │ │
│ │  ▸ 展开: 命令行 "git pull"  exit=0  duration=1203ms       │ │
│ │ 10:31  │ ci-bot │ 192.168.1.51│ proc_exec  │win-build-01│ blocked│ │
│ │  ▸ 展开: 命令行 "Remove-Item -Recurse …"                  │ │
│ │         rule_hit: #3 CRITICAL 毁灭性删除                   │ │
│ │ 10:30  │ b-work │ 192.168.1.50│ file_read  │win-build-01│ denied │ │
│ │  ▸ 展开: 路径不在白名单 (agent-recheck)                    │ │
│ └──────────────────────────────────────────────────────────┘ │
│  分页: [上一页] 第 1/37 页 [下一页]                            │
│  清理确认弹窗: "删除 [2026-12-21 00:00] 之前的审计?"           │
│    [输入 DELETE 确认]  [ 取消 ]  [ 确认删除 ]                 │
└──────────────────────────────────────────────────────────────┘
```

**控件清单**：过滤区（账户下拉、IP 输入、工具下拉、状态四态多选、目标机下拉、时间范围起止）、查询按钮、导出 CSV 按钮（可选增强）、清理按钮、结果表（时间倒序分页，行可展开）、行详情展开区（完整命令行 + rule_hit + error_message + duration）、分页器、清理确认弹窗（输入时间 + 输入确认词 + 二次确认）。

**交互流**：
1. 查询 → `GET /api/audit?username=&client_ip=&tool=&status=&host=&from=&to=&limit=&offset=` → 结果表倒序渲染；账户与 IP 可组合（双维度）。
2. 行展开 → 前端展开该行详情（数据已在列表返回中，无需二次请求）。
3. 导出 CSV（可选增强）→ 同过滤参数拉全量导出。
4. 清理 → 点"清理…" → 弹窗输入截止时间 + 输入确认词 → `POST /api/audit/purge {before}` → 执行删除并**自身落一条 admin 审计**；无确认词不执行。

## Migration Plan

**v2 → v3 无存量迁移**（v2 规格未部署、无线上数据），直接按 v3 实施。v2 已写的壳层安全代码计划（若已动工）全部保留，仅"执行核客户端与映射"模块被 agent 调度模块替换。

**部署（hub 机）**：
1. 环境探测：`python --version`（≥3.10）、内网 IP、管控软件对监听/出站的行为观察，结果回填 Open Questions。
2. 建目录 `mcp-gateway/`，`pip install -r requirements.txt`（fastapi/uvicorn/httpx/bcrypt）。
3. 启动壳 `python server.py`，控制台打印管理员初始口令与 **register_token**；本地登录 `127.0.0.1:8766`。
4. 管理页建账户、配权限（建议先只开 `fs_list` + 白名单目录）、核对内置黑名单清单。
5. 摆放一才需要：防火墙放行 8765（`netsh advfirewall firewall add rule …`；8766 不放行）。

**部署（每台 Windows 目标机，P0）**：
6. 目标机装 Python 3.8+（若无）；拷贝 `agent.py` + `config.json` 到 `mcp-agent/`，填入 hub URL 与 register_token、路径边界、命令黑名单。
7. 目标机防火墙放行 9701 且**限 hub 机源 IP**（`netsh advfirewall firewall add rule name="mcp-agent" dir=in action=allow protocol=TCP localport=9701 remoteip=<hubIP>`）；验证非 hub 源不可达。
8. 手动 `python agent.py` 启动，观察控制台注册成功日志；壳侧管理页"目标机"页确认该机 online 且能力清单符合预期。
9. 可选 schtasks 常驻（标注需自测，不碰注册表/启动文件夹）。

**接入（B 机）**：
10. mcp.json 追加 SSE+Basic 条目（主路径 query 形式），重启 WorkBuddy；失败换 headers 备路径，再失败换 mcp-remote 桥接。
11. 渐进验收：`hosts`（确认目标机与能力）→ `fs_list` → `file_read` → `file_write` → `proc_exec`（先 pwsh 再 cmd）→ `proc_start`/`proc_status`（含 30s 作业与 cancel），每步核对审计；安全验收：越权调用 denied、agent 侧复核 denied（agent-recheck）、`rm -rf`/`Remove-Item -Recurse` blocked、错误口令 5 次锁定、管理页解锁恢复。

**回滚**：B 机删 mcp.json 条目；目标机停 agent 进程、删 `mcp-agent/` 目录、删 9701 防火墙规则（零残留）；hub 机结束壳进程、删项目目录（含 db）、删 8765 防火墙规则。壳侧 agents 表随库删除，agent 侧 token 随目录消失，无悬空凭据。

## Open Questions

- **Q1（继承 v2，需实测）**：WorkBuddy 远程 SSE 条目携带 Basic 凭据的确切支持面（query / headers / 均不支持）——决定主备路径取舍，tasks 已含实测任务。
- **Q2（需用户拍板）**：是否需要 TLS？当前全链路 HTTP 明文（含 Basic 凭据 base64 与 agent Bearer token）。内网直连风险可控；若需加密，壳与 agent 两侧都要加 HTTPS（工作量升级），建议 v3.1 单独立项。默认不做。
- **Q3（需用户拍板）**：hub 机摆放（A 机 vs B 机本体）。摆放二免入站防火墙与管控拦截风险，但 agent token 管理面与审计落 B 机。默认按摆放一写部署文档，摆放二附差异说明。
- **Q4（P2 期决策，本批不决）**：Linux 通道选型——HTTP agent 直接复用（推荐：零新协议）还是 SSH 通道（paramiko：目标机零安装）。P2 启动时按当期目标机环境再拍板，接口已预留（agents 表 os 字段 + 壳调度层通道抽象）。
- **Q5（继承 v2）**：hub 机管控软件是否拦截 Python 进程监听/出站连接——部署首步实测。
- **Q6（继承 v2）**：hub 机与目标机 IP 是否固定（mcp.json URL、防火墙 remoteip 均依赖）。建议 DHCP 保留或静态 IP。
- **Q7（实现期确认）**：agent 端口 9701 在个别目标机被占用的改配流程（config.json listen_port + 防火墙规则同步改）——文档给出步骤即可，不影响设计。
- **Q8[已拍板:PBKDF2]（D-v4-1 待用户拍板）**：定案原文 D1 要求 cred_hash 用 bcrypt，但 agent 零 pip 依赖红线（D-v3-2，agent.py:3"零 pip 依赖"代码事实）与 bcrypt 的 pip 依赖冲突。架构师按"PBKDF2-HMAC-SHA256（标准库 hashlib，≥100k 迭代+16 字节随机盐）实现同一安全语义"落 spec（spec 已按此写就）；若用户坚持 bcrypt，需放开 agent 侧依赖红线并连带改 PyInstaller 打包（build_exe.py），工作量 +0.5~1 天。默认按 PBKDF2 执行。

### D-v3-8（v3.1.1 增量）help 工具：第 8 个工具，两层渐进式披露 + 动态状态注入，不进权限矩阵

**决策内容**：新增 `help` MCP 工具（D-v3-8）：无参 → 目录层（7+1 工具一句话用途 + 当前账户动态状态段：可用工具开关/主机白名单/读写级/HIGH 行为 + 在线目标机及各自 capabilities + 可用 topic 列表）；`topic=<工具名|jobs|auth|errors>` → 详情层（参数表 / 3 个可复制 JSON 示例 / 错误码与常见拒绝原因 / 注意事项）。**任何账户可调**（只读元信息，不含凭据/token 明文），故不进七工具权限矩阵：`allowed_tools_for` 与 tools/list 恒不返回 help（保持既有账户 tools/list 集合与权限矩阵 7 行不变），调用走 `dispatch_tool` 工具开关检查前的特判。管理端 `GET /api/help`（目录层）与 `GET /api/help/{topic}`（详情层）需登录 session，与 MCP 工具共用 tools.py 内单一数据源（HELP_DOCS 字典 + get_help()），禁止两份文档。文档静态内容由既有规格（remote-tool-execution / dangerous-command-interceptor / account-permission-management spec）提取，不编造。配套 README 拆分三份：README.md（索引）/ docs/README-hub.md（管理端）/ docs/README-client.md（B 机接入）。

**理由**：
- B 机账户拿到的工具集因账户而异，缺自助入口时每次误用都要管理员人工解释——目录层动态段把"我能用什么、哪台机器在线、该机有什么解释器"一次说清，详情层把参数/示例/拒绝原因按需披露（两层渐进，避免一次性投递全部文档）。
- help 是纯只读元信息，放行给全账户的收益（自助排障：PERMISSION_DENIED 后调 `help topic=errors` 即知处置路径）远大于风险（无凭据、无目标机敏感数据——动态段仅含该账户白名单内目标机的公开能力清单）。

**为什么不用另一种**：
- *help 进权限矩阵（默认 readonly 模板开）*：会改变既有 4 模板的 tools/list 输出与权限矩阵行数，破坏 v3.1 已验收语义与回归基线；特判放行零侵入。
- *文档静态注入各工具 description*：tools/list 携带全文会使每次枚举膨胀数 KB；渐进式披露按需取用。
- *管理页前端新页面*：本批仅提供 REST（/api/help），管理页 UI 增补留给后续批次（数据源已就绪）。

**代价**：HELP_DOCS 静态文本与代码同文件演进（工具契约变更时须同步改文档，review 检查点）；tools/call 对 help 的特判是 dispatch 链上唯一"免工具开关"路径，须在回归中盯住不扩大。

### D-v3-9（v3.2 增量）http_fetch：目标机侧 API 级 HTTP 验证，agent 本机发起 + URL 准入双层 SSRF 防护，而非 nginx 反代 / AI 直连 / proc_exec curl

**决策内容**：新增第 8 个权限矩阵工具 `http_fetch`：入参 host（走既有能力路由四查）/ url / method（GET|POST|PUT|DELETE|HEAD）/ headers / body（仅 POST/PUT，≤1MB）/ timeout_s（钳 [1,60] 默认 15）；壳派活到目标机 agent 新端点 `POST /fetch`，agent 在**目标机本机**以标准库 urllib 发起请求（典型目标 `127.0.0.1:<port>`），返回 {status_code, reason, headers 摘要, body≤32KB+truncated, elapsed_ms, final_url, redirects}。**指令面/数据面分离**（用户拍板）：检查 URL 准入与权限，不检查响应内容——URL 准入三条：scheme 白名单 http/https；IP 解析（getaddrinfo 全部地址）禁 `169.254.0.0/16`；主机名含 `metadata` 拒。**错误语义**：connect_refused/timeout/dns_error/ssl_error 是有效测试结论（正常返回 error_type，审计落 ok）；agent 不可达/路由失败才落 error；准入拒绝落 denied。**SSRF 双层**：壳侧派活前对初始 URL 准入（快速失败）+ agent 侧执行时对初始 URL 与**每一跳重定向（≤5）重新准入**（自审采纳 redirect 逐跳重查，堵"302 跳进 169.254.169.254"绕过）。权限：独立开关默认关，HELP_DOCS/ONE_LINERS/TOPICS 同步。

**理由**：
- **网络拓扑决定**：AI（B 机）与目标机全部不通，仅与壳连通——任何"AI 直连目标机 URL"的方案在物理上不可行，请求必须由目标机本机侧的进程发起，agent 是既有执行点。
- **API 级验证是 90% 场景**：验证目标机网页"活着、返回 200、内容含关键字"，状态码+响应体足够；渲染级需求由 D-v3-11 承接，两者互补不重叠。
- **connect_refused 是结论不是故障**：测"服务起没起来"时，拒绝连接正是要验证的答案——若按 MCP 错误抛出，AI 会把"服务未启动"误判为工具故障而放弃/重试；结构化 error_type + 审计 ok 让验证语义闭环。

**为什么不用另一种**：
- *nginx/反向代理（壳机装反代转发到目标机）*：壳机要新增常驻组件与路由配置，反代=壳全量中转流量，与"壳只管指令面"的轻量定位冲突；且无法复用 agent 复核/审计体系，等于旁路开新通道。
- *AI 直连目标机（Playwright 直接访问目标机 URL）*：网络不通（本决策前提），物理不可行；D-v3-11 的隧道才是为此开的正门。
- *proc_exec + curl*：需为每个账户配 curl 命令白名单、绕不开高危拦截器对 URL 字符串的误报、输出是纯文本需 AI 自行解析退出码与状态码——三重摩擦且审计无法结构化归因（审计只记命令行不记 status_code/body 摘要）。
- *壳机直接发请求（壳侧 urllib 而非 agent 侧）*：壳→目标机网络可达，但请求源变成壳机而非目标机本机——`127.0.0.1` 目标无从谈起（壳机的 127.0.0.1 是壳机自己），且丢掉 agent 侧纵深。

**实现锚点**：`tools.py` 新增 `_tool_http_fetch`（dispatch 链：开关→URL 准入→`scheduler.route_check(host, None, perms)`→`AgentClient.fetch`）；`permissions.py` `TOOL_KEYS` 追加 `"http_fetch"`（第 8 项，validate/矩阵自动覆盖）；`scheduler.py` `AgentClient` 新增 `fetch()`（POST /fetch，Bearer 同源）；agent `agent.py` 新增 `POST /fetch` 端点 + `check_url_policy()`（urllib 标准库，逐跳重查，log_execution 留痕 tool=http_fetch）；`tools.py` `HELP_DOCS/HELP_TOOL_ONE_LINERS/HELP_TOPICS` 同步追加；内置模板种子不追加该开关（默认关）。

**代价**：工具矩阵 7→8 行、HELP 文档面 +1、agent 端点 9→10（最小暴露面契约同步）；URL 准入 getaddrinfo 有解析延迟（内网毫秒级，可接受）；响应体截断 32KB 可能漏大页面对比信息（truncated 标记已明示，需要全量走 file_write+file_read 组合）。

### D-v3-11（v3.2 增量）tcp_tunnel：动态反向隧道（bind(0)+双路由+TTL 滑动续期+数据面零拦截），而非静态端口池 / 管理端装浏览器 / 完整反向隧道复用器

**决策内容**：新增第 9 个权限矩阵工具 `tcp_tunnel`（action=open|close|list），让 B 机 AI 用自己的浏览器（Playwright）访问目标机网页。要点（均经用户拍板 + 自审修订）：
1. **端口全动态**：agent 侧 `bind(("127.0.0.1", 0))` 向 OS 要空闲端口、实测端口上报壳；壳侧临时端口同样 `bind(0)`。零静态端口池、零端口冲突面。
2. **隧道方向**：agent 主动向壳发起数据连接（复用 agent→壳出站可达先例，agent 不新增任何 LISTENING 端口）；隧道终点**硬锚定目标机 `127.0.0.1:<port>`**（工具无 target 参数，agent 侧二次强制——自审采纳，堵内网跳板）。
3. **双路由 `tunnel_route: direct|via_hub|auto`**（默认 via_hub 保守优先）：direct=壳返回目标机直连地址、壳零中转零隧道实体；via_hub=壳开临时端口字节级透传；auto=壳对目标机转发端口 TCP connect 探测一次（2s 超时）并按 `(host,port)` 缓存 300s。direct 模式响应附 route_desc 警示文案，披露直连地址全额审计。
4. **TTL 30 分钟 + 滑动续期**（自审采纳）：默认 1800s，透传链路每有字节流动双侧重置 expires_at（idle 语义）——AI 浏览器慢慢操作 35 分钟不断链；完全空闲 30 分钟才双侧守护回收（agent 关本地连接、壳关临时端口+删条目，互不依赖）。
5. **通告地址复用壳现有对外地址机制**（用户拍板，不新增 advertise_ip）：从 `mcp_host`（具体 IP 直接用；0.0.0.0 用与 agent 上报 `_local_ip()` 同源的内网探测）推导 tunnel_url 主机部分。
6. **指令面/数据面分离**（用户拍板原语义）：开隧道走完整安检（鉴权→工具开关 tcp_tunnel 默认关→host 白名单→路由四查→目标端口白名单 `tunnel_allowed_ports` **默认空=拒一切**）；隧道内字节流壳与 agent 双向透传**零解析零拦截**，准入即边界。审计仅记 open/close/expire 三类事件（含 owner_account/tunnel_id/route/host/port），流经内容不进审计。
7. **壳重启隧道全失效**：注册表纯内存态，动态语义天然自洽，不做恢复。
8. **资源上限**（自审采纳）：壳侧注册表全局 32 / 单账户 4 / 单 agent 8；agent 侧活动隧道表上限 8。

**理由**：
- **渲染级验证不可替代**：目标机网页含 JS 渲染/登录态/CSS 布局时，http_fetch 的状态码+文本体不够，必须真浏览器截图——AI 已有 Playwright，缺的只是一条 TCP 通路。
- **bind(0) 动态分配**：静态端口池需要预分配与冲突管理，动态分配把问题交给 OS，代码更短且天然无冲突；"壳重启隧道失效"在动态语义下无需任何清理逻辑即自洽。
- **via_hub 默认保守**：direct 等于向 AI 网络披露目标机地址，默认不披露符合最小暴露原则；确需直连性能时管理员显式开 direct 或 auto（探测可达才披露，且有审计）。
- **数据面零拦截**：透传层做协议解析（哪怕只为审计）会破坏 TLS/WS 等任意协议的通用性、引入性能与解析缺陷风险，且"准入已管住入口"——隧道终点锚定 127.0.0.1 + 端口白名单 + 双重白名单已把暴露面收敛到"目标机本机已配置的服务端口"，内容层再拦没有增量收益只有破坏性风险。

**为什么不用另一种**：
- *静态端口池（壳预开 9000-9010 轮转分配）*：端口冲突、耗尽、防火墙需整段预放行、Windows 弹窗面扩大；动态 bind(0) 全部消失，代价仅是"端口不可预知"（对 AI 无影响——拿到的是 tunnel_url 全串）。
- *管理端装浏览器（B 机 Playwright 直连 + 目标机侧 headless 截图回传）*：等于把浏览器搬到目标机（agent 要装/管理浏览器依赖，违背零依赖红线），且截图回传丢失"AI 自主交互"能力（只能看不能点）；本方案 AI 用自己的浏览器全权操作。
- *完整反向隧道复用器（frp/ngrok 类自研：长连接复用、多路复用、断线重连、控制通道）*：多路复用器是这类组件 80% 的复杂度来源；本方案一次 open 一条隧道、TTL 短生命周期、壳重启即全清——不需要重连语义，砍掉复用器后剩余部分（两条 socket 对拷 + 一张内存表）恰好是可审可维护的规模。
- *壳侧做 HTTP 反代（解析透传流量按 URL 权限）*：违背数据面零拦截拍板语义；解析 HTTP 才能做 URL 级权限 → 需处理 chunked/WS/TLS 穿透 → 复杂度失控且破坏任意协议通用性。

**实现锚点**：`tools.py` 新增 `_tool_tcp_tunnel`（dispatch：开关→host 白名单→route_check→端口白名单→路由决策→派活/直连构造）；`permissions.py` `TOOL_KEYS` 追加 `"tcp_tunnel"`（第 9 项）；`config.py` `_DEFAULTS` 追加 `tunnel_route="via_hub"` / `tunnel_ttl_s=1800` / `tunnel_allowed_ports=[]`；壳侧新模块 `tunnels.py`（注册表内存表/透传线程/双 TTL 守护/限额/通告地址推导）；`scheduler.py` `AgentClient` 新增 `tunnel_open()/tunnel_close()`；agent `agent.py` 新增 `POST /tunnel/open`、`POST /tunnel/close`（Bearer 同源，活动隧道表+守护线程，复用 job_watchdog 模式，目标硬编码 127.0.0.1）；`HELP_DOCS` 同步 tcp_tunnel 条目；内置模板种子不追加该开关（默认关）。

**代价**：agent 端点 10→12（最小暴露面契约再同步）；壳新增常驻透传线程模型（每隧道 2 线程，上限 32 条 → 线程峰值 64+，个人工具量级无压力）；via_hub 模式全部流量过壳（吞吐受壳机限制——个人工具场景可接受，重流量场景用 direct）；滑动续期使隧道实际寿命不可预知（上限受"持续使用"约束，审计 close/expire 可查——接受）。

### D-v3-12（v3.2 增量）agent 韧性 + config 分层写保护 + 心跳配置协商 + 注册白名单

**决策内容**（四项，均经用户批准）：

1. **agent 注册重试循环**：main() 注册失败不再 `sys.exit(1)`，转入无限重试，退避 5s→15s→60s 封顶，每次打印 `[WAIT] 壳未就绪,第 N 次重试将在 Xs 后`；固定端口保持"注册成功后才 bind 9701"顺序（防壳把流量派到未就绪实例）；存量 agent_token 重启直接走心跳免重注册（代码事实：现状 main() 为无条件重注册，本批固化为跳过逻辑，壳侧 reauth 自愈通道不变）；注册被拒（含 403 HOSTNAME_NOT_ALLOWED）与不可达同入重试循环。
2. **config 分层与写保护**：核心安全层 register_token/agent_token/path_boundary/command_blacklist/listen_port 仅限本机现场修改+重启；运维层 job_timeout_minutes/max_concurrent_jobs/heartbeat_interval_s/capabilities 允许远程调整（capabilities 实际由 agent 探测维护，不可下发）。agent 对 fs 写与 /exec、/job/start 增加 config-protected 复核：目标为自身 config.json（含 .bak）且语义为写（Write/Set-Content/Out-File/>·>>/dump/copy-to）→ 403 拒绝+审计，读不拦；判定前归一化（相对路径/正反斜杠/URL 编码/备份变体），文本级粗粒度判定接受罕见误杀。正规远程通道：壳新增 `POST /api/agents/{id}/ops-config` → agent `POST /ops-config`（Bearer 同源），仅更新运维层字段、请求中出现的安全层字段名忽略、非法值 400。
3. **心跳配置协商（reload，轻量拉模式）**：心跳请求体加 cfg_hash（运维层字段 sha256 前 16 位，每轮现算）；agents 表加 ops_config_json 列；心跳响应 `{ok, reload, ops}`，reload=true 当且仅当 ops_config_json 非空且期望哈希≠上报哈希；agent 热重载运维层字段+原子写回 config.json，**不重启进程**，打印 `[OK] 运维配置已热重载`；heartbeat_loop 修复 interval 每轮重读（现状循环外只读一次的缺口）；保存 ops-config 置 dirty 标志但判定以哈希为准（防壳重启丢 dirty 永不生效）。
4. **壳侧 allowed_hostnames**：config.json 新增 `"allowed_hostnames": []`（空=仅凭 register_token，既有行为不变）；非空时注册双查（token 对 且 hostname 在名单），不在 → 403 HOSTNAME_NOT_ALLOWED+审计；管理页目标机页签加简单列表框编辑，即时生效；仅约束注册，不影响在册 agent 心跳/派活。

**理由**：
- **重试循环**：agent 与壳分属两机，启动顺序无保证（壳先重启、agent 先开机是常态），注册失败即退出违背"壳侧将因心跳超时转 offline"的自愈设计初衷，把自愈责任推给人工；60s 封顶使日志量有界（24h ≈1440 行），5s 起步使壳短暂重启（秒级）的 agent 一个周期内恢复。
- **config 分层**：AI 的工具面（file_write/proc_exec）已能触达目标机任意路径，若不设 config-protected 复核，AI 一次"帮忙修改配置"的调用即可抹掉 path_boundary/命令黑名单——安全边界必须与 AI 可达的修改通道隔离。读不拦：管理员排障需要看配置，且只读不构成篡改。
- **reload 拉模式**：心跳是既有的双向通道，加一个哈希字段即完成协商，无需壳维持长连接推送状态；哈希判等天然幂等（壳重启丢 dirty 也不影响收敛）；cfg_hash 只含运维层字段——核心安全层没有远程修改通道（见被否方案②），自然不进协商面。
- **allowed_hostnames**：register_token 是拷贝到多台目标机的引导凭据，泄露面大于单机 agent token；hostname 名单作为第二把锁，成本是一个列表比对，收益是把"拿到 token 的任意内网机器可注册"收敛到名单内机器。

**被否方案**：
- *推送下发全量配置（壳主动连 agent 推配置）*：agent 9701 仅接受壳派活的短请求模型，推送需要壳维持对各 agent 的会话状态与失败重推逻辑，复杂度高；且 agent 离线时推送积压，恢复后仍需对账——哈希心跳拉模式用既有周期性通道零新增状态解决同一问题。
- *热改核心安全层（path_boundary/黑名单远程可改）*：核心安全层是"agent 作为本机最后防线"的红线，任何远程/AI 可达的修改通道都等于让被守护者持有守卫的钥匙；现场改+重启的成本由极低频次（部署期一次性）补偿。
- *sys.exit 快速失败（维持现状）*：见重试循环理由——把"壳未就绪"误当致命错误，目标机重启后 agent 大面积掉线需人工逐台拉起；韧性应由 agent 自身承担。
- *心跳响应沿用 `{ok}` 不带协商（维持现状）*：运维配置变更需逐台现场改 config 或经 exec 通道间接改（后者正是 config-protected 要堵的口子），缺正规远程通道。

**实现锚点**：agent `agent.py`——main() 注册段改重试循环、heartbeat_loop interval 每轮重读+请求体加 cfg_hash+解析响应 reload、新增 `_ops_cfg_hash()`/_normalized_cfg_target() 复核函数与 `POST /ops-config` 端点、`_fs_write`/_exec/_job_start 接入 config-protected 判定；壳 `db.py` agents 表加 `ops_config_json TEXT`（新库直接建列，存量库 ALTER TABLE 幂等迁移）；壳 `scheduler.py` register_agent 增加 allowed_hostnames 双查与 403 HOSTNAME_NOT_ALLOWED、heartbeat() 返回 `{ok, reload, ops}`、`_expected_ops_hash()` 合并默认值计算；壳 `server.py` 心跳/注册路由透传新形态；壳 `admin_api.py` 新增 `GET/POST /api/agents/{id}/ops-config`（session 鉴权+正整数校验+dirty 标志+管理审计）、目标机列表响应带 ops_config_json 与待同步态、allowed_hostnames 编辑端点（沿用壳 config.json 或 schema_meta 落库，实现任务定夺，管理页即时生效）；`config.py` `_DEFAULTS` 加 `"allowed_hostnames": []`；agent config.json 模板（make_split_packages.py）同步。

**代价**：心跳响应体从 `{ok}` 变 `{ok, reload, ops?}`（双向兼容面已在 spec Scenario 固化）；config-protected 文本级判定存在误杀理论面（如注释中恰好含写标记+config.json 引用的命令被拒——罕见且审计可查，接受）；agents 表加列涉及存量库迁移（ALTER TABLE 幂等，启动时执行）；agent config.json 写回从"注册时一次性"变为"reload 时也可能写"，引入临时文件+原子替换写法。

### D-v4-1（v4 增量）agent 主权化：agent 侧独立服务端 + 多管理端纳管 + 本地审计 + 分权分域

**决策内容**（四项，均经用户批准，D1 含一处实现层偏差待拍板）：

1. **纳管方身份与本地 DB**：agent 侧新增本地 SQLite `agent.db`（标准库 sqlite3，WAL，零 pip 依赖），两表——`managers(name UNIQUE, cred_hash, permissions JSON, hub_url, enabled, created_at, last_seen)`（纳管方身份+分权）与 `audit(id, ts, manager_name, tool, command 截断2000, result, duration_ms)`（本地全量留痕）。bootstrap 凭据两来源任选：config.json `bootstrap_cred`（明文，首次使用即作废并要求改密）或 CLI 子命令 `agent.py add-manager <name>`（交互式生成凭据，打印一次不落盘）。agent 新增本地管理 API `/manager/*`（login/list/add/set-perms/enable/disable/rotate/remove/audit）。
2. **分权分域**：permissions JSON（tools 七端点族开关 / paths_allow / paths_deny / cmd_deny / rw_level ro|rw），与壳侧权限模型同构；叠加语义 = per-manager permissions × 全机 path_boundary/command_blacklist/config-protected **取交集更严者生效**；**未配 permissions = 默认全拒**；agent 复核在壳校验之后（纵深，沿 D-v3-5），拒绝原因标注 per-manager 层。
3. **心跳与多壳上报**：per-manager 独立心跳（遍历 enabled 且 hub_url 非空的纳管方，各向注册时登记的 hub_url 上报，带 manager_name + cfg_hash）；v3.2 `{ok,reload,ops}` 协商语义保留且 per-manager 生效；404×3 自愈/reload 热重载 per-manager 独立计数互不波及；audit 明细回传为**可选项**：心跳体仅带增量游标（audit_since+条数），壳按需经对账端点拉全量，壳不实现则字段被忽略（兼容）。
4. **壳侧"接入已有 agent"模式**：agents 表新增 `auth_mode TEXT DEFAULT 'hub-issued'`（ALTER TABLE 幂等）；新增 agent-local 模式——管理页/REST `POST /api/agents/adopt` 输入 agent 地址+纳管方凭据+hostname，壳先 ping 连通校验再凭据试调用，通过后落表（token_hash=纳管方凭据哈希）；两种模式并存，派活协议零变化（Bearer=凭据，壳不关心签发方）；reauth 自愈仅限 hub-issued 记录（agent-local 凭据壳无权轮换）。
5. **迁移**：存量 AGENT_TOKEN 首次新版启动自动迁为首条 managers 记录 name="default"（cred_hash=哈希(现 token)，hub_url=旧壳地址，幂等不覆盖）；迁移期鉴权过渡特例——permissions 为 NULL 的 default 记录保持旧版等价"token 匹配即通过"语义（防升级瞬间老壳全线被拒），机器主人显式 set-perms 后特例失效转入标准校验；register_token 主动注册模式**保留不废除**；executions.log 与 audit 双写过渡。

**理由**：
- **agent 是机器主人的资产**（用户拍板的架构观）：v3.x 的 agent 本质是"壳的延伸"（壳签发 token、壳定义边界、壳持有审计），机器主人只有 config.json 一张纸；v4 把身份、权限、审计三权归还机器主人——壳只能凭"纳管方凭据"进场，机器主人随时 disable/rotate/吊销，这正是"主权"二字的含义。
- **本地 SQLite 而非文本日志**：executions.log 已是文本留痕但无结构（无法按纳管方过滤、无 duration、无多壳对账键）；单文件 SQLite 零运维、事务一致，与壳侧 db.py 同构的工程先例在库（WAL+短事务）。
- **分权分域取交集而非替换**：per-manager permissions 是机器主人的底线，全机 path_boundary/blacklist/config-protected 是机器主人的绝对红线——红线必须独立于任何纳管方配置生效（哪怕管理员给某纳管方配了"全开"，config-protected 仍拦 config.json 写），双层交集是"底线 ≤ 红线"的唯一自然表达。
- **per-manager 心跳拉模式而非推送**：心跳是既有周期性出站通道（D-v3-12 已确立拉模式优于推送），每纳管方一条独立心跳流只是把单一通道复制 N 份，壳侧零协议改动（多余字段自然忽略）；每纳管方独立 404 计数器使"壳 B 重建库"只触发对该壳的自愈，壳 A 链路无感。
- **壳接入而非废除注册**：register_token 主动注册适合"壳先知机器存在"的场景（新建纳管+注册一条龙）；agent-local 接入适合"机器已在多壳体系里运行，新壳后加入"的场景——两模式覆盖的接入时序不同，并存成本极低（一个 auth_mode 字段+一个 adopt 端点），废除任一都是纯损失。

**被否方案**：
- *纯文本审计（维持 executions.log 单轨）*：文本无 manager_name 结构键、无 duration、无法增量游标对账，多壳场景下"哪家壳派了哪个活"不可归因；本地审计是主权化的对账基础，SQLite 是最小代价的结构化方案（零 pip 依赖红线内唯一标准库选项）。
- *权限只存壳侧（agent 不做 per-manager）*：单壳单机时成立，多壳纳管即失效——壳 B 的管理员配置的权限集与机器主人无关，机器主人失去对"谁能碰我、能碰哪里"的控制；且壳侧权限是账户级自我约束（D-v3-5 语义），机器层面没有第二道底线时，内网直连 agent（绕过壳）完全裸奔。
- *agent 主动连多壳的推送模式（agent 维持到各壳的长连接收派活）*：需要壳↔agent 双向长连接状态机（重连/幂等/背压），agent 从"短请求服务端"变成"双端点常驻连接器"，复杂度与故障面数倍于心跳拉模式；且现有壳派活路径（httpx 直连 agent_url）零改动才能保证"派活协议不变"定案。
- *废除 register_token 主动注册（全部改壳接入）*：存量部署（含本仓库已交付的 v3.x 包）全部依赖注册制，废除即破坏兼容；注册制在"新机器上线"场景比壳接入更顺（agent 启动即自动注册，无需管理员手工填表单）；保留两种模式是纯增量。
- *audit 全量塞心跳回传*：心跳体每 30s 一发，全量明细（命令≤2000 字符×N 条）会冲爆心跳体与壳侧解析面；游标+按需拉取把回传成本从"每心跳固定开销"变为"壳主动对账时才发生"。

**实现锚点**：agent `agent.py`——移除全局 AGENT_TOKEN 单值（改 managers 表哈希比对鉴权，check_token 重写）；新增 agent.db 初始化（sqlite3 标准库，WAL，managers/audit 建表+幂等迁移逻辑）；新增凭据哈希函数（**标准库 `hashlib.pbkdf2_hmac`("SHA-256", ≥100k 迭代, 16 字节随机盐)，存 `pbkdf2$<iter>$<salt_hex>$<hash_hex>` 格式串——替代定案原文 bcrypt：bcrypt 需 pip 依赖，触碰 D-v3-2 零依赖红线（agent.py:3 代码事实），PBKDF2 为 NIST 承认的标准库等价方案，见 Open Questions Q8 待用户确认**）；新增 /manager/* 端点组与一次性会话 token（内存 dict+过期）；/exec /job/start /fetch /tunnel/* /fs/* /ops-config 全部接入 per-manager 复核链（工具开关→双层路径→双份黑名单→rw 写复核→config-protected 与 URL 准入不变）与 audit 落库；heartbeat_loop 改 per-manager 遍历（独立 404 计数器 dict、独立重注册）；main() 加 sys.argv 子命令分派（`add-manager <name>`）；config.json 增 `bootstrap_cred`（首次使用作废）与迁移逻辑。壳 `db.py` agents 表 ALTER TABLE 加 `auth_mode TEXT DEFAULT 'hub-issued'`（幂等）；壳 `admin_api.py` 新增 `POST /api/agents/adopt`（session 鉴权+ping 连通+凭据试调用+落表）与目标机列表 auth_mode 列、接入凭据更新端点；壳 `scheduler.py` reauth 分支按 auth_mode 门控（agent-local 不触发 reauth）；管理页目标机页签加"接入已有 agent"表单；壳侧可选 audit 对账端点（P1 可延后，agent 侧游标字段先行兼容）。

**代价**：agent.py 从单文件 1478 行继续膨胀（预估 +400~600 行，鉴权/DB/管理 API/复核链四块）；派活链路新增 2-3 次 SQLite 读写（毫秒级，个人工具量级无感）；managers 无 hub_url 时的"纯本地模式"是新增部署形态（文档需补一节）；迁移期 default 特例是唯一偏离默认拒绝原则的口子（有 set-perms 关闭动作+审计可查，接受）；audit 表无自动清理（本批 Non-Goal，靠人工/后续批次）。

### D-v4-2（v4 增量）agent 单文件拆多模块包 + zipapp 分发：agent/app/ 十模块 + 兼容 shim + 构建期自检

**决策内容**（用户已批准方向"agent 不要写在一个文件里了，多个文件好修改，到时候用 zipapp 分发这样好维护"；本决策细化拆分映射与分发链路，不改方向）：

1. **拆分映射（唯一权威拆法）**：`agent/app/` 包承载全部实现，10 模块——`__init__.py`（AGENT_VERSION）、`__main__.py`（zipapp/`python -m` 入口）、`conf.py`（BASE_DIR 三态/CFG/配置读写/运维层常量与取值 OPS_KEYS/_SAFE_LAYER_KEYS/ops_config_values/_ops_cfg_hash/_persist_config）、`store.py`（agent.db 全部：adb_init/adb_q/adb_ex/managers CRUD 辅助/migrate_legacy_token/sync_default_token）、`cred.py`（pbkdf2 哈希/验证/凭据生成/明文缓存 _MGR_CRED_PLAIN+写入访问函数）、`policy.py`（check_manager/check_token/全部 check_mgr_* /check_path_boundary/check_command_blacklist/cmd_write_semantic/config-protected 归一化判定 normalized_config_target/command_writes_config/check_url_policy/运维层校验与应用 _validate_ops_value/apply_ops_config）、`audit.py`（audit_record/audit_since_cursor/log_execution）、`runner.py`（detect_capabilities/build_argv/child_env/decode_output/作业全生命周期/http_fetch 执行/隧道数据面）、`api.py`（AgentHandler 全部端点 + manager 会话/权限校验/manager_add）、`uplink.py`（register_to_hub/register_with_retry/heartbeat_loop/manager_heartbeat_one/_offline_wait_probe/_local_ip）、`cli.py`（_cli_add_manager/main 组合根）。**`agent/agent.py` 保留为兼容 shim**（≤150 行）：sys.path 处理 + `from app.cli import main` + re-export 测试与引导依赖的全部符号——测试文件零修改。完整拆分映射表（agent.py 现行号→新模块）见 specs/agent-modular/spec.md R1，模块数量 8-11 个定案内。

2. **BASE_DIR 三态定位（conf.py 唯一定义）**：`locate_base_dir()` 单函数按运行形态返回数据目录——zipapp 态取 `dirname(abspath(sys.argv[0]))`（config.json/agent.db/jobs/logs 与 .pyz 同目录）；源码态取 `dirname(dirname(abspath(__file__)))`（= agent/ 目录，与现状 `Path(agent.py).parent` 语义一致）；frozen exe 态保留 `sys.frozen → dirname(sys.executable)`。判定优先级 frozen → .pyz 后缀 → 源码回退。全部路径常量（CONFIG_PATH/JOBS_DIR/LOGS_DIR/EXEC_LOG/DB_PATH）由该函数派生。

3. **zipapp 构建与分发**：新增 `agent/build_pyz.py`——组装 app/ 包为临时目录 → `zipapp.create_archive` 产 `agent/agent.pyz`（`main="app.__main__:main"`，interpreter=None 不带 shebang，Windows 由 bat 关联启动）→ 构建后自检：`python agent.pyz --version` 退出 0。`start-agent.bat` 启动优先级改为 agent.pyz → agent.exe → agent.py（占位符拒启逻辑保留）。`make_split_packages.py` agent 双平台包打入 agent.pyz（已构建时）+ agent.py shim + app/ 源码（排 __pycache__）；agent.exe 保留可选（dist 存在才打入）；校验段同步 pyz 断言。`build_exe.py`（PyInstaller）以 shim 为入口不动流程——shim 的静态 `from app.cli import main` 链可被 PyInstaller 静态分析收集（modulegraph 沿 import 语句递归），必要时追加 `--paths agent` 修复。

4. **全局单例唯一归属**：CFG/conf.py、_ADB_CONN/store.py、JOBS+TUNNELS+CFG_HUB_DATA_HOST/runner.py、_MGR_SESSIONS/api.py、_MGR_CRED_PLAIN/cred.py、_LOG_LOCK/audit.py；其他模块经归属模块访问函数读写，禁止跨模块直接改全局（防循环导入与状态分裂）。依赖方向单向分层：conf ← store ← cred ← audit ← policy ← runner ← uplink ← api ← cli（cli 是组合根，允许引全部模块；api 允许引 runner/policy/audit/conf/store/cred；禁止任何模块反向 import cli）。

5. **兼容矩阵（全部 SHALL 零改动通过）**：runpy 引导（tests/_adv_agent_bootstrap.py 行为不变）；CLI `python agent.py add-manager` 与 `python agent.pyz add-manager` 等价；七套件 537 断言全绿且测试文件零修改（sovereignty/resilience 对 agent 内部符号的 import 经 shim re-export 满足；test_sovereignty.py:458 的 `spec_from_file_location("agent_mod", agent.py)` 加载 shim 后 hash_credential/verify_credential 可用）；既有 agent/agent.db 与 config.json 原样可用（schema/字段零变化）。

6. **行为不变性**：纯重构零行为变化（端点/鉴权/分权/心跳/CLI/审计语义逐项不变）；新增行为仅限 zipapp 入口与 BASE_DIR 三态（分发必需），外加 `--version`/`--help` 帮助参数（zipapp 入口自检需要；源码态无参默认路径不变——仍是启动服务）。

**拆分映射表摘要**（完整表含行号见 spec R1）：

```
agent.py 2391 行 ──拆──> agent/app/ 10 模块
  __init__   AGENT_VERSION                        (~2 行)
  __main__   zipapp 入口转发 cli.main             (~6 行)
  conf       BASE_DIR/CFG/load_config/运维层/
             config-protected 归一化              (~350 行, 头部+配置段+ops 段)
  store      agent.db 全部+managers CRUD 辅助     (~230 行, 157-332 段)
  cred       pbkdf2 哈希族+明文缓存               (~60 行)
  policy     鉴权定位+全机红线+per-manager 复核
             +URL 准入                            (~300 行, 378-592 段)
  audit      audit_record/游标/执行明细日志       (~80 行)
  runner     能力探测/argv/child_env/作业/
             fetch 执行/隧道数据面                (~700 行, 546-1053 段)
  api        AgentHandler 12 端点+manager API    (~850 行, 1056-1959 段)
  uplink     注册/心跳出站                        (~230 行, 2033-2260 段)
  cli        CLI+main 组合根                      (~130 行, 2263-2388 段)
agent/agent.py ──缩为──> 兼容 shim (≤150 行)
```

**理由**：
- **用户拍板的动机是维护性**："多个文件好修改"——2400 行单文件中 12 个端点、DB、审计、心跳、CLI 五类关注点交织，任何修改都要在大文件里全文检索定位；十模块按"配置/存储/凭据/策略/审计/执行/API/出站/入口"职责切分后，改心跳只碰 uplink.py、改复核链只碰 policy.py，变更影响面收敛到单文件。
- **兼容 shim 是零回归成本的关键**：现状测试与引导有四种触达 agent.py 的形态——runpy 引导（_adv_agent_bootstrap.py:22 `runpy.run_path`）、importlib 文件加载（test_sovereignty.py:458）、CLI 子进程（test_sovereignty.py:621 `[python, agent.py, add-manager]`）、PyInstaller 入口（build_exe.py:31）。四者全部只认 `agent/agent.py` 这个路径，shim 原样满足四种形态，测试零修改是 R5"537 断言全绿"的前提。
- **全局单例唯一归属 + 访问函数**：拆分最大的风险不是代码搬家而是状态分裂——CFG 若被两个模块各自 `global CFG` 引用，一处赋值另一处看不到（`from x import CFG` 是值绑定快照，对 dict 原地改可见但整体替换不可见）。归属唯一 + 函数访问使单例只有一份事实来源。
- **zipapp 而非 wheel/executable**：见被否方案②③。
- **config-protected 归一化判定归 policy.py**（对定案原文"归 conf"的修正，自审第 1 项触发）：判定本身是纯文本匹配归 policy 自然（域即"复核策略"）；真正成环的是 apply_ops_config——它内部调 audit.log_execution（agent.py:2017 代码事实）而 log_execution 需 conf 的 LOGS_DIR/EXEC_LOG，若 apply_ops_config 归 conf 则 conf→audit→conf 循环导入。定案修正：config-protected 判定 + apply_ops_config/_validate_ops_value 均归 policy（policy→conf/audit 单向无回边），OPS_KEYS/_SAFE_LAYER_KEYS/ops_config_values/_ops_cfg_hash 纯配置取值仍归 conf。
- **check_url_policy 归 policy、do_fetch 归 runner**：准入是纯策略（无 IO 执行副作用），fetch 执行体含网络 IO 与重定向状态机——策略与执行分离后 tunnel/fetch 准入可独立单测，runner→policy 单向依赖。

**被否方案**：
- *保持单文件仅加注释分区*：不满足用户"多个文件好修改"的明确诉求——注释分区只改善阅读不改善修改（编辑器无法按文件打开独立关注点，diff 冲突面不变），且 2400+ 行文件随 v4 后续增量继续膨胀（D-v4-1 已预判 +400~600 行）。
- *直接拆散成平铺多 py（agent/ 下 10 个平级文件，无包）*：平铺文件间 import 依赖 sys.path 顺序，runpy/zipapp/importlib 三种加载形态下模块查找行为不一致（zipapp 要求包结构才能整体归档为单一入口；`python -m app` 也要求包）；且平铺使"agent 代码"与 agent 目录里的数据文件（config.json/agent.db/jobs/logs）混放，分发打包时排除规则复杂化。包结构是 zipapp 的硬前提。
- *用 setuptools 打 wheel 分发*：pip 依赖触碰 D-v3-2 零依赖红线（目标机 pip 源可达性不可假设）；wheel 安装后代码落 site-packages，与"数据文件同目录"（config.json/agent.db 与代码同放）的部署模型冲突——locate_base_dir 的 zipapp 态就是为"单文件产物 + 同目录数据"设计的；且 make_split_packages 的 zip 分发链路（双击 bat 即用）对 wheel 形态还要加一层 venv/pip 安装步骤，部署复杂度不降反升。
- *shim 惰性 re-export（__getattr__ 模块级转发）*：`spec_from_file_location` 加载 shim 后 PyInstaller 静态分析需要显式 import 语句才能收集子模块——modulegraph 不追踪 PEP 562 __getattr__ 动态转发；静态 re-export（显式 from ... import 清单）同时满足"测试 getattr 断言"与"PyInstaller 静态收集"两个消费方。

**实现锚点**：`agent/app/` 十模块（映射表见 spec R1）；`agent/agent.py` 改写 shim（re-export 清单 = test_sovereignty/test_resilience 实际 import 的符号 ∪ `_adv_agent_bootstrap`/`build_exe` 依赖入口 ∪ 兼容面保守全量）；新增 `agent/build_pyz.py`；`start-agent.bat` 优先级段重排；`make_split_packages.py` agent 打包段加 app/ 目录与 pyz + 校验段断言；`build_exe.py` 视 PyInstaller 分析结果决定是否加 `--paths agent`；`tests/` 与 `run_matrix.py` 零改动。

**自审五项（实现期红线）**：
1. **循环导入风险**：依赖分层 conf ← store ← cred ← audit ← policy ← runner ← uplink ← api ← cli（cli 组合根可引全部；禁止反向 import cli）。**自审发现并已修正一处定案偏差**：apply_ops_config（运维层热重载）原定案归 conf，但其内部调 audit.log_execution（agent.py:2017）而 log_execution 依赖 conf 的 LOGS_DIR/EXEC_LOG——归 conf 即成 conf→audit→conf 环。修正：apply_ops_config/_validate_ops_value 归 policy（policy→conf/audit 单向）。全部 import 写模块顶部静态（PyInstaller 收集前提），禁止函数内延迟 import 作为常规手段（仅 cli 的子命令分派允许）。
2. **全局态搬家引用断裂**：`from agent import CFG` 后模块内 `CFG = {}` 整体替换会让其他模块的快照失效（代码事实：agent.py:138 与 2311 `CFG = json.load(...)` 是整体重赋值，非原地更新）——conf.py 提供 `get_config()` 访问函数，全部消费方经函数取引用（每次取回最新对象），禁止 `from .conf import CFG`；同理 JOBS/TUNNELS/_MGR_SESSIONS/_MGR_CRED_PLAIN 各自归属模块持唯一定义，跨模块读写经访问函数（含 CLI 写 _MGR_CRED_PLAIN 改 cred.cache_manager_credential，承接 agent.py:2301 的跨模块写入）。
3. **shim re-export 遗漏符号**：遗漏即测试 ImportError/Fail——re-export 清单核对三方消费：`tests/test_sovereignty.py:458` importlib 加载 shim 后用 hash_credential/verify_credential（importlib 加载 shim 时 sys.path 未含 agent/，shim 内必须先自举 sys.path 再 import app.*，这是 shim 不可省的代码）；`tests/_adv_agent_bootstrap.py` runpy 整文件执行仅要求 main 可达；`build_exe.py` 以 agent.py 为入口要 main。任务 11.2 含静态自检脚本逐一 getattr 断言全清单。
4. **zipapp 内 `__file__` 陷阱**：pyz 内模块的 `__file__` 指向 zip 内虚拟路径（如 `<pyz>/app/conf.pyc`），`dirname(dirname(abspath(__file__)))` 解析到 zip 虚拟目录——BASE_DIR 的 pyz 分支必须以 `sys.argv[0]`（.pyz 真实磁盘路径）为准；判定用 argv[0] 后缀而非 __file__ 后缀（源码 runpy 态 sys.argv[0]=agent.py 无 .pyz 后缀不误判；`python -m app` 态 argv[0]=cwd 不含 .pyz 后缀落入源码分支，语义正确——数据落 cwd=agent/）。
5. **PyInstaller 收集不到子模块**：modulegraph 静态分析只追踪顶层 import 语句——app 包各模块间全部静态顶部 import（自审第 1 项已立规）；shim 的 `from app.cli import main` 会触发 app 包 __init__ → 传递收集全链。兜底：exe 冒烟若报 ModuleNotFoundError，build_exe.py 追加 `--paths agent` 与 hiddenimports=['app','app.cli','app.api','app.runner','app.uplink','app.policy','app.store','app.cred','app.audit','app.conf']（任务 11.6 含冒烟验证）。另注意 build_exe.py:31 现以 `str(BASE/"agent"/"agent.py")` 为入口参数——shim 路径不变，构建命令零改动优先。
6. **（追加）打包校验段误杀包结构件**：make_split_packages.py:230-231 的 junk 断言按 `basename(n).startswith("_")` 过滤垃圾文件——app 包的 `__init__.py`/`__main__.py` 会被误判为垃圾导致断言失败（hub 包 os.walk 同理覆盖 agent/app/ 子树）。校验段必须豁免 `__init__.py`/`__main__.py` 两个包结构件（同款先例：现有豁免 "bootstrap"）。任务 11.5 含断言修正。

**代价**：拆分一次性迁移成本（映射表驱动的机械搬家 + 全量回归）；import 结构化后快速原型改动稍增仪式感（改接口需跨模块同步签名——恰是维护性诉求的代价面）；agent 分发包文件数 2→10+（zip 内仍单目录拷贝，README 表格同步）；zipapp 态 BASE_DIR 判定是新增分支（三态单测覆盖，风险受控）；shim 是长期存在的兼容层（随测试形态演进，非一次性脚手架）。

## Open Questions（v4 增量）

- **Q9（D-v4-2，无需拍板）**：定案原文将 config-protected 归一化判定归 conf.py，自审发现 apply_ops_config 归 conf 会形成 conf→audit→conf 循环导入（其内部调 audit.log_execution，代码事实 agent.py:2017）——已按依赖无环原则修正为归 policy.py（conf 保留纯配置取值部分）。属细化而非方向变更，实现按 spec R1 修正后映射表执行。
- **Q10（D-v4-2，待实现期实测）**：PyInstaller 对 shim 入口的 app 包静态收集是否完整——预期 modulegraph 沿 `from app.cli import main` 传递收集全部子模块；若 exe 冒烟缺模块，按任务 11.6 追加 `--paths agent` + hiddenimports 兜底（预案已写入决策自审第 5 项）。不影响方案成立性。
