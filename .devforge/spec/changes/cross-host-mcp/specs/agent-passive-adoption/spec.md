# agent-passive-adoption 能力规格（D-v4-3：纯被动收养 + tools 声明/披露 + 每用户配置 + 审计溯源）

> 变更类型：架构简化（删主动注册协议）+ 能力新增（tools 声明与三层披露、壳侧工具面、每用户 config、凭据/角色升级、审计溯源查询）
> 阶段定位：验证阶段方案，无历史包袱——存量兼容条款仅限"agent.db 与 config.json 结构性数据不丢"
> 语言裁决（2026-12-30）：壳与 agent **均维持 Python**。评估结论：agent 端扩展全部发生在业务语义层（加工具/端点/权限规则），声明驱动 + 动态语言占优；Go 引入设触发条件待命（①隧道/执行吞吐撞墙 ②目标机普遍无 Python），D-v5（Go agent 重写）移出路线图。
> 上游裁决（用户逐轮确认）：①彻底删 hub_url/register_token 与整条主动注册，唯一接入 = 壳侧 adopt ②工具发现三层（声明 > 探测 > 披露过滤）③每用户独立 config（权限/超时/日志策略）④审计按纳管方入库可溯源 ⑤目录整洁（调试残留归档，不再产生根目录垃圾）

## Purpose

把 agent 定型为"零配置装好即待收养的独立服务端"：删除整条主动注册协议，唯一接入方式为壳侧 adopt（地址+凭据）；新增 tools 声明配置与三层披露（声明 > 探测 > 上报过滤），壳侧新增 tools MCP 工具并放开 proc_exec 枚举，让 AI"看得见、查得着、调得动"工具；纳管方升级为完整"每用户 config"（凭据形态/权限五维/limits 限额/日志策略），配角色模板、导入导出与权限回显；审计增加来源 IP/request_id/按纳管方查询/留存策略，形成机器主人独立审计闭环。删除预计 300+ 行，新增约 400 行；管理页与文档同步收敛到 adopt 语义。

## 术语

- **纳管方（manager）**：agent 侧 managers 表一行 = 一个"用户"——持有凭据、可被一个或多个壳使用；权限/限额/日志策略独立配置
- **adopt（收养/接入）**：壳侧主动操作——输入 agent 地址 + 纳管方名称 + 凭据，壳校验连通后落 agents 表并向 agent 心跳登记
- **声明（declared）**：机器主人在 config.json `tools` 段手工声明的工具；**探测（probed）**：agent 自动发现 PATH 中的内置通用工具
- **披露（disclose）**：探测结果是否上报的机器主人开关；**可见性**：某壳实际看到的工具 = 上报全集 ∩ 该纳管方 tools 权限

## Requirements

### Requirement: R1 删除主动注册协议（纯被动收养）

系统 SHALL 删除整条主动注册协议：agent 侧 `register_to_hub` / `register_with_retry` / 心跳 404×3 自愈重注册的 default 分支（非 default 的 offline-wait 标记保留）、config.json 的 `hub_url` / `register_token` 字段及其校验；壳侧 `/register` 端点、`register_agent`、register_token 生成与校验、`allowed_hostnames` 白名单、壳 config.json 的 register_token 字段。agent 生命周期 SHALL 收敛为：零配置启动 → 监听 9701 空转待收养 → 壳 adopt → per-manager 心跳常驻。启动 SHALL 打印 `[WAIT] 未被纳管，监听 0.0.0.0:9701 等待壳接入（管理 API: /manager/*）`。存量 config.json 中出现历史字段 hub_url/register_token SHALL 被忽略并打印 `[i] config 含历史字段 hub_url/register_token，已忽略（adopt 模式）`。默认纳管方迁移特例（permissions=NULL 直通）与 migrate_legacy_token SHALL 删除——纳管方一律由机器主人显式创建（add-manager / /manager/add）或壳首 adopt 时自动落行；存量 agent.db 中的既有 managers 行原样生效。

#### Scenario: 零配置启动待收养
- **WHEN** 以空 config（无 tools 声明、无 managers 行、无历史字段）启动 agent
- **THEN** 进程常驻不退出，9701 正常监听，日志含 `[WAIT] 未被纳管`；无任何出站注册请求

#### Scenario: adopt 成为唯一接入路径
- **WHEN** 壳侧通过 adopt（地址+纳管方凭据）接入 agent（连通校验 ping 通过）后发起心跳登记
- **THEN** agent managers 表新增该壳行（name/hub_url/cred_hash/permissions），下一周期心跳 200，派活可用；全程无 /register 流量（端点已不存在，404）

#### Scenario: 注册面清除与历史字段忽略
- **WHEN** grep agent/app/ 与壳侧 scheduler.py/server.py/config.py
- **THEN** 无 register_to_hub / register_with_retry / register_agent / register_token / allowed_hostnames 残留（测试中"端点已删"断言除外）；用含历史字段的旧 config 启动 → 忽略提示出现，功能不受影响

#### Scenario: 管理页 adopt 提级为唯一入口
- **WHEN** 打开管理页目标机页签
- **THEN** "接入已有 agent"为主按钮/主表单（地址+纳管方名+凭据三输入），含：连通性即时校验反馈（成功/不可达/凭据错三种状态明确区分）、重复接入提示；页面无 register_token 相关表述

### Requirement: R2 tools 声明与三层披露（声明 > 探测 > 披露过滤）

config.json SHALL 支持可选 `tools` 对象：键=工具名（`^[a-z0-9_]{1,32}$`），值含 `path`（必填，绝对路径且文件存在）、`desc`（自定义工具必填；内置工具可覆写默认描述）、`timeout_s`（可选，默认 120）。内置 10 类工具（pwsh/powershell/cmd/python/python3/bash/git/node/npm/curl）SHALL 附内置默认描述（如 git→"版本控制"），探测/声明均可携带。三层披露模型 SHALL 实现：

1. **声明层**：tools 段声明优先于探测（同名校 path/desc/timeout_s 覆写）；
2. **探测层**：仅探测内置通用工具（`shutil.which` 存在性+版本），不扫描文件系统；
3. **披露层**：config 新增 `tools_disclose`（`all` 默认=探测+声明全上报 / `declared-only`=仅声明段上报——严格机器关闭自动发现披露）。非法声明 SHALL 拒绝启动并指明字段与原因。tools 与 tools_disclose 属运维层字段，热重载生效（下一心跳上报新清单，进程不重启）。

#### Scenario: 声明优先与探测合并
- **WHEN** config 声明 `"python": {"path": "D:\\py\\python.exe", "desc": "主 Python"}` 且 PATH 另有 python；另声明自定义 `"deploy": {"path": "D:\\ops\\deploy.bat", "desc": "业务发布脚本", "timeout_s": 300}`
- **THEN** 上报 capabilities 的 python.path==指配路径、deploy 项含 path/desc/timeout_s；未声明的 git/node 探测项带默认 desc 原样上报

#### Scenario: declared-only 披露关闭自动发现
- **WHEN** `tools_disclose: "declared-only"` 且仅声明 deploy
- **THEN** 上报 capabilities 仅含 deploy（git/python 等探测项不上报）；改回 `all` 热重载后探测项重新出现

#### Scenario: 非法声明拒绝启动
- **WHEN** 声明缺 path / path 文件不存在 / 自定义项缺 desc / 键名含大写或超长
- **THEN** 启动即退出并打印 `[FATAL] tools 声明非法: <字段+原因>`

#### Scenario: 热重载生效
- **WHEN** 增删 tools 声明或切换 tools_disclose 后触发运维层 reload
- **THEN** 下一心跳上报清单反映变更，进程 PID 不变

### Requirement: R3 壳侧工具面（tools MCP 工具 + proc_exec 枚举放开 + hosts 带描述 + 可见性过滤）

壳 SHALL 新增 MCP 工具 `tools`（输入 host）：返回该目标机 capabilities 清单 `{name, path?, desc, version?, timeout_s?, builtin?}`。**可见性过滤**：返回集 = 目标机上报全集 ∩ 当前账户 per-manager tools 权限（agent 侧权限开关未开的工具不出现在清单）；账户无 tools 工具开关则 403。`proc_exec`/`proc_start` 的 tool 枚举 SHALL 从硬编码六项放开为该目标机 capabilities 中的任意工具名：内置解释器按既有 argv 构造；自定义工具按声明 path 直接执行（命令作为参数追加，Windows 经 cmd /c），超时用声明 timeout_s；**tool 不在可见集 → EXEC_ERROR 并附"该机可用工具: …"清单**（不可见工具名与不存在工具同样报错，不泄露全集）。`hosts` 回传 SHALL 增加每工具 desc 摘要。

#### Scenario: tools 工具查清单（含可见性过滤）
- **WHEN** 纳管方 X（tools 权限仅 fs_read/fs_list，无 exec）的壳调 `tools {"host": h}`；纳管方 Y（权限含 exec+deploy 开）调同一 host
- **THEN** X 的返回不含 exec/deploy（或整体 403 按其工具开关语义）；Y 返回全清单含 deploy(desc="业务发布脚本")

#### Scenario: 自定义工具派活与未知工具提示
- **WHEN** `proc_exec {"host": h, "tool": "deploy", "command": "svc-a"}`（deploy 已声明且对当前纳管方可见）
- **THEN** 按声明 path 执行、参数追加、timeout_s=300 生效、stdout 回传；`tool: "nonexist"` → EXEC_ERROR 含可用工具清单（不含不可见工具名）

#### Scenario: hosts 带描述
- **WHEN** 调 `hosts`
- **THEN** 每目标机条目含 tools 摘要（name+desc），AI 读列表即懂语义

### Requirement: R4 每用户 config（凭据形态 + 权限五维 + limits + 日志策略 + 角色/导入导出/回显）

每个纳管方 SHALL 拥有独立完整配置（managers 表一行 = 一个用户 config），字段五组：

1. **凭据**：`token`（随机 `mgr_...` ≥43 字符 base64url，恒时比较）或 `key`（机器主人持有私钥、agent 录入公钥的形态；标准库无 Ed25519 → 本版降级为长随机密钥并 README 注明，`cred_type` 字段区分）；凭据材料（明文/哈希）任何回显端点不得返回
2. **权限五维**（既有）：tools 开关 / paths_allow / paths_deny / cmd_deny / rw_level(ro|rw)——与全机边界取交集，未配置默认全拒
3. **limits 限额**（新增）：`exec_timeout_s`（单命令上限，默认 120，**只能比机器全局更严**）、`job_timeout_min`（异步作业上限，默认 120）、`max_concurrent`（并发作业数，默认 3）——放宽全局值校验拒绝
4. **log_policy 日志策略**（新增）：`level: all|fail-only|none`（记全部/只记失败/不记——none 仅限非 root 纳管方，机器主人审计线不可关）、`detail: full|summary`（含 stdout 摘要 200 字符 / 仅结果码）
5. **归属**：hub_url（adopt 时登记的壳地址）/ enabled / last_seen

配套 SHALL 提供：①CLI `add-manager <name> --role readonly|ops|full`（角色模板映射预设 permissions：readonly=fs_read/fs_list+ro；ops=exec/fs_read/fs_list/job；full=全开；均可用显式 permissions 覆写）②`/manager/export`（全部纳管方配置导出为单份 JSON/YAML 文件——人可读、可 diff、可备份）与 `/manager/import`（整份校验后回灌，逐条报错不中断）③`GET /manager/show?name=`（单纳管方完整回显，不含凭据材料）④limits/log_policy 热重载（运维层）。

#### Scenario: 角色模板一键建纳管方
- **WHEN** `python agent.py add-manager inspector --role readonly`
- **THEN** managers 表新增 inspector（permissions=readonly 模板），凭据打印一次；`--permissions <文件>` 显式覆写时模板字段被显式值替换

#### Scenario: 用户级限额收紧生效且不可放宽
- **WHEN** inspector 配 `limits.exec_timeout_s=30`（全局 120）
- **THEN** 该纳管方派活 timeout>30 的请求被钳到 30；尝试配置 `exec_timeout_s=600`（>全局）→ 400 校验拒绝"用户限额不能放宽全局"

#### Scenario: 用户级日志策略
- **WHEN** inspector 配 `log_policy.level=fail-only`
- **THEN** 其成功执行不落 agent audit 表、失败执行照记；`level=none` 对非 root 角色拒绝（400："审计线不可关闭"）；root/机器主人管理操作不受 log_policy 影响（照记）

#### Scenario: 导出/导入与回显
- **WHEN** `/manager/export` → 得 JSON 文件；修改其中 inspector 的 paths_allow 后 `/manager/import`
- **THEN** 导出含全部纳管方（凭据仅 cred_type 不含材料）；导入后 inspector 新白名单生效，非法行报错且其余行照常导入；`/manager/show?name=inspector` 回显完整五组配置（无凭据材料）

### Requirement: R5 审计溯源（按纳管方入库 + 来源对账 + 查询 + 留存）

agent audit SHALL 保持 SQLite 表形态（agent.db，机器主人独立审计权——壳侧审计不可替代），并增强：

1. **表结构增列**（存量幂等 ALTER，老数据 NULL）：`client_ip`（来源壳地址）、`request_id`（与壳侧审计对账键）、`stdout_digest`（结果摘要，受 log_policy.detail 控制）
2. **查询端点** `GET /manager/audit?name=&tool=&since=&limit=&offset=`（bootstrap/admin 凭据；按纳管方/工具/时间过滤，分页返回，单次上限 500）
3. **留存策略** `audit_retention_days`（全机 config，默认 90）：后台低频清理超期行；`log_policy.level=none` 的纳管方执行不写行（root 管理操作除外）
4. **对账**：壳侧 audit_log 与 agent audit 经 request_id 关联——同一次派活两侧各有一条，可互相印证

#### Scenario: 按纳管方溯源查询
- **WHEN** `GET /manager/audit?name=inspector&limit=50`
- **THEN** 仅返回 inspector 的记录（含 ts/tool/command/result/client_ip/request_id），按时间倒序

#### Scenario: 来源与对账字段落库
- **WHEN** 壳 A 派活 exec（request_id=req-123）
- **THEN** agent audit 行含 client_ip=壳 A 地址、request_id=req-123；壳 audit_log 同 request_id 可查——两侧对账成立

#### Scenario: 留存清理
- **WHEN** audit 行超过 `audit_retention_days`（默认 90）
- **THEN** 后台清理删除超期行；清理动作自身落一条审计（含删除行数）

### Requirement: R6 清理与一致性（删除面 + 文档 + 打包 + 目录整洁）

删除面 SHALL 一致收敛：管理页与 web/help 删除 register_token 表述、"接入已有 agent"表单提级为主入口并补强（连通即时校验/重复接入提示/凭据错明确报错）；README 三份与部署说明删除注册引导章节改为"adopt 接入 5 步"；start-agent.bat 移除占位符拒启（零配置启动时打印等待收养提示后正常启动）；make_split_packages.py 模板同步（config 模板无 hub_url/register_token、含 tools+tools_disclose 示例带 desc）；壳与 agent 版本升 3.4.0。仓库目录 SHALL 保持整洁：历次调试残留归档 `_archive/`（已执行），本批新增文件一律落入对应模块目录或 tests/，禁止在仓库根产生临时脚本；实现完成后根目录文件清单 SHALL 与"核心模块+config+db+GUI+bat/pyw+README+requirements+_archive"期望清单一致。存量兼容 SHALL 保留：既有 agent.db（managers/audit）原样生效，schema 变更仅限幂等加列。

#### Scenario: 文档/管理页/模板一致
- **WHEN** 审查 web/index.html、web 帮助页、README 三份、部署说明、config 模板
- **THEN** 无 register/引导注册表述；adopt 5 步完整；模板含 tools+tools_disclose 示例（带 desc）

#### Scenario: 目录整洁验收
- **WHEN** 实现完成后列出仓库根文件
- **THEN** 无新增临时脚本/输出文件（对比期望清单）；`_archive/` 存在且不影响任何运行路径（测试/打包/walk 排除 `_archive`）

#### Scenario: 存量数据兼容
- **WHEN** 用改造前 agent.db（含 managers/audit 行）与含历史字段 config.json 启动新版
- **THEN** managers 行原样生效（心跳/派活正常）；audit 老行可查（新列 NULL）；schema 仅多出幂等新列；历史字段忽略有提示

#### Scenario: 版本与包同步
- **WHEN** 构建 agent.pyz 与三交付包
- **THEN** 版本 3.4.0；包校验断言通过（模板无注册字段、tools 示例带 desc、无 `_archive` 混入）

## 自评估（实现前收口，2026-12-30 用户逐轮讨论结论固化）

| # | 疑点 | 结论与对策 |
|---|---|---|
| 1 | 删 register 后新机上线 | adopt 唯一入口：地址总要有人填，从 agent 端挪到壳端；最简路径=机器主人 add-manager 生成凭据 → 壳 adopt |
| 2 | 壳重建库后纳管方失效 | 等壳重新 adopt（rotate 凭据后更新壳侧）；无凭据链可断，无自愈代码 |
| 3 | 多 hub | managers 表天然 N 行（各行独立 hub_url/凭据/权限/心跳/限额/日志策略）；config 单 hub_url 本就不是多壳真相 |
| 4 | default 迁移特例 | 一并删除；存量 default 行原样生效（新代码下它只是普通纳管方，permissions=NULL 视为默认全拒——机器主人需显式 set-perms，README 注明） |
| 5 | 心跳 404 处理 | 重注册分支删除；offline-wait 标记保留（壳误删行时防御性暂停该纳管方心跳） |
| 6 | tools×分权衔接 | 自定义工具自动进入 per-manager tools 矩阵，新工具默认关——默认拒绝不变 |
| 7 | Ed25519 零依赖 | 标准库无 → 长随机密钥降级（≥43 字符 base64url+恒时比较），README 注明非对称为可选增强；零依赖红线优先 |
| 8 | 探测与权限矛盾 | 三层披露解耦：声明（主人定）> 探测（仅通用工具）> 披露（disclose 开关）+ 可见性（per-manager 过滤）——探测结果≠暴露 |
| 9 | 每用户配置的存储形态 | DB 表为运行真相（原子/校验/凭据绑定），`export/import` YAML/JSON 提供人可读可编辑面——两头兼顾；不做 users/ 散文件目录（半写/漂移风险） |
| 10 | 用户级限额与全局关系 | 只能收紧不能放宽（校验拒绝），防单用户 config 绕过全局兜底 |
| 11 | 日志策略与审计线 | `log_policy=none` 对非 root 拒绝——机器主人审计线不可被纳管方自我关闭；root 管理操作不受 log_policy 影响 |
| 12 | 测试资产 | 注册协议断言改 adopt 语义（约 15 处）+ 新增 tools/角色/限额/日志/回显/audit 查询断言 ≥15 项；黑盒套件走 HTTP 大体不受影响 |
| 13 | 目录整洁 | `_archive/` 已建（60 文件归档）；打包 walk 与测试引导排除 `_archive`；本批零根目录新增 |
| 14 | 实施窗口 | 管控崩溃第四轮进行中（python/Bash 不可用）：先完成全部文件编辑，py_compile/回归等窗口解除后统一执行；回归与 PENDING_EXE、18765 端口文案重打包一并收口 |
| 15 | 回滚 | 验证阶段无包袱：回滚 = git 检出上一版 + 删 agent.db 新增列（SQLite 加列幂等可回退） |

## Non-Goals（本批明确不做）

- 非对称签名实做（Ed25519 需第三方依赖，违反零依赖红线——留待引入依赖的独立决策）
- agent 端 Web 管理界面（/manager/* REST 已够，机器主人用 CLI/curl）
- 壳侧高可用/多壳集群（多壳纳管已由 agent 侧多行支持，壳自身单实例）
- 注册表 Run 键/开机自启（管控机拦截，README 已注明走 IT 白名单）
- Go 重写（触发条件待命：隧道吞吐撞墙/目标机普遍无 Python）
