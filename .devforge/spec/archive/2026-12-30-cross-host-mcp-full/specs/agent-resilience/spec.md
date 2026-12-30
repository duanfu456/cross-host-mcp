# agent-resilience 能力规格

> v3.2 增量（D-v3-12）新增 capability —— agent 韧性（注册重试循环/存量 token 免重注册/心跳 404×3 自愈）、agent config 分层与写保护（config-protected）、心跳配置协商（reload 轻量拉模式）、壳侧 allowed_hostnames 注册白名单。
> 五项定案均经用户批准（第 5 项「心跳 404 悬挂缺口并入本批」见 write_decision.py 拍板记录），本 spec 逐条转为 Requirement + WHEN/THEN。

## Purpose

让目标机 agent 在壳未就绪/中途离线的环境下自治存活（注册失败不再退出，退避重试直至壳恢复，存量 token 重启直连心跳，壳重建库致心跳 404 连续 3 次自动重注册自愈）；把 agent config.json 划分为**核心安全层**（只许本机现场修改）与**运维层**（允许经壳管理通道远程调整），以"config-protected 写复核"堵住 AI 经工具面旁路篡改安全边界的入口，以"心跳哈希协商热重载"提供运维配置的正规远程修改通道（不重启进程）；壳侧可选 allowed_hostnames 白名单为注册环节增加第二把锁（register_token 泄露的兜底）。

## Requirements

### Requirement: 注册失败重试循环（不退出）

agent 启动时若向壳注册失败（壳不可达、超时或注册被拒），SHALL NOT 退出进程（SHALL NOT 以 sys.exit 终止），SHALL 转入无限重试循环：重试间隔按 **5s → 15s → 60s** 递增并以 60s 封顶；每次重试前 SHALL 打印 `[WAIT] 壳未就绪,第 N 次重试将在 Xs 后`。注册成功后 SHALL 正常进入心跳与监听启动流程（与首启成功路径同一出口）。

bind 时机 SHALL 保持既有顺序：固定端口（listen_port≠0）SHALL 在**注册成功后**才 bind 监听端口（防止壳把流量派到未就绪实例）；listen_port=0 自动端口模式的 bind(0) 取号（bind 时端口尚未上报壳，壳无从派流量）SHALL 维持注册前完成，不受此限。注册被拒（401/403，含 register_token 失配与 HOSTNAME_NOT_ALLOWED）SHALL 与不可达同样进入重试循环，管理员修复凭据/名单后下一轮重试即成功。

#### Scenario: 壳未启动时 agent 启动不退出
- **WHEN** 壳进程未启动，agent 在目标机启动
- **THEN** agent 进程保持存活，控制台按 `[WAIT] 壳未就绪,第 N 次重试将在 Xs 后` 格式打印重试计划（首次 5s，随后 15s、60s，之后稳定 60s），进程不退出

#### Scenario: 壳中途恢复自动注册成功
- **WHEN** agent 已在重试循环中（壳持续不可达）后壳启动就绪
- **THEN** 下一轮重试注册成功，agent 打印注册成功日志并进入心跳循环与固定端口监听，全程无人工干预

#### Scenario: 退避封顶后日志量有界
- **WHEN** 壳持续不可达 24 小时
- **THEN** agent 进程仍存活，重试间隔稳定 60s（控制台 [WAIT] 行数约 1440 行），不出现固定 5s 高频重试风暴

#### Scenario: 注册重试期间不占监听端口
- **WHEN** agent 处于注册重试循环且 listen_port=9701
- **THEN** 目标机 netstat 无 9701 LISTENING；注册成功后 9701 进入监听（bind 失败时沿用既有 5 次有限重试语义不变）

#### Scenario: 注册被拒同样重试
- **WHEN** 壳返回 401（register_token 失配）或 403 HOSTNAME_NOT_ALLOWED（名单外）
- **THEN** agent 不退出，按同一退避序列重试；管理员修复 register_token 或把 hostname 加入名单后，下一轮重试注册成功

### Requirement: 存量 token 免重注册

config.json 已含 `agent_token` 的 agent 重启时 SHALL 直接以存量 token 进入心跳，SHALL NOT 在启动路径上强制调用 `/register`（心跳与派活链路无需 token 轮换即可恢复；代码事实：现状 `main()` 为无条件重注册，本 Requirement 将目标行为固化为"有存量 token 则跳过注册"）。壳侧派活遇 401 的 reauth 自愈通道（`/ping?reauth=1` 触发 agent 重注册轮换 token）SHALL 保持既有语义不受影响。allowed_hostnames 白名单 SHALL 仅约束**注册**动作，SHALL NOT 影响已注册 agent 的心跳与派活。

#### Scenario: 存量 token 重启直连心跳
- **WHEN** 已成功注册过的 agent（config.json 含 agent_token）重启且壳在线
- **THEN** agent 启动后不调用 /register（壳侧无新增 agent_register 审计记录），直接按期心跳返回 200，壳可正常派活

#### Scenario: reauth 自愈兼容不破坏
- **WHEN** 壳重启丢失 token 明文缓存后对存量 token agent 派活
- **THEN** 壳经 401 → /ping?reauth=1 → agent 重注册轮换 token → 派活恢复（既有机制回归通过）

#### Scenario: 名单变化不影响在册 agent
- **WHEN** allowed_hostnames 名单增删调整，某在册 agent 的 hostname 被移出名单
- **THEN** 该 agent 心跳与派活不受影响；仅在其需要重注册（token 失效、reauth 轮换、换机重装）时受名单校验约束

### Requirement: config 分层与写保护（config-protected）

agent SHALL 将 config.json 字段划分为两层：

- **核心安全层**：`register_token` / `agent_token` / `path_boundary` / `command_blacklist` / `listen_port` —— SHALL 仅允许在本机现场编辑 config.json 并重启 agent 生效，SHALL NOT 提供任何远程修改通道；
- **运维层**：`job_timeout_minutes` / `max_concurrent_jobs` / `heartbeat_interval_s` / `capabilities`（其中 capabilities 由 agent 实测探测维护，不属可下发字段）—— 允许经壳管理通道（`POST /api/agents/{id}/ops-config` → agent `POST /ops-config`）远程修改。

agent SHALL 对 fs 写与命令执行（/exec、/job/start）增加 **config-protected 复核**：工具调用目标涉及 agent 自身 config.json（含 `config.json.bak` 等备份变体）且语义为写（Write/Set-Content/Out-File/重定向 `>`·`>>`/dump/copy-to 等写形态）→ SHALL 返回 HTTP 403 `{recheck:true}`（error 含 `config-protected`）并落本地执行日志（REJECTED config-protected）；**读取**（file_read/fs_list、type 等读形态）SHALL NOT 拦截（管理员需查看）。

命中判定 SHALL 在归一化后进行，防绕过：相对路径（`../agent/config.json`）、正反斜杠混用、URL 编码（`%2e` 等，迭代解码）、备份后缀变体（`config.json.bak` / `.tmp` / `~`）均 SHALL 被归一化识别。判定为文本级粗粒度（写语义标记与 config.json 引用同时命中即拒，不做左右操作数解析），接受罕见误杀并留审计可查。

正规修改通道：壳 SHALL 新增管理 REST `POST /api/agents/{id}/ops-config`（body：`{job_timeout_minutes?, max_concurrent_jobs?, heartbeat_interval_s?}`，部分更新；须管理页 session 鉴权），壳校验字段为正整数（非法 400）后写入 agents 表并经 agent `POST /ops-config` 下发；agent SHALL 校验来源 Bearer（与派活同源 token）后仅更新请求中出现的**运维层**字段并即时生效，请求中出现的核心安全层字段名 SHALL 被忽略（SHALL NOT 应用）；agent 端点对非法值 SHALL 返回 400 并保持原值。壳侧对 path_boundary/command_blacklist 等核心安全层的远程修改 SHALL NOT 提供（必须现场改 config + 重启；理由见 design D-v3-12：防 AI/远程链路篡改安全边界）。

#### Scenario: fs/write 直写 config.json 被拒
- **WHEN** file_write 调用 path 指向 agent 目录下 config.json（壳侧权限与拦截器均放行）
- **THEN** agent 返回 403 + recheck:true（error 含 config-protected），config.json 内容未变；壳审计 denied（rule_hit 含 agent-recheck），agent 本地 executions.log 有 REJECTED config-protected 条目

#### Scenario: proc 命令写语义被拒（含绕过形态）
- **WHEN** proc_exec / proc_start 分别提交 `Set-Content ..\agent\config.json ...`、`python -c "open('config.json','w').write(...)"`、`echo x > config%2Ejson`（URL 编码）、写目标为 `config.json.bak` 的命令
- **THEN** 全部被 403 config-protected 拒绝，config.json 与 .bak 内容均未变

#### Scenario: 读取不拦
- **WHEN** file_read / fs/read 读取 agent config.json（管理员排障查看）
- **THEN** 正常返回内容，无拒绝、无 config-protected 记录（写保护只拦写语义）

#### Scenario: 正规通道改运维层即时生效
- **WHEN** 管理员经壳 `POST /api/agents/{id}/ops-config` 修改 max_concurrent_jobs（session 已登录）
- **THEN** 壳写入 agents.ops_config_json 并下发；agent 校验 Bearer 后仅更新该运维层字段并即时生效；path_boundary/command_blacklist/listen_port/register_token/agent_token 五个核心安全层字段值不变

#### Scenario: ops-config 非法输入 400
- **WHEN** ops-config 请求携带非正整数或非法类型（如 job_timeout_minutes=0、heartbeat_interval_s="x"）
- **THEN** 壳返回 400，不落库不下发；直接对 agent 端点提交非法值同样 400 且原配置保持

### Requirement: 心跳配置协商（reload 轻量拉模式）

agent 心跳请求体 SHALL 追加 `cfg_hash` = 本机运维层字段（`job_timeout_minutes` / `max_concurrent_jobs` / `heartbeat_interval_s`，按生效值、键名排序 JSON 规范化后）的 sha256 十六进制**前 16 位**；cfg_hash SHALL 每轮心跳按当前 CFG 现算。壳 agents 表 SHALL 新增 `ops_config_json` 列（NULL = 管理员未配置协商，恒 reload=false，不冲掉 agent 本地手工配置；非空 = 期望配置，期望哈希按 ops_config_json ∪ 内置默认值合并后同规范计算）。壳心跳响应 SHALL 为 `{ok, reload: bool, ops: {...}}`：**reload=true 当且仅当该 agent ops_config_json 非空且期望哈希 ≠ 上报 cfg_hash**，此时 ops SHALL 携带期望的运维层字段全量；哈希一致时 reload=false。

agent 收 reload=true SHALL 热重载：仅更新 CFG 运维层字段并写回 config.json（SHALL 以临时文件 + 原子替换写入，防半写损坏），SHALL NOT 重启进程，打印 `[OK] 运维配置已热重载`；正在运行的作业 SHALL NOT 被追溯调整（超时判定按启动时值），新受理作业、新心跳周期按新值生效。agent 心跳循环的 interval SHALL **每轮**从 CFG 重读（修复现状循环外只读一次的缺口）。

壳侧 ops_config_json 保存与"下发配置"动作 SHALL 置 dirty 标志（管理页"待同步"状态展示用）；reload 判定 SHALL 以哈希比较为准——SHALL NOT 因 dirty 缺失而跳过比较（防壳重启丢 dirty 后配置永不生效）。

#### Scenario: 哈希不等触发下发
- **WHEN** 管理员把某 agent 的 heartbeat_interval_s 从 30 改为 10 并保存 ops-config，该 agent 下一次心跳上报旧哈希
- **THEN** 壳响应 `{ok:true, reload:true, ops:{...heartbeat_interval_s:10,...}}`；agent 打印 `[OK] 运维配置已热重载`，config.json 同步更新，下一轮心跳间隔为 10s 且上报新哈希

#### Scenario: 一致后不再下发
- **WHEN** agent 已应用期望配置并按新哈希上报
- **THEN** 壳响应 reload=false（不再携带 ops 全量），后续心跳稳定 reload=false，无重复下发

#### Scenario: 热重载不重启进程
- **WHEN** reload 应用瞬间
- **THEN** agent 进程 PID 不变、既有连接与运行中作业不受影响；运行中作业超时判定按其启动时的配置值

#### Scenario: interval 每轮重读生效
- **WHEN** reload 把 heartbeat_interval_s 改为 60
- **THEN** 下一个 sleep 周期即按 60s（无需重启 agent）；现状缺陷（interval 循环外只读一次）经回归证明已修复

#### Scenario: 未配置协商不误伤手工配置
- **WHEN** ops_config_json 为 NULL（管理员从未在壳侧配置该机 ops-config）而 agent config.json 手工配置 heartbeat_interval_s=60
- **THEN** 壳响应恒 reload=false，agent 手工配置不被冲掉

#### Scenario: 旧版 agent 双向兼容
- **WHEN** 旧版 agent（无 cfg_hash 上报、不解析心跳响应体）对接新壳；或新 agent 对接旧壳（响应无 reload 字段）
- **THEN** 心跳双向正常：旧 agent 忽略响应体不报错；新 agent 对缺失的 reload 字段按 false 处理，无断链

### Requirement: 壳侧 allowed_hostnames 注册白名单

壳 config.json SHALL 新增 `"allowed_hostnames": []`（默认空 = 仅凭 register_token 校验，既有行为不变）。名单非空时注册 SHALL 双查：register_token 正确 **且** 上报 hostname ∈ 名单，任一不满足即拒；hostname 不在名单 SHALL 返回 403 `{ok:false, error:"HOSTNAME_NOT_ALLOWED"}` 并落壳侧审计（error 态，含 hostname 与来源 IP）。管理页"目标机"页签 SHALL 提供名单编辑（简单列表框），保存后 SHALL 即时生效（无需重启壳）并落管理审计。

#### Scenario: 名单外主机被拒
- **WHEN** allowed_hostnames=["win-a"]，名单外机器携正确 register_token 注册
- **THEN** 返回 403 HOSTNAME_NOT_ALLOWED，agents 表无新记录，壳审计有 error 记录（含该 hostname 与来源 IP）

#### Scenario: 名单内正常注册
- **WHEN** allowed_hostnames=["win-a"]，win-a 携正确 register_token 注册
- **THEN** 注册成功签发 agent token，其余行为与无名单时完全一致

#### Scenario: 空名单保持原语义
- **WHEN** allowed_hostnames 为空数组或缺失
- **THEN** 仅凭 register_token 校验（既有行为零变化，存量部署无感升级）

#### Scenario: 名单编辑即时生效
- **WHEN** 管理页把某 hostname 加入名单并保存
- **THEN** 该机 agent 无需重启；若其正处注册重试循环（R1），下一轮重试即注册成功；保存动作落管理审计

### Requirement: 心跳 404 自愈（壳重建库后自动重注册）

agent 心跳循环 SHALL 识别壳侧「unknown host」形态：`/heartbeat` 返回 HTTP 404 且响应体含 `"error":"unknown host"`（代码事实：mcp-gateway/scheduler.py:93-95，壳侧 agents 表无此 hostname 时返回——壳重建库/换库后 agents 表空即触发，token 与 register_token 均正确也救不回，属 agent 侧悬挂缺口：现状 heartbeat_loop 仅打印 [WARN] 后永久失败）。SHALL 维护**连续 404 计数器**（任一心跳成功或收到非 404 失败——401/超时/连接拒绝——SHALL 重置计数），计数**连续 3 次**时 SHALL 触发一次 `register_to_hub()` 重注册：成功则轮换 agent_token 并回写本机 config.json（沿用既有落盘路径，agent/agent.py:1176-1185），计数归零后恢复正常心跳；失败（含 401 register_token 失配/403 HOSTNAME_NOT_ALLOWED/壳不可达）SHALL 不退出、不连续叠加触发（本轮放弃后计数清零，等心跳轮转再累计），转 R1 注册重试循环语义（同 5s→15s→60s 退避重试注册直至壳侧管理员修复凭据/名单或壳恢复）。连续不足 3 次（1-2 次 404，如壳瞬时维护/短暂窗口）SHALL NOT 触发重注册（防壳维护窗口误轮换 token）。重注册动作 SHALL 打印 `[WARN] 心跳 404 连续 3 次(unknown host),尝试重注册...` 及结果行（`[OK] 重注册成功` / `[WARN] 重注册失败: <原因>,转注册重试`），轮换新 token 后既有派活/心跳链路无缝续用。

#### Scenario: 壳重建库后 agent 自动自愈
- **WHEN** 壳侧 gateway.db 删除重建（agents 表空），存量 agent（config.json 持旧 token）继续心跳，第 1/2/3 次心跳均返回 404 unknown host
- **THEN** 第 3 次 404 后 agent 自动调用 register_to_hub：注册成功轮换新 token 回写 config.json，agents 表新增该机记录，下一轮心跳返回 200，壳侧目标机视图恢复 online，全程无人工干预；壳侧审计有新一轮 agent_register 记录

#### Scenario: 单次 404 不触发重注册
- **WHEN** 壳短暂维护（如壳重启/DB 忙）导致某一次心跳返回 404 unknown host，随后一次心跳即恢复 200
- **THEN** agent 连续计数被成功心跳重置为 0，未调用 register_to_hub，config.json 中 agent_token 值不变（无 token 轮换），壳侧审计无新增 agent_register 记录

#### Scenario: 重注册被拒转 R1 退避循环
- **WHEN** 心跳 404 连续 3 次触发重注册，但 register_token 失配（壳返回 401）或 hostname 不在 allowed_hostnames（403）
- **THEN** agent 不退出，打印重注册失败原因后转入 R1 注册重试循环（5s→15s→60s 封顶退避，[WAIT] 日志序列与首启一致）；管理员修复 register_token/名单后下一轮重试注册成功，心跳恢复 online；本轮触发期间不重复叠加调用 register_to_hub
