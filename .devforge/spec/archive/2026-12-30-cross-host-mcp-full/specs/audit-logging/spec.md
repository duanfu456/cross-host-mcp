# audit-logging 能力规格

> v3.1 (2026-12-28) Supersedes v3 —— 新增：角色模板+覆盖项权限模型（D-v3-7，role_templates 表+4 内置模板）、来源 IP 白名单（访问控制三要素：账号+口令+IP）、管理页 P2/P3/P3b 改版（Ardot 原型已出）

## Purpose

对每次远程工具调用与每次管理操作记录审计日志：账户名、来源 IP、工具名、完整命令行（截断 2000 字符）、目标主机（agents 注册表主机名）、job_id、时间、结果四态（ok/denied/blocked/error），持久化到 SQLite；agent 侧执行明细随响应回传并入审计，实现壳+agent 双侧留痕；管理页提供 IP+账户双维度过滤查询与手动清理，为安全事件追溯与权限调整提供事实依据。

## Requirements

### Requirement: 工具调用审计字段
系统 SHALL 在每次 `tools/call` 处理完毕后落一条审计记录，字段 SHALL 包含：时间戳（ts）、account_id、username、client_ip、tool_name、command_line（完整命令行/参数摘要，截断至 2000 字符）、target_host（agents 注册表主机名；壳内自身事件记 `hub`）、job_id（作业模式非空，其余可空）、result_status（`ok` / `denied` / `blocked` / `error`）、rule_hit（denied/blocked 时记命中规则描述，agent 复核拒绝时含 `agent-recheck` 来源标注）、error_message、duration_ms。审计 SHALL NOT 记录完整凭据（Basic 串/口令/agent token），SHALL NOT 记录完整文件内容。

#### Scenario: 成功调用全字段记录
- **WHEN** 账户 T 成功调用 `proc_exec {host:"win-build-01", command:"Get-Date"}`
- **THEN** 审计新增一条：ts 为当前时间、username=T、client_ip=B 机 IP、tool_name=`proc_exec`、command_line 含 `Get-Date`、target_host=`win-build-01`、result_status=`ok`、duration_ms>0，且无凭据串

#### Scenario: 权限拒绝记录命中规则
- **WHEN** 账户 T 调用被路径白名单拒绝
- **THEN** result_status=`denied`，rule_hit 可读出"路径不在白名单"类规则描述

#### Scenario: agent 复核拒绝记录来源
- **WHEN** 账户 T 调用通过壳校验但被 agent 侧复核拒绝
- **THEN** result_status=`denied`，rule_hit 含 `agent-recheck` 标注与 agent 回传的拒绝原因，target_host 记该目标机

#### Scenario: 拦截命中记录规则
- **WHEN** 账户 T 调用被 CRITICAL 黑名单拦截
- **THEN** result_status=`blocked`，rule_hit 含命中规则 id、级别（CRITICAL）与描述，command_line 含完整被拦命令

#### Scenario: 执行错误记录
- **WHEN** 账户 T 调用派活到 agent 但执行故障（agent 离线/超时 kill/子进程异常）
- **THEN** result_status=`error`，error_message 含失败原因摘要（含 agent offline / timeout 等归类）

#### Scenario: 大命令行被截断
- **WHEN** 调用 `file_write` 且 content 使 command_line 超过 2000 字符
- **THEN** command_line 截断至 2000 字符（含截断标记），完整内容不落库

#### Scenario: 凭据不出现在日志
- **WHEN** 任意调用（含鉴权失败）完成后检查该条审计记录与壳的服务端日志全文
- **THEN** 找不到 base64 凭据串、口令明文与 agent token（仅 username）

### Requirement: job_id 审计关联
`proc_start` 产生的每次作业 SHALL 在其审计记录中写入 job_id；该作业后续的 `proc_status` 轮询（status/log/result/cancel 各 action）SHALL 在审计中携带同一 job_id，使一次异步作业的发起、增量拉取、终态与取消可按 job_id 串联追溯。

#### Scenario: 异步作业链路可串联
- **WHEN** 账户 T 调用 `proc_start` 得到 job_id J，随后轮询 `proc_status`（action=log）两次并最终 action=result
- **THEN** 审计中存在四条记录（1 条 proc_start + 3 条 proc_status），job_id 字段均为 J，可按 J 过滤出完整链路

#### Scenario: 取消作业可追溯
- **WHEN** 账户 T 对运行中作业 J 执行 action=cancel
- **THEN** 审计新增 job_id=J 的记录，error_message 或 rule_hit 可读出取消动作与结果

### Requirement: agent 执行明细回传入审计
agent SHALL 随每个执行响应回传执行明细（tool/完整命令/退出码/耗时/超时与 kill 标记），壳 SHALL 将该明细合入对应审计记录（写入 command_line/rule_hit/error_message/duration_ms 对应字段）。目标机侧事实与壳侧判定 SHALL 同源于审计可查，SHALL NOT 出现"壳记 ok 而 agent 实际未执行"的审计盲区。

#### Scenario: 明细来自 agent 实际执行
- **WHEN** 账户 T 的 `proc_exec` 在目标机执行成功
- **THEN** 审计 ok 记录的退出码/耗时与 agent 回传明细一致；对照 agent 本地 executions.log 同一次执行条目，两者吻合

#### Scenario: 本地日志与审计双向可对照
- **WHEN** 排查某次可疑执行时同时查看壳审计与目标机 logs/executions.log
- **THEN** 同一 request_id/job_id 在两侧均有条目，时间与命令一致

### Requirement: 管理操作审计
管理员通过管理页执行的写操作（创建/禁用/删除账户、修改权限、解锁、增删改拦截规则、禁用/启用目标机、清理审计）SHALL 各落一条审计记录（username 记管理员账户名，target_host 记 `hub`），变更内容以摘要形式记录（如 "account T: high_level_action block→allow" 或 "interceptor rule #7 pattern updated"）。agent 注册/重注册/离线标记事件 SHALL 各落一条系统审计（account 记 `system`，target_host 记该主机名）。

#### Scenario: 权限变更有迹可查
- **WHEN** 管理员将账户 T 的 `file_write` 从关闭改为开启
- **THEN** 审计出现一条 admin 记录，能看出改的是哪个账户、哪个权限、从什么改成什么

#### Scenario: agent 生命周期有系统审计
- **WHEN** 目标机 win-build-01 首次注册、之后掉线被标记 offline
- **THEN** 审计出现两条 system 记录（registered / marked offline），target_host 均为该主机名

### Requirement: 连接与鉴权失败审计
SSE 连接阶段鉴权失败的尝试（账户不存在/口令错/已禁用/已锁定）SHALL 落一条 `denied` 审计（tool_name 记为 `connect`，含 client_ip），用于发现探测行为。agent 侧 token 校验失败的请求 SHALL 由壳在派活失败路径落 `error` 审计（error_message 含 token 校验失败归类），agent 本地日志同步留痕。

#### Scenario: 禁用账户连接尝试被记录
- **WHEN** 使用已禁用账户反复请求 `/sse`
- **THEN** 每次尝试各产生一条 `connect` + `denied` 审计，含 client_ip

#### Scenario: agent 侧 token 失败双侧留痕
- **WHEN** 壳持有过期 token 调用某 agent 的 `/exec`（如重注册竞态）
- **THEN** 该次调用审计为 `error` 且 error_message 含 token 校验失败描述，agent 本地日志亦有对应拒绝条目

### Requirement: 审计查询（IP+账户双维度）
管理页 SHALL 提供审计查询，过滤维度 SHALL 至少包含：username、client_ip（两者可组合，即双维度）、tool_name、result_status、target_host、时间范围（from/to），按时间倒序分页返回。查询 SHALL 走管理页 session 鉴权（本地 127.0.0.1 + 管理员登录后）。

#### Scenario: IP+账户双维度组合查询
- **WHEN** 管理员查询"client_ip=192.168.1.50 且 username=T 的全部 blocked 记录"
- **THEN** 返回结果同时满足两个维度与状态过滤，按时间倒序分页

#### Scenario: 按目标主机过滤定位事故
- **WHEN** 管理员查询"target_host=win-build-01 最近 1 小时的全部记录"
- **THEN** 返回该时间窗内所有到达该目标机的调用记录（含 agent-recheck denied）

### Requirement: 审计保留与清理
审计记录默认永久保留。管理页 SHALL 提供"清理早于指定时间的记录"功能（输入截止时间 + 确认词 + 二次确认后执行），清理操作本身 SHALL 落审计。系统 SHALL NOT 做自动轮转。

#### Scenario: 手动清理
- **WHEN** 管理员执行"删除 7 天前审计"并输入确认词确认
- **THEN** 早于该时间点的记录被删除，之后的记录保留，且产生一条 admin 清理审计

#### Scenario: 未确认不执行
- **WHEN** 管理员点击清理但取消弹窗或未输入确认词
- **THEN** 无任何删除发生，审计无清理记录

### Requirement: 审计写入可靠性
审计写入 SHALL 使用与账户/规则/agents 库同一 SQLite 的 WAL 模式，写入失败 SHALL NOT 导致工具调用结果丢失（工具结果正常返回，审计失败输出服务端日志告警）。审计查询 SHALL NOT 阻塞工具调用主路径。

#### Scenario: 审计不阻塞调用
- **WHEN** 审计表数据量较大时执行工具调用
- **THEN** 调用响应时间无显著劣化（审计写为异步/短事务）
