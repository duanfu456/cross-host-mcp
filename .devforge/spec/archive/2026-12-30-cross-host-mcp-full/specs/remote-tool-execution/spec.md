# remote-tool-execution 能力规格

> v3.1 (2026-12-28) Supersedes v3 —— 新增：角色模板+覆盖项权限模型（D-v3-7，role_templates 表+4 内置模板）、来源 IP 白名单（访问控制三要素：账号+口令+IP）、管理页 P2/P3/P3b 改版（Ardot 原型已出）

## Purpose

使 B 机的 WorkBuddy 通过唯一 MCP 入口（壳，SSE + HTTP Basic）调用 6+1 工具（fs_list / file_read / file_write / proc_exec / proc_start / proc_status / hosts），壳按 agents 注册表做**能力路由**，将调用经 HTTP + Bearer token 派活到目标机上的 agent（Windows 先发，Linux P2），agent 复核后以指定解释器（tool 参数：pwsh|cmd|python|bash|git|node）执行并返回结果。所有调用受该账户权限集、拦截器与 agent 侧复核三重约束。

## Requirements

### Requirement: 唯一对外 MCP 入口
壳 SHALL 在 hub 机 `0.0.0.0:8765` 提供 MCP SSE 端点，为对外唯一 MCP 入口；B 机 SHALL NOT 能绕过壳直接触达任何 agent 的执行功能（agent 端口防火墙仅 hub 机源可达，且 agent 复核 token）。内网直连，SHALL NOT 依赖任何隧道/穿透组件。

#### Scenario: 非 hub 源无法直连 agent
- **WHEN** B 机（或任何非 hub 主机）对目标机 `http://<目标机IP>:9701/exec` 发起请求（无有效 Bearer token）
- **THEN** 请求被拒（防火墙不可达或 agent 401），远程执行只能经 8765 壳入口完成

#### Scenario: B 机内网直连壳
- **WHEN** B 机与 hub 机在同一内网，WorkBuddy 连接 `http://<hub机IP>:8765/sse`
- **THEN** 无需隧道/穿透即可连通

#### Scenario: hub 摆放在 B 机本体时零跨机流量
- **WHEN** 壳部署在 B 机本体，WorkBuddy 配置连接 `http://127.0.0.1:8765/sse`
- **THEN** B↔hub 链路在本机回环完成；壳→agent 仍为跨机 HTTP 派活

### Requirement: B 机 WorkBuddy 接入配置（SSE + Basic）
系统 SHALL 提供接入配置样例并在部署文档中给出：主路径为 `~/.workbuddy/mcp.json` 追加 `"type":"sse"` 条目、凭据以 `?auth=<base64(username:password)>` 携带；备路径为同条目改用 `headers: {"Authorization": "Basic …"}`；最终降级为 mcp-remote stdio 桥接。三路径 SHALL 均不触碰 WorkBuddy 既有 mcp.json 条目（仅追加）。

#### Scenario: 主路径（query 凭据）生效
- **WHEN** B 机在 mcp.json 追加 SSE+query 凭据条目并重启 WorkBuddy
- **THEN** WorkBuddy 的 MCP 服务器列表出现 `remote-hub` 且状态已连接，`tools/list` 返回该账户被允许的工具

#### Scenario: 备路径（headers 凭据）生效
- **WHEN** 主路径实测鉴权失败，B 机改配 headers 形式条目
- **THEN** 连接建立、tools/list 与 tools/call 全通，凭据经 Authorization header 传递

#### Scenario: 既有配置不受影响
- **WHEN** B 机 mcp.json 原有其他 MCP 条目
- **THEN** 追加后既有条目行为不变（仅追加，不修改不删除）

### Requirement: 工具清单按账户过滤
`tools/list` SHALL 仅返回该账户权限集中 `allowed=true` 的工具（六工具 + hosts），SHALL NOT 返回未授权工具定义。

#### Scenario: 只读账户只见读类工具
- **WHEN** 账户 T 仅开启 `fs_list` 与 `file_read`
- **THEN** T 的 `tools/list` 恰好返回这两个工具定义，其余工具均不出现

#### Scenario: 全关账户空列表
- **WHEN** 新建账户（默认全关）完成连接后调用 `tools/list`
- **THEN** 返回空工具列表

### Requirement: hosts 工具——目标机与能力清单查询
系统 SHALL 提供 `hosts` 工具（入参空对象），返回 agents 注册表中该账户主机白名单内的目标机：主机名、OS、在线状态、能力清单（每项含 tool 名、可执行文件路径、可选版本）。能力清单 SHALL 来自 agent 注册时 `shutil.which` 的实测探测结果，SHALL NOT 由壳静态猜测。账户未开启 `hosts` 时该工具不出现在 tools/list；未授权主机 SHALL NOT 出现在该账户的返回中。

#### Scenario: 列出已注册目标机与能力
- **WHEN** 账户 T（hosts 开启、主机白名单含 win-build-01）调用 `hosts`
- **THEN** 返回包含 win-build-01 的条目，含 os="windows"、status 与能力清单（如 pwsh/cmd/python/git 的路径与版本）；白名单外的已注册目标机不出现

#### Scenario: 离线目标机仍列出但状态标注
- **WHEN** 某白名单内目标机心跳超时被标记 offline 后账户调用 `hosts`
- **THEN** 该机仍返回，status="offline"，B 机可据此判断不可派活

#### Scenario: 未开启 hosts 的账户不可见
- **WHEN** 账户 T 未开启 `hosts` 工具
- **THEN** T 的 tools/list 不含 hosts，直接构造调用返回 `PERMISSION_DENIED`

### Requirement: 能力路由
壳收到带 `host` 参数的调用 SHALL 依序校验：① host 在 agents 注册表中存在；② 该机 status=online（心跳未超时）；③ host 在账户主机白名单内（权限层已查，此处防御性复查）；④ 若请求含 `tool` 参数，该 tool 在该机能力清单内。任一不满足 SHALL 返回 `EXEC_ERROR`（附具体原因：unknown host / agent offline / unsupported tool on host），审计 error，SHALL NOT 向 agent 派活。

#### Scenario: 未知主机被拒
- **WHEN** 账户调用 `proc_exec {host:"no-such-host", command:"x"}`
- **THEN** 返回 `EXEC_ERROR`（含"未知主机"描述），审计 error，SHALL NOT 落 denied（执行错误而非权限拒绝），请求未出壳

#### Scenario: 离线目标机不派活
- **WHEN** 目标机 win-build-01 被标记 offline，账户对其调用 `fs_list`
- **THEN** 返回 `EXEC_ERROR(agent offline)`，审计 error，壳未发起对该机的 HTTP 请求

#### Scenario: 解释器不在能力清单被拒
- **WHEN** 目标机能力清单不含 node，账户调用 `proc_exec {host:"win-build-01", tool:"node", command:"app.js"}`
- **THEN** 返回 `EXEC_ERROR(unsupported tool on host)`，审计 error，未派活

### Requirement: 解释器参数化（tool 参数）
`proc_exec` 与 `proc_start` SHALL 接受可选 `tool` 参数（枚举：pwsh | cmd | python | bash | git | node）；壳 SHALL 将其透传给 agent，agent SHALL 按解释器构造执行形态（pwsh：`powershell.exe -Command` 或 `pwsh -File|-Command`；cmd：直接 shell 执行；python：`python -c`；其余按对应可执行文件调用）。未指定 tool 时 SHALL 使用目标机默认解释器（Windows 为 pwsh，无 pwsh 时 cmd）。PowerShell 为 Windows 一等解释器，其命令文本 SHALL 同样经过壳拦截器与 agent 复核。

#### Scenario: pwsh 命令到达 Windows 目标机
- **WHEN** 账户 T 调用 `proc_exec {host:"win-build-01", tool:"pwsh", command:"Get-Process | Select-Object -First 5"}`
- **THEN** 命令经 agent 以 PowerShell 执行，壳返回 `{exit_code, stdout, stderr, truncated}`，stdout 含进程列表

#### Scenario: 缺省 tool 使用目标机默认解释器
- **WHEN** 账户 T 调用 `proc_exec {host:"win-build-01", command:"echo hello"}`（未传 tool）
- **THEN** 按 win-build-01 默认解释器（pwsh 或 cmd）执行成功，返回 stdout 含 hello

#### Scenario: 拦截器覆盖 pwsh 形态
- **WHEN** 账户 T（HIGH=block）调用 `proc_exec {host:"win-build-01", tool:"pwsh", command:"Remove-Item -Recurse -Force D:\\x"}`
- **THEN** 命中 CRITICAL 规则被拦截（`COMMAND_BLOCKED`），未派活到 agent（详见 dangerous-command-interceptor）

#### Scenario: 非法 tool 枚举被拒
- **WHEN** 账户调用 `proc_exec {host:"win-build-01", tool:"cmd /c del", command:"x"}`
- **THEN** 壳返回参数校验错误（tool 不在枚举内），审计 error，未派活

### Requirement: 同步执行（proc_exec）
`proc_exec` SHALL 同步等待执行完成，`timeout_s` 参数上限 120 秒（缺省 120）；agent 侧超时 kill 进程并返回超时标记。返回 SHALL 为 `{exit_code, stdout, stderr, truncated}` 同构结构。Windows 控制台输出（GBK/UTF-8 混杂）SHALL 经显式编码处理（agent 按目标机代码页解码、`errors="replace"` 保底），SHALL NOT 因解码异常丢失返回结构。

#### Scenario: 同步命令往返
- **WHEN** 账户 T 调用 `proc_exec {host:"win-build-01", tool:"pwsh", command:"hostname"}`
- **THEN** 返回 exit_code=0 且 stdout 含该目标机主机名

#### Scenario: 同步超时被 kill
- **WHEN** 账户 T 调用 `proc_exec {host:"win-build-01", command:"Start-Sleep 300", timeout_s:5}`
- **THEN** 约 5 秒后返回（exit_code 非 0 或超时标记），agent 侧进程被 kill，无僵尸残留

#### Scenario: 中文输出不损坏
- **WHEN** 账户 T 调用 `proc_exec {host:"win-build-01", tool:"cmd", command:"echo 中文输出测试"}`
- **THEN** 返回 stdout 经解码后"中文输出测试"可读（或含显式替换标记），不抛解码异常，出参结构完整

### Requirement: 异步作业模式（proc_start / proc_status）
`proc_start` SHALL 不阻塞返回 `job_id`；作业输出落 **agent 侧** `jobs/<job_id>.log`，壳按其持有的偏移量增量拉取。`proc_status` SHALL 支持 action：`status`（作业状态）、`log`（按 log_offset 增量拉日志，返回 log_chunk + next_offset）、`result`（终态取完整输出与退出码）、`cancel`（kill 作业进程树）。作业总超时默认 120 分钟（可配），超时由 agent 侧强制 kill 并落 `killed_timeout` 终态，壳拉到终态后落审计。每账户并发作业数 SHALL 有上限（默认 3），超限的 `proc_start` SHALL 拒绝并返回明确错误。作业状态事实 SHALL 存于 agent 侧（壳不持久化作业状态，壳重启不丢作业）。

#### Scenario: 异步作业全流程
- **WHEN** 账户 T 调用 `proc_start {host:"win-build-01", tool:"pwsh", command:"sleep 等效长任务"}` 得 job_id J，随后按 action=log 以递增 offset 轮询两次，再 action=result
- **THEN** log 轮询每次仅返回自上次 offset 的新增内容且 next_offset 单调递增；作业结束后 result 返回完整输出与 exit_code；审计中 start 与历次 status 记录 job_id 均为 J

#### Scenario: 取消作业
- **WHEN** 账户 T 对运行中的 job J 调用 `proc_status {action:"cancel"}`
- **THEN** agent kill 该作业进程树，状态转 cancelled，后续 log 拉取返回 done=true，审计记录取消事件（job_id=J）

#### Scenario: 作业总超时强制终止
- **WHEN** 某作业运行超过配置的总超时（默认 120 分钟）
- **THEN** agent 侧计时器 kill 该进程，状态转 killed_timeout，壳拉取到该终态后审计记录含超时标记

#### Scenario: 每账户并发作业上限
- **WHEN** 账户 T 已有 3 个 running 作业，再调用 `proc_start`
- **THEN** 返回拒绝（并发作业数达上限），已运行作业不受影响；其他账户作业数不受 T 影响

#### Scenario: 壳重启作业不丢
- **WHEN** 某作业运行中壳服务重启，重启后账户对该 job 调用 `proc_status {action:"status"}`
- **THEN** agent 侧返回真实状态（running 或终态），作业进程未因壳重启而中断

#### Scenario: 长作业不阻塞他人
- **WHEN** 账户 A 的 proc_start 作业在目标机上运行 30 秒期间，账户 B 发起 `fs_list`
- **THEN** B 的调用正常快速返回，不受 A 的作业影响

### Requirement: 文件工具保真与约束
`file_read` SHALL 单次上限 1MB（超出 truncated=true），内容以 base64 或文本返回；`file_write` SHALL 默认不覆盖（目标已存在时返回 `EXISTS_NO_OVERWRITE`），`overwrite:true` 覆盖并返回 written_bytes。两工具 SHALL 受账户路径白黑名单约束（壳侧）与 agent 路径边界复核（agent 侧）。

#### Scenario: 跨机读写文件
- **WHEN** 账户 T（rw、路径白名单含 `D:\data`）对 win-build-01 先 `file_write {path:"D:\\data\\a.txt", content:"x"}` 再 `file_read {path:"D:\\data\\a.txt"}`
- **THEN** 写返回 written_bytes=1，读返回内容 x，两侧审计各一条

#### Scenario: 默认不覆盖
- **WHEN** 目标文件已存在，账户 T 调用 `file_write`（未传 overwrite）
- **THEN** 返回 `EXISTS_NO_OVERWRITE`；加 `overwrite:true` 后成功

### Requirement: agent 侧复核拒绝的呈现
壳 SHALL 将 agent 复核拒绝（HTTP 层被 agent 以复核原因拒绝）归一为 `PERMISSION_DENIED`，rule_hit SHALL 标注来源为 `agent-recheck`，审计落 denied。该结果 SHALL 与壳自身权限拒绝可区分（rule_hit 来源字段不同）。

#### Scenario: agent 复核拒绝可归因
- **WHEN** 账户 T 调用通过壳校验但命中 agent 侧命令黑名单
- **THEN** 返回 `PERMISSION_DENIED`，rule_hit 含 `agent-recheck` 与 agent 返回的拒绝原因，审计 denied

### Requirement: 断线重连与并发
SSE 连接断开后 B 机 SHALL 能自动重连并恢复会话；多个账户 SHALL 能同时保持连接且调用互不干扰；不同账户对**不同目标机**的调用 SHALL 能并发进行（壳 async 并发派活）。

#### Scenario: 重连恢复
- **WHEN** hub 机服务重启或网络闪断后，B 机 WorkBuddy 自动重试
- **THEN** SSE 重新建立，后续工具调用成功（服务重启后的会话重建属预期行为）

#### Scenario: 跨目标机并发
- **WHEN** 账户 A 对 win-build-01 执行 `proc_exec`（约 3 秒）期间，账户 B 对 win-ci-02 执行 `fs_list`
- **THEN** 两个调用并发完成，互不阻塞（壳 async 事件循环并发派活）

### Requirement: 服务端全链路强制
所有工具调用 SHALL 在服务端依序经过：Basic 鉴权 → 账户权限校验（工具开关→主机→tool 能力→路径/命令规则→读写等级）→ 高危拦截器 → 能力路由 → agent 复核 → 执行。任一环节失败 SHALL 按其错误约定返回并落审计（denied/blocked/error），SHALL NOT 到达下一环节。服务端 SHALL NOT 依赖客户端声明的任何权限信息。

#### Scenario: 直接构造越权调用被拒
- **WHEN** 账户 T 未开启 `proc_exec`，绕过 tools/list 直接构造 `tools/call proc_exec`
- **THEN** 返回 `PERMISSION_DENIED`，审计 denied，请求未出壳

#### Scenario: 高危命令在派活前被拦
- **WHEN** 账户 T 已开启 `proc_exec`，调用 `proc_exec {command:"rm -rf /tmp/x"}`
- **THEN** 权限层通过（假设白名单允许 rm）但拦截器返回 `COMMAND_BLOCKED`，审计 blocked，请求未到达 agent
