# target-agent 能力规格

> v3.1 (2026-12-28) Supersedes v3 —— 新增：角色模板+覆盖项权限模型（D-v3-7）、来源 IP 白名单（访问控制三要素：账号+口令+IP）、管理页 P2/P3/P3b 改版（Ardot 原型已出）

## Purpose

在每台 Windows 目标机（P0）上运行的轻量 HTTP agent：纯 Python 标准库实现（`http.server.ThreadingHTTPServer` + `subprocess`，`pathlib` 跨平台就绪，零 pip 依赖，拷贝即用）。负责向壳注册（主机名/OS/能力清单）、心跳保活、接收壳的派活、**独立复核**（token + 命令黑名单 + 路径边界）后以 subprocess 执行、作业落盘（jobs/<job_id>.log）与执行明细日志回传。它是 v3 纵深防御的最后一道闸，也是唯一触碰目标机文件系统与进程的组件。

## Requirements

### Requirement: 零依赖与拷贝即部署
agent SHALL 仅由 `agent.py` 与 `config.json` 组成（运行期生成 `jobs/` 与 `logs/` 目录），SHALL 仅 import Python 标准库模块（http.server / subprocess / pathlib / shutil / threading / json / hashlib / logging 等），SHALL NOT 依赖任何 pip 包。目标机前提 SHALL 仅要求预装 Python 3.8+ 解释器。启动方式 SHALL 为手动 `python agent.py`（读同目录 config.json），可选 schtasks（标注需自测）；SHALL NOT 写注册表 Run、SHALL NOT 进启动文件夹。

#### Scenario: 新目标机部署即用
- **WHEN** 在一台装有 Python 3.8+ 的 Windows 目标机上拷入 agent.py 与填好的 config.json，执行 `python agent.py`
- **THEN** agent 启动并完成向壳注册，全程无任何包安装步骤

#### Scenario: 无第三方 import
- **WHEN** 静态检查 agent.py 的 import 语句
- **THEN** 全部属于 Python 标准库，无 fastapi/flask/requests 等第三方依赖

#### Scenario: 管控机约束合规
- **WHEN** 检查 agent 的安装与常驻方式
- **THEN** 无注册表 Run 写入、无启动文件夹条目；schtasks 仅作为可选方案且文档标注需自测

### Requirement: 注册与 token 签发
agent 启动时 SHALL 向壳 `POST /register` 上报：主机名、OS、能力清单（`shutil.which` 实测探测 python/git/node/pwsh/cmd/powershell 等的可执行路径与版本），并携带 config.json 中的 `register_token`。壳验证 register_token 后 SHALL 签发 **agent token**（随机、单机 scope），agent SHALL 将其存入本机 config.json 并在后续所有请求中使用；重注册 SHALL 使旧 token 失效（壳覆盖 agents 表 token_hash）。register_token SHALL 可在壳侧轮换作废。

#### Scenario: 首次注册成功
- **WHEN** 携带正确 register_token 的 agent 启动并 `POST /register`
- **THEN** 壳返回签发的 agent token，agents 表新增该主机记录（hostname/os/capabilities_json/online），agent 后续请求全部携带该 token 且被接受

#### Scenario: 能力清单来自实测
- **WHEN** 目标机未安装 node，agent 完成注册
- **THEN** 其能力清单不含 node 条目（shutil.which 未找到），壳侧管理页/hosts 工具对该机的能力展示与实测一致

#### Scenario: 错误 register_token 被拒
- **WHEN** agent 携带错误 register_token 请求注册
- **THEN** 注册被拒（401/403），agents 表无新记录，壳日志告警

#### Scenario: 重注册轮换 token
- **WHEN** 同一主机名 agent 重启并重注册
- **THEN** 壳签发新 token 并覆盖旧值，旧 token 的任何请求此后返回 401

### Requirement: 心跳与离线标记
agent SHALL 以可配置间隔（默认 30 秒）向壳 `POST /heartbeat`（携带 agent token）；壳 SHALL 更新 agents 表 last_heartbeat 并维持 status=online。心跳连续缺失超过 3 个周期 SHALL 使壳将该 agent 标记 status=offline。agent 恢复后 SHALL 自动重注册并回到 online。

#### Scenario: 正常心跳维持在线
- **WHEN** agent 运行中心跳按期上报
- **THEN** 管理页目标机列表显示该机 online 且 last_heartbeat 持续刷新

#### Scenario: 掉线被标记
- **WHEN** 目标机断网或 agent 进程被杀，心跳停止超过 3 个周期（默认 90 秒）
- **THEN** 壳将该机标记 offline；期间对其派活返回 `EXEC_ERROR(agent offline)` 而非挂起

#### Scenario: 恢复自动上线
- **WHEN** 离线 agent 所在网络恢复、agent 重启并重注册
- **THEN** status 回到 online，新 token 生效，派活恢复

### Requirement: 请求鉴权（Bearer token）
agent 对 `/exec`、`/job/*`、`/fs/*` 的每个请求 SHALL 校验 `Authorization: Bearer <agent_token>` 与本机 config.json 登记值一致，不一致 SHALL 一律 401 且不执行、不回显任何信息。agent SHALL NOT 接受无 token 请求的任何参数回显。

#### Scenario: 无 token 请求被拒
- **WHEN** 内网某主机直接对 agent `POST /exec`（无 Authorization 头）
- **THEN** 返回 401，命令未执行，响应不含任何环境信息

#### Scenario: 旧 token 失效
- **WHEN** 攻击者持轮换前的旧 token 调用 `/exec`
- **THEN** 401 拒绝（token_hash 已被重注册覆盖）

### Requirement: 执行前独立复核（纵深防御）
agent 在执行任何请求前 SHALL 独立复核：① 命令不命中本机 `command_blacklist`（config.json 维护的本机绝对红线，如 format、reg add HKLM、对 C:\ 的递归删除）；② `/fs/*` 与带 cwd 的执行请求的目标路径不越出本机 `path_boundary` 白名单边界。复核不过 SHALL 拒绝执行并回传拒绝原因（agent-recheck），SHALL NOT 部分执行。复核逻辑 SHALL 独立于壳（不依赖壳下发的规则内容），规则变更 SHALL 通过修改本机 config.json 并重启 agent 生效。

#### Scenario: 命令黑名单复核拒绝
- **WHEN** 壳侧校验放行（账户权限与壳拦截器均通过）但命令含 `format d:`（在 agent command_blacklist 中）
- **THEN** agent 拒绝执行并回传原因，壳落 denied 审计（rule_hit 含 agent-recheck），目标机无该命令执行痕迹

#### Scenario: 路径越界复核拒绝
- **WHEN** 壳侧路径白名单配置过宽（含 `D:\`）而 agent path_boundary 仅允许 `D:\data`，请求读取 `D:\secrets\a.txt`
- **THEN** agent 复核发现路径越界，拒绝执行，回传"路径越界"原因

#### Scenario: 复核独立于壳规则
- **WHEN** 壳侧拦截器被管理员清空（interceptor_rules 全部禁用）
- **THEN** agent 侧 command_blacklist 与 path_boundary 仍然生效（两套规则独立存储于两台机器）

### Requirement: 命令执行（subprocess）
agent SHALL 以 `subprocess` 执行壳派活的命令：按 `tool` 参数构造解释器形态（pwsh：`powershell.exe -Command` / `pwsh -File|-Command`；cmd：直接 shell；python：`python -c`；bash/git/node：对应可执行文件）；同步 `/exec` SHALL 遵守 timeout_s（上限 120 秒，超时 kill）；每请求一线程（ThreadingHTTPServer）处理，SHALL NOT 因单一慢执行阻塞心跳或其他请求。Windows 输出 SHALL 按目标机代码页显式解码（`errors="replace"` 保底），python 子进程 SHALL 注入 `PYTHONIOENCODING=utf-8`。

#### Scenario: 每请求一线程不互堵
- **WHEN** 某同步 `/exec` 正在执行 60 秒长命令期间，壳对其发起 `/job/status` 查询
- **THEN** 查询立即响应（线程模型隔离），不被长命令阻塞

#### Scenario: 超时 kill 无残留
- **WHEN** `/exec` 携带 timeout_s=5 而命令实际需运行 300 秒
- **THEN** agent 在约 5 秒 kill 进程并返回超时标记，任务管理器无残留进程

#### Scenario: GBK 输出可解码
- **WHEN** cmd 子进程输出含中文（GBK 代码页）
- **THEN** agent 解码后回传文本可读或含替换标记，无解码异常中断

### Requirement: 作业落盘与增量日志
`/job/start` 受理的作业 SHALL 将 stdout/stderr 增量写入 agent 侧 `jobs/<job_id>.log`（文件名即 job_id），终态（done/killed_timeout/cancelled）与退出码 SHALL 可查询；作业总超时（config.json `job_timeout_minutes`，默认 120）由 agent 侧计时器强制 kill 并落 `killed_timeout`。`/job/log` SHALL 按请求 offset 返回自该位置起的新增内容与新 offset。并发作业数 SHALL 受 config.json `max_concurrent_jobs`（默认 3）限制，超限受理 SHALL 返回 `accepted=false`。agent 重启后 jobs/ 落盘文件 SHALL 保留（`lost` 之外的历史终态仍可查）。

#### Scenario: 作业日志增量拉取
- **WHEN** 壳以 offset=0 拉取某运行中作业日志后，作业又输出 200 字节，壳再以 next_offset 拉取
- **THEN** 第二次仅返回新增的 200 字节与新 offset，无重复内容

#### Scenario: 作业超时强制终止落终态
- **WHEN** 作业运行超过 job_timeout_minutes
- **THEN** agent kill 进程树，job 状态转 killed_timeout，后续 status 查询返回该终态

#### Scenario: 并发上限受理控制
- **WHEN** agent 已有 max_concurrent_jobs 个 running 作业，收到新 `/job/start`
- **THEN** 返回 accepted=false，壳向账户返回并发上限错误，已有作业不受影响

#### Scenario: agent 重启后终态可查
- **WHEN** 某作业已完成（done），agent 重启，壳查询该 job_id
- **THEN** agent 从 jobs/ 落盘数据返回 done 终态与退出码（进程已不在但文件事实仍在）

### Requirement: 执行明细本地日志与回传
agent SHALL 将每次执行（无论成败）写入本地 `logs/executions.log`（时间/来源 IP/request_id 或 job_id/tool/完整命令/结果），SHALL 在执行响应中回传执行明细（供壳写入审计）；本地日志 SHALL 为纯文本追加写，SHALL NOT 含 token 明文。agent SHALL NOT 将日志主动外发到壳之外的任何地址。

#### Scenario: 本地日志全量留痕
- **WHEN** agent 执行 10 条命令（含被复核拒绝的 2 条）后检查 logs/executions.log
- **THEN** 10 条全部留痕，被拒条目含拒绝原因，且全文无 token 明文

#### Scenario: 明细随响应回传入审计
- **WHEN** 壳收到 agent 的执行成功响应
- **THEN** 壳将该次执行的明细（tool/命令/退出码/耗时）写入审计 ok 记录，审计页可见执行明细来自 agent

### Requirement: 最小暴露面
agent SHALL 仅监听 config.json 指定端口（默认 9701），SHALL NOT 开启任何其他监听端口；SHALL 仅实现本规格 REST 契约中的端点（/ping /exec /job/start /job/status /job/log /job/cancel /fs/list /fs/read /fs/write），SHALL NOT 提供任何 shell 交互、文件删除、进程枚举等契约外能力。

#### Scenario: 单端口监听
- **WHEN** agent 运行中执行 `netstat -ano | findstr <agentPID>`
- **THEN** 仅见 9701（或配置端口）一个 LISTENING

#### Scenario: 契约外端点不存在
- **WHEN** 对 agent 请求未定义路径（如 `/shell`、`/rm`）
- **THEN** 返回 404，无任何执行行为
