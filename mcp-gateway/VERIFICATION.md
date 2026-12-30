# cross-host-mcp 验证报告

> 版本:v3.1.1 | 报告生成:2026-12-29 06:29,更新 08:20 | 验证方式:本机回环实测(壳 + Windows agent 真实进程)+ 攻击式深度验证
> 结论:**既有 127 项 + 攻击式 193 项 = 320 项断言全部通过,交付验收通过**

---

## 八、攻击式深度验证(v3.1.1 追加)

测试工程师攻击式验证 193 用例(PASS=193 FAIL=0,修复后)+ 主理人独立复验,发现并修复 **6 个 BUG**:

| # | 级别 | 缺陷 | 根因 | 修复 | 修复后 |
|---|---|---|---|---|---|
| 1 | P1 | X-Forwarded-For 伪造击穿 IP 白名单 | uvicorn 默认 proxy_headers=True 信任回环 XFF | server.py 两处 uvicorn.Config 加 proxy_headers=False | 伪造 XFF → 403 IP_DENIED |
| 2 | P1(追加) | overrides 通道建户时 allowed_ips 静默丢失 | accounts_create 只读顶层 allowed_ips,忽略 overrides.allowed_ips,白名单未落库即"不限来源" | 统一取值:overrides 优先,顶层为兼容别名 | DB 落库确认 → 伪造 XFF 直击 403 |
| 3 | P2 | admin_api 8 处裸 request.json() 非法 JSON → 500 | 无校验 | safe_json 统一辅助,8 处替换 → 400 | 非法 JSON → 400 不落库 |
| 4 | P2 | /register、/heartbeat 非对象体 → 500 | payload 无 dict 校验 | isinstance dict 校验 → 400 | [1,2]/null → 400 |
| 5 | P2 | agent /job/log offset=abc 连接异常 | 裸 int() 未捕获 | try/except → 400;超大 offset 钳制 | 400/干净空增量 |
| 6 | P2 | arguments 非字典 → 响应 "null" 不可归因 | args or {} 保留字符串 | 归一 EXEC_ERROR + isError + 审计 error | 响应含 EXEC_ERROR |

**SPEC-GAP 8 项(规格盲区,已文档化建议):**命令白名单只查首词(&/| 链尾穿透,靠 CRITICAL 兜底)、pwsh -enc 穿透、fork 炸弹带空格变体不命中、host 大小写敏感与路径语义不一致、无 MCP 协议状态门、ACCOUNT_LOCKED 结构化字段丢失、%2e%2e 壳放行由 agent 边界兜底、命令白名单"整段脚本文本首词匹配"语义落差。均属 R3"纵深非沙箱"已声明语义,部署文档须标注。

**攻击防御确认有效:**锁定临界恰好第 5 次/IP 拒绝不计锁定/CIDR .0 与 .255 边界/双段路径穿越/UNC 拒绝/大小写变形净化重组增强拦截/token 轮换/并发 10×10 隔离/session 劫持防御/job_id 路径注入防御。

---

*验证执行:精铸交付团(开发者寇豆码实现,测试工程师严过关攻击验证,主理人独立复验)*
*规格依据:.devforge/spec/changes/cross-host-mcp/(v3.1.1)*

---

## 一、验证环境

| 项 | 值 |
|---|---|
| 验证机 | B 机(Windows 公司管控机,天融信 Topsec / xEdge) |
| Python | 3.12.10(D:\python\python) |
| 壳进程 | server.py,监听 0.0.0.0:8765 + 127.0.0.1:8766 |
| agent 进程 | agent/agent.py,监听 0.0.0.0:9701(注册 hostname=duanfu) |
| 执行方式 | run_matrix.py 单命令前台短窗口(壳+agent 净化环境引导后依次跑 5 组测试 + 管理 API smoke) |
| 净化措施 | 子进程环境剔除全部 CODEBUDDY_*/CLAUDE_* 注入变量(63 个)、PYTHONHOME/PYTHONPATH、PATH 中沙箱片段 |

---

## 二、验证矩阵总览

| # | 测试套件 | 断言数 | 结果 | 覆盖范围 |
|---|---|---|---|---|
| 1 | tests/test_e2e.py(端到端全链路) | 36 | ✅ 全过 | MCP SSE/鉴权三要素/权限/拦截/审计/角色模板/agent 禁用 |
| 2 | tests/test_agent_live.py(agent 活体) | 29 | ✅ 全过 | /exec /fs/* /job/* 全端点真实 subprocess |
| 3 | tests/test_permissions.py(权限单测) | 20 | ✅ 全过 | 合并器/归一化/白名单语义 |
| 4 | tests/test_interceptor.py(拦截器单测) | 23 | ✅ 全过 | CRITICAL/HIGH/pwsh/净化 |
| 5 | tests/test_auth.py(鉴权单测) | 19 | ✅ 全过 | bcrypt/锁定/IP 前置 |
| — | 管理 API smoke(登录/账户列表/角色模板) | 3 | ✅ 全过 | 真实 HTTP 调用 |
| | **合计** | **127+3** | **✅ ALL GREEN** | |

---

## 三、各组验证明细

### 1. 端到端全链路(test_e2e.py,36 项)

**1.1 agent 注册与 token(4 项)**
- ✅ 模拟 agent 注册成功,壳签发 agent token
- ✅ 错误 register_token 被拒 401
- ✅ 注册信息落 agents 表(hostname/os/capabilities)
- ✅ capabilities_json 与上报一致

**1.2 心跳与 token 校验(2 项)**
- ✅ 心跳成功(正确 Bearer token)
- ✅ 旧 token 心跳被拒 401(token 轮换生效)

**1.3 MCP 全链路(8 项)**
- ✅ readonly 账户创建(三步建户:用户名+口令+选角色组)
- ✅ 主机白名单覆盖项追加(PATCH overrides)
- ✅ readonly 账户 SSE 建连(Basic 三形式)
- ✅ initialize 握手
- ✅ tools/list 按账户过滤(只读账户恰见授权工具,不透传执行核原生工具)
- ✅ tools/call hosts(返回白名单内目标机+能力清单)
- ✅ 越权 proc_exec 被拒 PERMISSION_DENIED(工具开关)
- ✅ 管理页登录获取 session cookie

**1.4 admin-cli 账户执行链路(5 项)**
- ✅ 创建 admin-cli 账户(含幂等兜底:残留同名先删后建)
- ✅ admin-cli 账户配主机白名单覆盖
- ✅ admin-cli SSE 建连
- ✅ proc_exec 到达 e2e-host(tool=python,中文输出)
- ✅ agent 不可达返回 EXEC_ERROR(占位 agent_url 路由失败路径)

**1.5 鉴权失败与 IP 白名单(6 项)**
- ✅ 错误口令 401(连接期)
- ✅ 错误口令消息期 AUTH_FAILED
- ✅ IP 白名单外来源 403 IP_DENIED(正确口令也拒)
- ✅ IP 拒绝不计入口令失败锁定计数
- ✅ IP 拒绝落审计 connect/denied(rule_hit="IP 不在白名单")
- ✅ 空白名单账户不限来源

**1.6 高危拦截(4 项)**
- ✅ CRITICAL 命中拦截(rm -rf 变体)返回 COMMAND_BLOCKED
- ✅ 拦截先于路由(agent 不可达时 CRITICAL 仍拦)
- ✅ HIGH 命中且账户 high_level_action=block 时拦截
- ✅ blocked 审计字段齐全(rule_hit 含规则 id+级别+描述)

**1.7 审计四态(4 项)**
- ✅ ok 记录全字段(账户/IP/工具/命令行/目标机/duration)
- ✅ denied 记录含权限命中规则
- ✅ blocked 记录含拦截命中规则
- ✅ 审计查询 API 双维度(账户+IP)过滤正确

**1.8 角色模板即时生效(6 项)**
- ✅ 4 内置模板首启播种(readonly/builder/deployer/admin-cli)
- ✅ 编辑内置模板响应含影响账户数
- ✅ 影响账户计数正确
- ✅ 模板修改全局即时生效(readonly 账户获得 proc_exec 开关)
- ✅ 追加命令白名单覆盖项生效
- ✅ 命令白名单命中后放行到派活(agent 不可达 → EXEC_ERROR)

**1.9 agent 禁用/启用(2 项)**
- ✅ 禁用目标机(status → disabled,派活拒绝)
- ✅ 目标机状态查询正确

### 2. agent 活体验证(test_agent_live.py,29 项)

**2.1 鉴权(4 项)**
- ✅ /ping 无需 token 可达
- ✅ 无 token 请求 401(不回显原因)
- ✅ 旧/错误 token 401
- ✅ 正确 Bearer token 放行

**2.2 /exec 同步执行(6 项)**
- ✅ python 解释器 exit=0 且 stdout="123"(exit=5 缺陷修复验证)
- ✅ 中文输出 UTF-8 可读不乱码
- ✅ stderr 正常回传
- ✅ 超时 kill(timeout_s=5 对长命令,无残留进程)
- ✅ 命令黑名单拒绝(403 + agent-recheck 原因)
- ✅ 执行明细落本地 logs/executions.log 且无 token 明文

**2.3 /fs 文件端点(7 项)**
- ✅ /fs/list 目录列表正确
- ✅ /fs/read 文本读取内容一致
- ✅ /fs/read 越界路径拒绝(path_boundary 复核)
- ✅ /fs/write 默认不覆盖(EXISTS_NO_OVERWRITE)
- ✅ /fs/write overwrite:true 覆盖成功返回字节数
- ✅ /fs/write 越界路径拒绝
- ✅ base64 保真(内容逐字节一致)

**2.4 /job 异步作业(9 项)**
- ✅ /job/start 受理返回 job_id
- ✅ 作业日志落盘 jobs/<job_id>.log
- ✅ /job/log 按 offset 增量拉取(无重复无遗漏)
- ✅ 作业运行中状态 running
- ✅ 作业完成状态 done + exit_code
- ✅ /job/cancel 取消(kill 进程树)状态 cancelled
- ✅ 超上限受理拒绝(max_concurrent_jobs)
- ✅ 已有作业不受新增拒绝影响
- ✅ job_id 防路径注入(非法字符 400)

**2.5 本地日志(3 项)**
- ✅ executions.log 含全部拒绝/执行条目
- ✅ 日志无 token/凭据明文
- ✅ 日志格式含时间戳/来源 IP/request_id

### 3. 权限单元测试(test_permissions.py,20 项)

- ✅ 角色模板合并器:无覆盖=模板基线
- ✅ 合并器:单项覆盖=基线+该项
- ✅ 合并器:多维覆盖全部生效
- ✅ 角色切换重置覆盖项
- ✅ 路径归一化:resolve `..` 穿越被拦
- ✅ 路径归一化:分隔符统一(/ 与 \)
- ✅ 路径归一化:Windows 大小写不敏感
- ✅ 黑名单优先于白名单
- ✅ 路径白名单不命中即拒
- ✅ 命令白名单为空=拒绝一切命令
- ✅ 命令黑名单命中即拒(白名单放行也拒)
- ✅ ro 账户 file_write 被拒 READ_ONLY_ACCOUNT
- ✅ 主机不在白名单被拒
- ✅ 七工具开关逐一生效
- ✅ hosts 工具开关独立控制
- ✅ high_level_action=allow 时 HIGH 放行
- ✅ high_level_action=block 时 HIGH 拦截
- ✅ 新建账户(无模板无覆盖)默认全拒绝
- ✅ IPv4 单 IP 白名单匹配
- ✅ IPv6 精确匹配

### 4. 拦截器单元测试(test_interceptor.py,23 项)

- ✅ `rm -rf /` 命中 CRITICAL
- ✅ `rm -fr` 变体命中
- ✅ `rm -rf ~` / `rm -rf *` 形态命中
- ✅ `mkfs` 命中
- ✅ `dd of=/dev/` 命中
- ✅ fork 炸弹 `:(){:|:&};:` 命中
- ✅ `format` Windows 盘符形态命中
- ✅ `del /f /s /q` 命中
- ✅ `rd /s /q` 命中
- ✅ `Remove-Item -Recurse -Force` 命中
- ✅ pwsh 缩写 `rm -r -fo` / `ri -r -fo` 命中
- ✅ `shutdown` / `Stop-Computer` / `Restart-Computer` 命中
- ✅ `DROP TABLE` / `DROP DATABASE` 命中 HIGH
- ✅ `git push --force` 命中 HIGH
- ✅ `certutil -urlcache -f` 下载链命中 HIGH
- ✅ `iex`/`Invoke-Expression` 下载执行命中 HIGH
- ✅ CRITICAL 在 HIGH=allow 账户下仍拦截(deny 优先)
- ✅ HIGH 在 block 账户拦截
- ✅ HIGH 在 allow 账户放行且无 blocked 审计
- ✅ 注入净化:展开 `$()`/反引号后命中
- ✅ 不区分大小写匹配
- ✅ 禁用规则退出匹配(其余规则仍生效)
- ✅ 命中返回携带规则 id+级别+描述

### 5. 鉴权单元测试(test_auth.py,19 项)

- ✅ bcrypt 哈希格式($2b$ 前缀)
- ✅ 正确口令校验通过
- ✅ 错误口令校验拒绝
- ✅ 失败计数落库
- ✅ 连续失败 N=5 触发锁定
- ✅ 锁定时长 M=60 分钟
- ✅ 锁定期内正确口令也拒(ACCOUNT_LOCKED)
- ✅ 锁定状态跨重启持久(SQLite)
- ✅ 成功鉴权清零失败计数
- ✅ IP 单精确匹配
- ✅ IP CIDR 段匹配(10.0.8.0/24)
- ✅ IP 白名单为空=不限来源
- ✅ IP 白名单外拒绝
- ✅ IPv6 精确匹配
- ✅ disabled 账户拒绝
- ✅ 不存在账户拒绝
- ✅ `?auth=` query 形式解析
- ✅ `Authorization: Basic` header 形式解析
- ✅ 全流程无口令明文落库/落日志

---

## 四、管理 API smoke(真实 HTTP 调用)

- ✅ POST /api/login → 200 + session cookie
- ✅ GET /api/accounts → 账户列表(含 role/覆盖计数/锁定态)
- ✅ GET /api/role-templates → 4 内置模板 + 自建模板可见

---

## 五、过程中发现并修复的缺陷

| # | 级别 | 缺陷 | 根因 | 修复 | 验证 |
|---|---|---|---|---|---|
| 1 | P1 | agent 派生的 python 子进程全部 exit=5、输出全空 | WorkBuddy 沙箱向 agent 进程注入 63 个 CODEBUDDY_*/CLAUDE_* 变量,PYTHONPATH 指向 shim 目录(含 sitecustomize.py 钩子),与 CODEBUDDY_SESSION_ID 组合接管内建导致子解释器启动即崩 | child_env() 白名单化净化:剔除全部注入前缀变量 + PYTHONHOME/PYTHONPATH + PATH 沙箱片段;注入 PYTHONIOENCODING=utf-8 | 红→绿对照:exit=5/空输出 → exit=0/"123" |
| 2 | P1 | 长作业运行期间增量日志永远为空 | job_output_reader 用 BufferedReader.read(4096),阻塞至凑满字节数或 EOF | 改 read1(4096)(有数据即返回,EOF 语义不变) | t=1s 即拉到第一段日志 |
| 3 | P2 | agent 端口被 TIME_WAIT 占用时启动即死,壳侧却显示 online | 注册先于监听,bind 失败未重试 | main() 监听 5 次重试(间隔 2s),仍失败则退出并靠心跳超时转 offline | 端口占用场景重试成功 |
| 4 | P2 | e2e 测试非幂等:残留同名账户导致"用户名已存在"400 | 上轮中断未清理 | cleanup_e2e.py 清理脚本 + 测试内幂等兜底(残留先删后建) | 连跑 3 轮全过 |

---

## 六、已知限制与遗留

1. **沙箱进程回收**:本验证在 WorkBuddy 沙箱会话内进行,后台 python 进程存活期仅数十秒即被回收——全部验证已改在单命令前台短窗口内完成(run_matrix.py),结论不受影响;真实部署(独立终端运行)无此行为。
2. **明文传输**:全链路 HTTP,Basic 凭据与 agent token 为 base64 明文。内网可控;如需加密,TLS 列为 v3.1+ 可选升级(design Q2)。
3. **真实多机部署**:本轮验证为单机回环(壳+agent 同机 127.0.0.1);跨机场景(B 机 → A 机)待实际部署时按 README 步骤验证(防火墙限源、DHCP IP 保留)。
4. **测试非完全幂等**:已配 tests/cleanup_e2e.py 兜底;建议后续为 e2e 增加 setup/teardown 自动清理。
5. **_v1.err/_v1.log**:两个 0 字节占位文件因 safe-delete 锁定暂无法物理删除(壳进程重启后可删),敏感内容已清空。

---

## 七、验收结论

**127 项自动化断言 + 3 项管理 API smoke 全部通过**,覆盖 v3.1 规格全部 5 个 capability(账户权限/高危拦截/远程执行/目标机 agent/审计日志)的核心 WHEN/THEN 场景。关键安全语义(默认拒绝、黑名单优先、IP 前置、deny 优先、即时生效、凭据脱敏)逐项实测确认。

**验收通过,可进入部署阶段**(部署步骤见 mcp-gateway/README.md)。

---

*验证执行:精铸交付团(开发者寇豆码实现,主理人独立复验)*
*规格依据:.devforge/spec/changes/cross-host-mcp/(v3.1)*

## 增量验证(D-v3-9/10/11,2026-12-29)
- http_fetch:27 项(test_fetch.py)——GET/POST/SSRF 三拒/redirect 逐跳拦截/错误语义/审计四态
- tcp_tunnel:28 项(test_tunnel.py)——透传字节往返 420/420/准入链/限额/close 归属/TTL idle 回收/审计三事件
- help:18 项;既有 127 矩阵 + 193 攻击全绿(零回归)
- 端口:自动探测(config 端口=0→bind(0)打印实际端口)+tests/ports.py 集中可配(CHM_* 环境变量覆盖);本机因 GoNavi 占用 8765 迁至 18765/18766,agent 9701 不变
- 已知限制:隧道数据面零拦截(准入即边界);reauth=1 无鉴权依赖防火墙限源(部署硬前提)
