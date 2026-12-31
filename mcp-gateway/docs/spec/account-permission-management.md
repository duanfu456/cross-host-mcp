# account-permission-management 能力规格

> v3.1 (2026-12-28) Supersedes v3 —— 新增：角色模板+覆盖项（D-v3-7）、来源 IP 白名单（访问控制三要素）、管理页 P2/P3/P3b 交互改版（对应 design §9 v3.1 线框与 Ardot 原型）

## Purpose

提供 hub 机本地 Web 管理页面（5 页：登录页 / 账户管理页 / 权限矩阵编辑页 / 拦截规则页 / 审计查询页）与 HTTP Basic 鉴权体系：管理接入账户的生命周期（创建/启用/禁用/解锁/删除）与每账户独立权限集（七工具开关、目标主机白名单、路径白/黑名单、命令白/黑名单、读写等级、HIGH 级行为），使管理员能在不重启服务的情况下精确控制每个账户能做什么。线框图与交互流见 design §9。

## Requirements

### Requirement: 管理页本地绑定与管理员登录
系统 SHALL 将管理 Web 页面仅绑定于 `127.0.0.1`（默认端口 8766），SHALL 要求管理员账户登录（session cookie）后才能访问任何管理 API，登录连续失败 5 次 SHALL 锁定登录 60 秒。首次启动库中无管理员时 SHALL 生成随机口令打印控制台。

#### Scenario: 内网其他机器无法访问管理页
- **WHEN** B 机（或其他内网主机）对 `http://<hub机IP>:8766` 发起 TCP 连接
- **THEN** 连接被拒绝（端口未对外监听），无法触达任何管理页面或 API

#### Scenario: 管理员登录失败锁定
- **WHEN** 同一来源连续 5 次 `/api/login` 提交错误口令
- **THEN** 第 6 次起即使口令正确也返回 429，60 秒后恢复

#### Scenario: 首次启动获取管理员凭据
- **WHEN** 服务首次启动且库中无管理员账户
- **THEN** 服务创建 `admin` 账户并生成随机口令打印到控制台（含"请保存"提示），库中落 bcrypt 哈希而非明文

### Requirement: MCP 端点 HTTP Basic 鉴权
壳的 MCP 端点（:8765）SHALL 采用 HTTP Basic 风格鉴权（标准 `Authorization: Basic` header 或 URL query 等价形式），SSE 连接与每次 JSON-RPC 消息 SHALL 均重新校验：账户存在、bcrypt 口令匹配、`enabled=true`、未处于锁定期。校验失败 SHALL 返回 401（连接期）或 `AUTH_FAILED` / `ACCOUNT_LOCKED` 错误（消息期）。口令 SHALL 以 bcrypt 哈希存储，SHALL NOT 存明文。

#### Scenario: 有效凭据建立 SSE 连接
- **WHEN** B 机携带有效且启用账户的凭据请求 `GET http://<hubIP>:8765/sse?auth=<base64(u:p)>`
- **THEN** SSE 连接建立，返回 MCP endpoint 事件，后续 MCP 消息正常交换

#### Scenario: 错误口令被拒
- **WHEN** B 机携带不存在或口令错误的凭据请求 `/sse`
- **THEN** 返回 401，连接不建立；审计记录一条 `denied`（tool_name=`connect`，含 client_ip）

#### Scenario: 每条消息重验——禁用即时生效
- **WHEN** 账户已建立 SSE 连接并保持，管理员将该账户 `enabled` 置为 false
- **THEN** 该账户后续的每条 JSON-RPC 消息立即返回 `AUTH_FAILED`，无需等连接断开或重连

#### Scenario: 口令哈希不可逆
- **WHEN** 检查 accounts 表任意行
- **THEN** password_hash 为 bcrypt 格式（`$2b$` 前缀），全库与全部日志中不存在口令明文

### Requirement: 账户生命周期管理
系统 SHALL 支持创建、启用/禁用、删除账户，并提供解锁操作。创建时 SHALL 支持初始权限模板（全关默认 或 复制现有账户权限集）；口令 SHALL 即时 bcrypt 哈希入库；列表查询 SHALL 返回 username、enabled、锁定态与剩余锁定时间、created_at、last_used_at 与权限摘要（x/7 工具 + 读写等级），SHALL NOT 返回口令哈希或明文。

#### Scenario: 创建账户（全关模板）
- **WHEN** 管理员在管理页创建账户 "b-workbuddy" 并设定口令（模板选全关）
- **THEN** 响应成功；之后任何查询均无法取回口令（哈希或明文）；新账户默认所有工具 `allowed=false`、主机白名单为空

#### Scenario: 创建账户（复制现有账户模板）
- **WHEN** 管理员创建账户 "ci-bot" 时模板选择复制 "b-workbuddy" 的权限集
- **THEN** 新账户 permissions_json 与被复制账户当前值一致（含工具开关/主机/路径/命令清单），口令独立

#### Scenario: 解锁被锁定的 MCP 账户
- **WHEN** 某 MCP 接入账户因连续失败 5 次进入 60 分钟锁定，管理员对其执行解锁
- **THEN** `failed_attempts` 清零、`locked_until` 清空，该账户下一次调用立即被放行（凭据正确时）

#### Scenario: 删除账户
- **WHEN** 管理员删除某 MCP 接入账户
- **THEN** 该账户及权限集从库中移除，后续使用其凭据的请求返回 `AUTH_FAILED`；该账户历史审计记录保留

### Requirement: 失败锁定
MCP 端点对同一账户的鉴权失败（口令错误）SHALL 计数：连续失败 N 次（默认 N=5）SHALL 锁定该账户 M 分钟（默认 M=60）。锁定状态 SHALL 持久化（服务重启不清零），锁定期间凭据正确也 SHALL 拒绝。成功鉴权 SHALL 清零计数。

#### Scenario: 连续失败触发锁定
- **WHEN** 使用账户 "b-workbuddy" 的正确用户名+错误口令连续请求鉴权 5 次
- **THEN** 第 5 次后账户进入锁定，第 6 次即使口令正确也返回 `ACCOUNT_LOCKED`（附剩余锁定秒数）

#### Scenario: 锁定跨重启有效
- **WHEN** 账户处于锁定期，重启壳服务
- **THEN** 锁定状态从库中恢复，锁定账户在原定到期时间前仍被拒

#### Scenario: 成功后计数清零
- **WHEN** 账户失败 3 次后用正确口令成功鉴权，随后再失败 4 次
- **THEN** 不触发锁定（计数在成功时清零，连续失败需从零重新累计）

### Requirement: 角色模板与覆盖项（v3.1 权限模型，D-v3-7）
账户权限 SHALL 采用「角色模板 + 覆盖项」两层模型：账户 permissions_json 含 `role` 字段引用模板（null=完全自定义）；**有效权限 = 模板基线 ∪ 覆盖项**，覆盖项只存与模板的差异维度。系统 SHALL 内置 4 个预置模板并首启种子入库：readonly（只读巡检：fs_list/file_read/proc_status/hosts，ro）/ builder（构建调试：6/7 工具，rw，命令白 git·python·npm·pwsh）/ deployer（部署运维：7/7，rw，HIGH=block）/ admin-cli（完全信任：7/7，HIGH=allow，仍过 CRITICAL 拦截）。内置模板 SHALL 可编辑（响应含影响账户数供确认）但 SHALL NOT 可删除；自建模板 SHALL 必须从现有模板复制起步；删除被引用的自建模板 SHALL 返回 409。权限（角色切换/覆盖项/模板修改）变更 SHALL 立即生效。

#### Scenario: 三步建户后立即可用（零矩阵操作）
- **WHEN** 管理员新建账户 T：用户名+口令+选 readonly 模板（未填 IP 白名单=不限来源）
- **THEN** T 立即可以 file_read 读取文件（按模板基线），proc_exec 被拒（模板未开），全程未打开任何权限矩阵编辑器

#### Scenario: 切换角色重置覆盖
- **WHEN** 账户 T（readonly+1 条覆盖）被切换为 builder，确认弹窗提示"将重置该账户的自定义覆盖项"
- **THEN** overrides 清空，T 的有效权限变为 builder 基线，下一调用即按新权限校验

#### Scenario: 模板修改全局生效
- **WHEN** 管理员编辑 builder 模板命令白名单追加 `dotnet`（弹窗提示"将影响 1 个继承账户"）
- **THEN** 确认后所有继承 builder 的账户立即可以执行 dotnet 命令，无需逐账户操作

#### Scenario: 内置模板不可删除
- **WHEN** 管理员尝试删除内置模板 readonly
- **THEN** API 返回 403/409（内置禁止删除），仅提供"复制为新模板"路径

#### Scenario: 删除引用中的自建模板被拒
- **WHEN** 管理员删除被 1 个账户引用的自建模板 stg-dep
- **THEN** API 返回 409，提示先切换引用该模板的账户

### Requirement: 每账户权限配置（覆盖项与自定义）
系统 SHALL 允许在模板基线之上为账户添加覆盖项：① 七个工具（fs_list / file_read / file_write / proc_exec / proc_start / proc_status / hosts）的开关；② 目标主机白名单（agents 注册表主机名列表）；③ 来源 IP 白名单（见下）；④ 文件路径白名单与黑名单；⑤ 命令白名单与黑名单；⑥ 读写等级（ro/rw）；⑦ HIGH 级拦截行为（block/allow）。覆盖项只存差异维度；删除某覆盖项 SHALL 使该维回退到模板基线。账户 SHALL 可"完全自定义"（role=null，以当前有效权限为起点展开全部七维编辑器），并 SHALL 可随时切回继承（覆盖清空回模板基线）。权限变更 SHALL 立即生效（无需重启或重连）。

#### Scenario: 为账户添加一条路径覆盖
- **WHEN** 管理员在 P3 为继承 readonly 的账户 T 添加覆盖项「路径白名单追加 D:\reports」并保存
- **THEN** T 立即可以读 D:\reports 下文件（模板其他权限不变），账户列表显示"+1 项覆盖"徽标

#### Scenario: 删除覆盖项回退基线
- **WHEN** 管理员删除 T 的该条路径覆盖
- **THEN** T 的路径权限立即回退为 readonly 模板基线（不限或模板定义值），该路径读取按基线判定

#### Scenario: 完全自定义与切回继承
- **WHEN** 管理员将 T 切为"完全自定义"后修改多个维度，再切回"保持继承"
- **THEN** 自定义期间展开七维编辑器且保存生效；切回时覆盖清空、有效权限回到模板基线

#### Scenario: 新建账户默认全拒绝
- **WHEN** 创建一个未关联模板且无自定义权限的账户（role=null 空覆盖）并立即调用任意工具
- **THEN** 调用被拒绝并返回 `PERMISSION_DENIED`（默认拒绝策略生效）

#### Scenario: 未授权主机被拒
- **WHEN** 账户 T 主机白名单仅含 `win-build-01`，T 调用 `proc_exec {host:"win-ci-02", command:"hostname"}`
- **THEN** 调用被拒，规则描述指向"主机不在白名单"，审计 `denied`

#### Scenario: 权限非法输入被拒
- **WHEN** 管理员提交权限配置，其中路径白名单含相对路径 `./data`，或命令白名单含裸 `*`
- **THEN** API 返回 400，配置不落库（路径必须为绝对路径；命令白名单禁止裸 `*`）

### Requirement: 权限校验语义
权限校验 SHALL 在服务端每次 tools/call 时执行，SHALL NOT 信任客户端声明。主机校验 SHALL 在工具校验后、参数校验前执行。路径匹配 SHALL 先查黑名单（命中即拒）再查白名单（不命中即拒），比较 SHALL 使用归一化路径（resolve `..`、统一分隔符、按目标机平台处理大小写）。命令校验 SHALL 默认拒绝：白名单为空即拒绝一切命令，黑名单命中即拒，匹配 SHALL 在注入净化之后进行。`file_write` SHALL 额外要求账户读写等级为 `rw`。

#### Scenario: 黑名单优先于白名单
- **WHEN** 账户 T 白名单含 `D:\data`、黑名单含 `D:\data\backup`，T 调用 `file_read {host:"win-build-01", path:"D:\\data\\backup\\a.txt"}`
- **THEN** 调用被拒，错误规则描述指向黑名单命中，审计 `denied`

### Requirement: 来源 IP 白名单（访问控制三要素：账号+口令+IP）
账户权限集 SHALL 支持 `allowed_ips`（单 IP 或 CIDR 段，如 `192.168.1.50`、`10.0.8.0/24`）；空或缺失 SHALL 表示不限来源。IP 检查 SHALL 先于口令校验（快速失败）：来源 IP 不在白名单时 SHALL 返回 `403 IP_DENIED`，SHALL NOT 计入口令失败锁定计数（防伪造来源者锁死合法账户），审计 SHALL 落 `connect` + `denied`（rule_hit="IP 不在白名单"）。来源 IP SHALL 取直连 RemoteAddr，SHALL NOT 信任 X-Forwarded-For。IP 白名单 SHALL 支持在角色模板层配置（全局生效）与账户覆盖项配置（个体生效）两种层级。IPv4 SHALL 支持 CIDR；IPv6 仅做字符串精确匹配。

#### Scenario: 白名单外 IP 被前置拒绝
- **WHEN** 账户 T 配置 `allowed_ips: ["192.168.1.50"]`，来源为 `192.168.1.77` 的请求携带正确口令发起 SSE 连接
- **THEN** 返回 `403 IP_DENIED`，连接不建立；审计记录 `connect` + `denied`（rule_hit 含"IP 不在白名单"）；该账户 failed_attempts 不增加

#### Scenario: CIDR 段命中放行
- **WHEN** 账户 T 配置 `allowed_ips: ["10.0.8.0/24"]`，来源为 `10.0.8.37` 的请求携带有效凭据
- **THEN** IP 检查通过，进入口令校验，连接正常建立

#### Scenario: 空白名单不限来源
- **WHEN** 账户 T 的 `allowed_ips` 为空数组，来源 IP 为 `172.16.9.9` 的请求携带有效凭据
- **THEN** 不做 IP 检查（不限来源），按口令校验流程正常处理

#### Scenario: IP 白名单非法值被拒
- **WHEN** 管理员提交 `allowed_ips: ["192.168.1.999"]`（非法 IP）或 `"not-an-ip"`
- **THEN** API 返回 400（标准库 ipaddress 解析失败），配置不落库

#### Scenario: 覆盖项配置 IP 白名单
- **WHEN** 管理员在 P3 权限编辑页为继承 readonly 模板的账户 T 添加覆盖项「IP 白名单：10.0.8.0/24」
- **THEN** 保存即生效；T 仅接受该 CIDR 段来源；其余来源被 403 且不计锁定

#### Scenario: 模板层配置 IP 白名单全局生效
- **WHEN** 管理员在角色模板页为 builder 模板配置 `allowed_ips: ["192.168.1.0/24"]` 并保存（影响 1 个继承账户确认弹窗）
- **THEN** 所有继承 builder 的账户立即仅接受该网段来源，无需逐账户操作

#### Scenario: 路径穿越被拦截
- **WHEN** 账户 T 白名单为 `D:\data`，调用 `file_read {host:"win-build-01", path:"D:\\data\\..\\..\\Windows\\win.ini"}`
- **THEN** 归一化后路径为 `C:\Windows\win.ini`（跨盘符按目标机平台语义），不在白名单内，调用被拒

#### Scenario: 命令白名单为空拒绝一切
- **WHEN** 账户 T 开启 `proc_exec` 但命令白名单为空，调用 `proc_exec {command:"dir"}`
- **THEN** 调用被拒（`CMD_DENIED`），即使 `dir` 无危险性

#### Scenario: ro 账户不能写文件
- **WHEN** 账户 T 读写等级为 `ro` 且 `file_write` 开关开启，调用 `file_write`
- **THEN** 调用被拒并返回 `READ_ONLY_ACCOUNT`

### Requirement: 权限变更即时生效
权限或启用状态的变更 SHALL 立即影响后续所有调用。实现 SHALL 保证每次调用从权威存储读取当前权限（或使用带失效机制的缓存），SHALL NOT 依赖"连接建立时快照"。

#### Scenario: 收紧权限立即拦截
- **WHEN** 账户 T 正以白名单 `D:\data` 正常读文件，管理员移除该白名单条目并保存
- **THEN** T 的下一次对该目录下文件的读取被拒

### Requirement: 管理页——登录页（P1）
管理页登录页 SHALL 提供用户名+口令登录表单：提交调 `POST /api/login`，成功种 session cookie 后跳转账户管理页；失败显示"用户名或口令错误"；同一来源连续失败 5 次 SHALL 显示锁定提示与 60 秒倒计时（期间表单不可提交）。登录页 SHALL NOT 提供自助注册入口（管理员唯一，凭据仅来自首启控制台随机口令）。

#### Scenario: 登录成功跳转
- **WHEN** 管理员输入正确凭据点击登录
- **THEN** session cookie 种下，页面跳转到 P2 账户管理页

#### Scenario: 登录锁定倒计时
- **WHEN** 同一浏览器连续 5 次提交错误口令后再次提交
- **THEN** 提示区显示"失败次数过多，已锁定 60 秒"与倒计时，倒计时结束前表单提交被拒（429）

### Requirement: 管理页——账户管理页（P2，v3.1 角色下拉版）
账户管理页 SHALL 展示账户表格（列：用户名 / **角色下拉（行内直改，含覆盖摘要徽标「+N 项覆盖」）** / 启用开关 / 锁定态与剩余分钟 / 最近使用时间 / 行内操作）。行内操作 SHALL 包含：启用/停用、解锁（仅锁定态显示）、删除（二次确认）、权限→（跳转 P3 权限编辑页）。**角色下拉切换 SHALL 弹确认（"切换角色将重置该账户的自定义覆盖项"）后即时生效**。新建账户弹窗 SHALL 含用户名、口令、角色下拉（4 内置+自建）、可选来源 IP 白名单输入（单 IP/CIDR，留空不限）。页面 SHALL 顶部显示访问控制三要素提示条。所有操作 SHALL 即时生效。

#### Scenario: 账户列表渲染与摘要
- **WHEN** 管理员进入账户管理页
- **THEN** 表格显示全部账户：角色名+下拉、有覆盖的账户显示蓝色"+N 项覆盖"小标、锁定中账户显示剩余分钟

#### Scenario: 行内切换角色即时生效
- **WHEN** 管理员把 T 的角色下拉从 readonly 改为 builder 并确认弹窗
- **THEN** `PATCH {role:"builder",overrides:{}}` 成功，T 下一调用即按 builder 基线校验

#### Scenario: 行内停用即时生效
- **WHEN** 管理员点击某账户"停用"
- **THEN** `PATCH /api/accounts/{id} {enabled:false}` 成功，该账户下一条 MCP 消息即 `AUTH_FAILED`

#### Scenario: 删除二次确认
- **WHEN** 管理员点击"删除"
- **THEN** 出现二次确认弹窗，确认后才调 `DELETE /api/accounts/{id}`，误点关闭无副作用

### Requirement: 管理页——权限编辑页（P3，v3.1 基线+覆盖两段式）
权限编辑页 SHALL 采用两段式：① **模板基线只读摘要卡**（工具标签、主机/路径/命令/读写/HIGH 概要、"查看完整基线"抽屉，注明"改模板请去角色模板页"）；② **覆盖项列表**（维度徽标+值+删除，添加覆盖项下拉八类维度：工具开关/主机/路径白/路径黑/命令白/命令黑/读写等级/HIGH 行为/IP 白名单）。页面 SHALL 提供"脱离模板"单选（保持继承=默认；完全自定义=展开 v2 式全功能七维编辑器并以当前有效权限为起点）。保存覆盖 SHALL `PATCH {overrides}` 且**保存即生效**。非法输入（相对路径、裸 `*`、非法 IP）SHALL 前端标红 + 服务端 400 不落库。

#### Scenario: 基线只读不可改
- **WHEN** 管理员在 P3 查看 readonly 账户的模板基线区
- **THEN** 基线控件全部只读（不可勾选/不可增删），仅覆盖项可编辑

#### Scenario: 添加覆盖项即时生效
- **WHEN** 管理员添加覆盖「路径白名单追加 D:\reports」并保存，T 随即读取该目录
- **THEN** 读取放行（模板∪覆盖），全程未重启壳、未重连 SSE

#### Scenario: 相对路径被拒绝
- **WHEN** 管理员在路径白名单输入 `./data` 并提交
- **THEN** 前端标红提示"路径必须为绝对路径"；绕过前端直发 API 返回 400，配置不落库

#### Scenario: 完全自定义展开
- **WHEN** 管理员选择"完全自定义"
- **THEN** 页面展开全部七维编辑器（初值=当前有效权限）；再选"保持继承"时覆盖清空回模板基线

### Requirement: 管理页——角色模板页（P3b，v3.1 新增）
角色模板页 SHALL 展示模板表格（列：模板名/用途/来源徽标 内置-自建/权限摘要/引用计数/操作），操作 SHALL 包含：编辑（内置也可编辑，弹窗提示影响 N 账户）、复制为新模板（唯一新建路径，禁全空白新建）、删除（仅自建，引用中 409）。编辑弹窗 SHALL 复用七维编辑器。模板保存 SHALL 即时全局生效（所有继承账户）。该页 SHALL 作为日常权限管理主入口（原"权限矩阵"导航名替换为"角色模板"）。

#### Scenario: 编辑内置模板全局生效
- **WHEN** 管理员编辑 builder 模板命令白名单追加 `dotnet`，确认"影响 1 个账户"
- **THEN** 保存后该 builder 账户立即可以执行 dotnet（审计可见模板修改 admin 记录）

#### Scenario: 新建必须复制起步
- **WHEN** 管理员点击"新建"
- **THEN** 弹窗要求先选一个来源模板（下拉列出全部模板），确认后生成副本进入编辑；无不选来源的直建路径

#### Scenario: 引用中删除被拒
- **WHEN** 管理员删除被引用的自建模板
- **THEN** 返回 409 与引用账户清单提示；未被引用时删除成功

### Requirement: 管理页——拦截规则页（P4）
拦截规则页 SHALL 展示规则表格（列：pattern / 级别徽标 CRITICAL-HIGH / 描述 / 启用态 / 最近命中次数（可选增强）/ 操作：编辑、启停、删除），提供级别与启用态筛选和"新增规则"入口；新增/编辑弹窗 SHALL 含 pattern 输入、级别单选、描述、启用勾选，服务端 SHALL 先编译正则（编译失败 400 提示"正则编译失败"）。规则增删改启停 SHALL **即时生效**（无需重启）。

#### Scenario: 新增规则即时生效
- **WHEN** 管理员新增一条 HIGH 规则并保存（正则合法）
- **THEN** 无需重启，下一条命中该 pattern 的命令立即被拦截

#### Scenario: 非法正则被拒
- **WHEN** 管理员在弹窗输入非法正则（如 `(unclosed`）提交
- **THEN** 返回 400，提示"正则编译失败"，规则不落库

#### Scenario: 单条规则禁用不影响其余
- **WHEN** 管理员禁用某条 HIGH 规则
- **THEN** 该规则立即退出匹配，其余规则（含全部 CRITICAL）不受影响

### Requirement: 管理页——审计查询页（P5）
审计查询页 SHALL 提供过滤区（账户下拉 + 来源 IP 输入双维度可组合、工具下拉、状态四态多选 ok/denied/blocked/error、目标机下拉、时间范围起止）与结果表（时间倒序、分页），行 SHALL 可展开显示完整命令行、rule_hit（含 agent-recheck 来源标注）、error_message 与耗时。页面 SHALL 提供"清理"入口：弹窗输入截止时间 + 确认词 + 二次确认后才调 `POST /api/audit/purge`。导出 CSV 为可选增强。

#### Scenario: 双维度组合查询
- **WHEN** 管理员设置"账户=b-work 且 IP=192.168.1.50"并查询
- **THEN** 结果同时满足两维度，按时间倒序分页展示

#### Scenario: 行展开看完整命令行
- **WHEN** 管理员展开一条 blocked 记录
- **THEN** 可见完整命令行（截断 2000 语义内）与 rule_hit（规则 id、级别、描述）

#### Scenario: 清理需二次确认
- **WHEN** 管理员点击"清理…"但未输入确认词，或取消弹窗
- **THEN** 不产生任何删除请求；输入确认词并确认后，早于截止时间的记录被删且产生一条 admin 清理审计

### Requirement: 目标机状态入口（agents 视图）
管理页 SHALL 提供目标机（agents）状态视图（可并入导航，作为第 6 入口或账户页侧栏）：列出主机名、OS、在线状态、last_heartbeat、能力清单、版本，并提供手动"禁用"（路由层拒绝派活）与"测试连接"（调 agent /ping）。该视图为只读观测 + 禁用操作，SHALL NOT 提供从管理页直接向 agent 下发执行的功能。

#### Scenario: 目标机列表可见
- **WHEN** 管理员打开目标机视图
- **THEN** 显示全部注册 agent 及其状态/心跳/能力清单（能力来自注册实测，非静态配置）

#### Scenario: 手动禁用目标机
- **WHEN** 管理员对某在线目标机执行"禁用"
- **THEN** 该机 status 转 disabled，随后对它的任何派活返回 `EXEC_ERROR(agent disabled)`，恢复需再次手动启用
