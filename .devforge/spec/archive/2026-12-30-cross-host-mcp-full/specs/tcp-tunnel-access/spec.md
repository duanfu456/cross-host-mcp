# tcp-tunnel-access 能力规格

> v3.2 (2026-12-28) 新增 capability（D-v3-11 tcp_tunnel 动态反向隧道）——让 B 机 AI 用自己的浏览器（Playwright）经壳访问目标机网页并截图。配套决策记录见 design.md D-v3-11；漏洞自审见 security-review-v3-9-11.md（第 1/2/3/4/6/7/8 项对策已合入本规格相应 Requirement）。

## Purpose

为 B 机 AI 的浏览器（B 机已有 Playwright）提供到目标机网页的 TCP 通路：AI 调用 `tcp_tunnel` 后，壳指挥目标机 agent 在**目标机本机**对 `127.0.0.1:<port>` 建立隧道连接，壳侧为 AI 开出可访问入口；AI 用浏览器访问该入口即等价于访问目标机本机网页，可完成渲染、截图、交互等 API 级验证（http_fetch）做不到的事。

网络前提：AI（B 机）与目标机全部不通，仅与壳连通。隧道方向：agent 主动向壳发起 TCP 连接（agent 侧已有向壳出站 HTTP 的通道先例），壳侧动态开临时端口承接 AI 入站。

语义边界（用户拍板，两句话）：**开隧道是"指令"，走完整安检**（鉴权/权限开关/host 白名单/目标端口白名单/审计）；**隧道内的字节流是"数据面"，壳与 agent 双向透传、零解析、零拦截**——准入即边界，通过准入检查建立的隧道不再看内容。

## Requirements

### Requirement: tcp_tunnel 工具契约与返回
壳 SHALL 新增 MCP 工具 `tcp_tunnel`（权限矩阵第 9 项，`TOOL_KEYS` 追加），入参：`host`（必填，目标机主机名）、`port`（必填，目标机本机端口整数，1-65535）、`action`（可选，枚举 `open|close|list`，默认 `open`；`close` 携带 `tunnel_id`；`list` 列出当前账户名下活动隧道）。`open` 成功 SHALL 返回 `{tunnel_id, tunnel_url, ttl_seconds, route}`，其中 `route ∈ {direct, via_hub}`、`ttl_seconds` 为该隧道剩余生存秒数（默认 1800）。`tunnel_url` 构造规则见「通告地址」Requirement。tunnel_id SHALL 为不可预测随机串（uuid4 级熵，≥128bit）。

#### Scenario: 开隧道返回完整四元组
- **WHEN** 账户开关已开、端口白名单含 8080，调用 `tcp_tunnel {host: "win-build-01", port: 8080}`
- **THEN** 返回 `{tunnel_id: <32hex>, tunnel_url: "http://<壳地址>:<临时端口>", ttl_seconds: 1800, route: "direct"|"via_hub"}`，且审计落一条 tunnel_open（ok）

#### Scenario: action=close 关闭自己名下隧道
- **WHEN** 调用 `tcp_tunnel {action: "close", tunnel_id: <自己开的 id>}`
- **THEN** 壳通知 agent 关闭对应隧道、壳侧注册表删除该条目、壳临时端口关闭，审计落 tunnel_close（ok）

#### Scenario: close 他人隧道被拒
- **WHEN** 账户 B 尝试 `close` 账户 A 开的 tunnel_id
- **THEN** 返回 `PERMISSION_DENIED`（非本账户隧道），审计 denied，该隧道不受影响

#### Scenario: action=list 只见自己名下
- **WHEN** 账户 A 与 B 各开 1 条隧道后，账户 A 调用 `action=list`
- **THEN** 仅返回 A 的 1 条（tunnel_id/route/ttl/目标 host:port），B 的不出现

### Requirement: 准入控制（指令面完整安检）
`tcp_tunnel` 的 open SHALL 依次通过（任一不过即拒，不产生任何隧道）：
1. 工具开关 `tcp_tunnel` **默认关闭**（既有账户与 4 内置模板种子不追加，默认拒绝）；
2. 目标主机白名单（复用账户 `allowed_hosts` 语义）；
3. 能力路由四查（复用 `scheduler.route_check`，host 存在/online/non-disabled/白名单）；
4. **目标端口白名单**（壳级配置 `tunnel_allowed_ports`，默认**空 = 拒绝一切端口**；管理员配置如 `[80, 443, 3000, 8080, 8081, 5000, 8000]`）；**白名单仅在 `port == 127.0.0.1 语义锚定` 下生效**——agent 一律对 `127.0.0.1:<port>` 建连（见下），无 host 参数可注入；
5. 目标锚定：agent SHALL 恒定对 **`127.0.0.1`**（目标机本机回环）发起隧道连接，工具入参不提供 target/address 维度（自审采纳：阻断隧道被用作内网跳板——隧道终点被协议硬锚定在本机回环，agent 侧实现二次强制）。

准入拒绝归类：1/2 → `PERMISSION_DENIED`（denied）；3 → `EXEC_ERROR`（error）；4 → `PERMISSION_DENIED`（rule 含端口白名单，denied）。

#### Scenario: 端口不在白名单被拒
- **WHEN** `tunnel_allowed_ports=[80,443,8080]`，调用 open port=3389
- **THEN** 返回 `PERMISSION_DENIED`（端口 3389 不在白名单），审计 denied，无任何隧道建立

#### Scenario: 端口白名单默认空时全拒
- **WHEN** 管理员未配置 `tunnel_allowed_ports`（默认空），调用 open port=80
- **THEN** 返回 `PERMISSION_DENIED`（目标端口白名单为空，默认拒绝一切），审计 denied

#### Scenario: 目标锚定不可注入
- **WHEN** 攻击性入参尝试改变隧道终点（工具 schema 无 target 字段；假设未来实现被错误扩展出 target: "192.168.6.99"）
- **THEN** agent 侧仍硬编码 `connect(("127.0.0.1", port))`，隧道终点恒为目标机本机，外网地址不可达（agent 侧忽略/拒绝任何 target 字段）

#### Scenario: 工具开关默认关
- **WHEN** 既有账户未配置 tcp_tunnel 开关，调用 open
- **THEN** 返回 `PERMISSION_DENIED`（工具开关未开启），审计 denied；tools/list 不返回 tcp_tunnel

### Requirement: agent 隧道端点（/tunnel/open、/tunnel/close，动态端口与 TTL 守护）
agent SHALL 新增 `POST /tunnel/open`（Bearer token 鉴权）与 `POST /tunnel/close`。`/tunnel/open` 入参 `{tunnel_id, port, ttl_seconds}`，行为：
- 以 `socket.bind(("127.0.0.1", 0))`（**动态 bind(0)**，用户拍板）向 OS 申请空闲本地端口——本规格中的 bind(0) 指"绑定端口 0 由操作系统分配实际端口"；实际端口从 `getsockname()` 读取后 SHALL 通过 HTTP 响应上报壳（`{accepted: true, agent_port: <实际端口>}`）；
- agent 侧维持**活动隧道表**（内存 `{tunnel_id: {port, expires_at, connection…}}`）；
- **TTL 守护**：每隧道一个守护计时（复用 job_watchdog 模式），到期未续期即关闭本地连接并清理表项（expire）；
- `/tunnel/close` 入参 `{tunnel_id}`：立即关闭本地连接并清理表项。
- agent 与壳之间的隧道数据连接 SHALL 由 agent 主动向壳发起（复用 agent→壳出站可达性；agent 不监听任何新入站端口）。

TTL 到期回收 SHALL 双侧守护：agent 侧关本地连接；壳侧关临时端口与注册表条目，任一侧先到期均生效，双侧各自清理不依赖对方存活。

#### Scenario: 动态端口分配与上报
- **WHEN** agent 收到 /tunnel/open {tunnel_id, port: 8080, ttl_seconds: 1800}
- **THEN** agent 本地 `getsockname()` 返回 OS 分配的非固定端口（每次 open 不同随机值），响应 `{accepted: true, agent_port}`，agent 本机 `netstat` 可见该连接自本机高位随机源端口连向壳（agent 未新增任何 LISTENING 端口）

#### Scenario: TTL 到期 agent 侧自动回收
- **WHEN** 隧道建立后 30 分钟内无任何续期，agent 侧 TTL 守护触发
- **THEN** agent 关闭到 127.0.0.1:port 的连接、清理活动隧道表项、本地日志记 expire；此后壳侧该隧道的透传连接读到 EOF

#### Scenario: /tunnel/close 立即回收
- **WHEN** 壳对 agent 调 /tunnel/close {tunnel_id}
- **THEN** agent 立即关闭本地连接并清理表项，返回 {closed: true}；已建立的数据连接对端读到连接关闭

#### Scenario: agent 零依赖
- **WHEN** 静态检查 agent.py 隧道相关代码的 import
- **THEN** 仅 socket / socketserver / threading / http.server 等标准库，win/linux 通用，无第三方包

### Requirement: 壳侧隧道注册表与 via_hub 透传
壳 SHALL 维护隧道注册表（内存态，不落库——隧道是动态资源，壳重启全失效是既定语义），每条目：`{tunnel_id, agent(hostname), agent_port, hub_port, ttl, expires_at, owner_account}`。壳 SHALL 以 `bind(("0.0.0.0", 0))`（可配绑定地址）动态获取临时端口承接 AI 入站。`via_hub` 模式下壳 SHALL 对该端口做**字节级双向透传**到 agent 隧道连接：SHALL NOT 解析、SHALL NOT 修改、SHALL NOT 拦截任何流经字节（含 HTTP 请求行/头/体、WebSocket 帧等全部协议内容）——**数据面零拦截**（用户拍板语义）。壳侧 SHALL 同样实施 TTL 守护：到期关临时端口、删注册表条目、落 expire 审计。
注册表与 agent 侧活动隧道 SHALL 有总量上限：壳侧注册表上限默认 **32 条**（全局）、单账户上限默认 **4 条**、单 agent 上限默认 **8 条**（自审采纳：资源耗尽防护），超限 open SHALL 返回 `EXEC_ERROR`（隧道数达上限）不建立。

#### Scenario: via_hub 字节级透传
- **WHEN** AI 经壳临时端口发送任意字节流（含非 HTTP 协议、二进制、畸形报文）
- **THEN** 目标机服务收到的字节与 AI 发出的逐字节一致；反向同理；壳日志/审计不含任何流经内容摘要（仅有 open/close/expire 事件）

#### Scenario: 壳重启隧道全失效
- **WHEN** 壳进程重启，此前建立的 2 条隧道注册表随进程消失
- **THEN** 重启后壳临时端口不再监听（AI 侧连接失败）、注册表为空；agent 侧隧道由各自 TTL 守护按期自然过期（或对 agent /tunnel/close 主动清理）；语义自洽无悬挂状态，不要求壳重启后恢复任何隧道

#### Scenario: 注册表条目含归因字段
- **WHEN** 账户 b-work 开一条隧道后管理员查询壳侧注册表（管理 API/日志）
- **THEN** 该条目含 tunnel_id / agent=win-build-01 / agent_port / hub_port / ttl / owner_account=b-work

#### Scenario: 单账户隧道数上限
- **WHEN** 账户已开 4 条活动隧道（上限 4），再次 open
- **THEN** 返回 `EXEC_ERROR`（该账户隧道数达上限），审计 error，已有 4 条不受影响

### Requirement: 路由决策（tunnel_route 配置）
壳 SHALL 提供配置项 `tunnel_route`（壳级 config.json，枚举 `direct|via_hub|auto`，默认 `via_hub`——保守优先）：
- `direct`：壳在 open 时直接返回**目标机直连地址**（`http://<目标机IP>:<目标机端口>` 形态的直连 URL，目标机 IP 取 agents 表 agent_url 解析），**壳不建立任何隧道与临时端口**（壳零中转）。前提是 AI 所在网络可达目标机——该前提不由壳验证（见 direct 前提警示 Requirement）；
- `via_hub`：壳始终开临时端口透传；
- `auto`：壳在 open 时对目标机转发端口做 **TCP connect 探测一次**（从壳向 `<目标机IP>:<目标机端口>` 发起，超时 2s），成功 → 按 direct 处理；失败 → 按 via_hub 处理。探测结果 SHALL 以 `(目标机, 端口)` 为键缓存（TTL 300 秒），期内同键 open 复用缓存结论不再探测。

route 决策 SHALL 在准入检查全部通过**之后**执行（不可达不构成拒绝理由——via_hub 即为其解）。

#### Scenario: tunnel_route=direct 零中转
- **WHEN** 配置 direct，调用 open {host, port: 8080}
- **THEN** 返回 tunnel_url 为目标机直连地址、route=direct；壳侧 netstat 无新增监听端口、注册表无该条目（或条目标记 direct 不占透传资源）；agent 未被调用（直达模式无隧道实体）

#### Scenario: tunnel_route=auto 探测后分流
- **WHEN** 配置 auto，目标机 8080 从壳不可达，调用 open
- **THEN** 壳 connect 探测失败，自动按 via_hub 建立隧道，返回 route=via_hub；300 秒内同 (host,8080) 再次 open 直接复用"不可达"结论走 via_hub（不再探测，第二次 open 耗时无探测延迟）

#### Scenario: auto 探测可达走 direct
- **WHEN** 配置 auto，目标机 8080 从壳可达（壳与目标机同网段），调用 open
- **THEN** 探测成功，返回 route=direct 与直连地址

### Requirement: 通告地址（复用壳现有对外地址机制）
`via_hub` 模式的 `tunnel_url` SHALL 复用壳现有对外地址机制生成，**不新增 advertise_ip 手工配置**（用户拍板）：取壳 MCP 端点现有绑定的对外地址来源——实现时从 server 启动参数/`config.json` 的 `mcp_host`（绑定点）推导对外可达地址：`mcp_host` 为具体 IP 时直接使用该 IP；为 `0.0.0.0` 时按既有 server 启动时已采用的内网地址探测逻辑（与 agent 上报 `agent_url` 的 `_local_ip()` 同源逻辑）取壳机内网 IP。`tunnel_url = http://<该地址>:<hub_port>`。

#### Scenario: 通告地址与 MCP 入口同源
- **WHEN** 壳以 `mcp_host=0.0.0.0` 启动，AI 经 8765 的 SSE 访问壳成功（所用地址 X），调用 open 走 via_hub
- **THEN** tunnel_url 主机部分与 X 同源（同一地址推导逻辑），AI 浏览器可直接访问该 URL 无需手工改配置

#### Scenario: 绑定具体 IP 时通告该 IP
- **WHEN** 壳以 `mcp_host=192.168.6.10` 启动
- **THEN** tunnel_url 形如 `http://192.168.6.10:<hub_port>`

### Requirement: TTL 与续期（活动续期防长会话中断）
隧道默认 TTL **1800 秒（30 分钟）**（壳级配置 `tunnel_ttl_s`）。为兼容"AI 浏览器慢慢操作超过 30 分钟"的长会话（自审采纳），SHALL 实现活动续期：**透传链路上每有字节流动（AI 侧或目标机侧任一方向），壳侧与 agent 侧将对应隧道的 expires_at 重置为 now + ttl**（滑动过期，idle-timeout 语义而非绝对寿命）。连续 30 分钟完全空闲才到期回收；持续使用的隧道不中断。close/expire 事件 SHALL 记录最后活动时间供审计归因。

#### Scenario: 持续活动不断链
- **WHEN** AI 通过隧道持续操作网页 35 分钟（期间字节流不断）
- **THEN** 隧道全程存活不回收（每次活动续期），结束时 AI 主动 close 或断开后 30 分钟由 idle 守护回收

#### Scenario: 空闲到期回收
- **WHEN** 隧道建立后 AI 再无任何访问，30 分钟无字节流动
- **THEN** 双侧守护按期回收（agent 关本地连接、壳关临时端口+删条目），审计落 tunnel_expire

### Requirement: direct 模式前提警示（暴露面明示）
`direct` 模式返回的直连地址等于把目标机 `<port>` 端点地址直接交付给 AI 所在网络——**前提是该端口本就对 B 机所在网段可达或管理员接受该暴露**（自审采纳）。SHALL 满足：
1. direct 仅在管理员显式配置 `tunnel_route=direct` 或 `auto` 时可用（**默认 via_hub**，保守优先——默认配置下不产生任何目标机地址披露）；
2. open 响应 SHALL 附带 `route_desc` 字段：direct 时文案明示"AI 已获目标机直连地址，该端口对 AI 网络可达"；via_hub 时文案明示"AI 仅见壳临时端口，目标机地址未披露"；
3. direct 模式同样全额审计（tunnel_open，route=direct，含目标 host:port），审计可查"何时向谁披露了哪个直连地址"。

#### Scenario: 默认配置不披露目标机地址
- **WHEN** 未配置 tunnel_route（默认 via_hub），调用 open
- **THEN** tunnel_url 仅为壳地址+临时端口，响应不含目标机 IP；审计记录 route=via_hub

#### Scenario: direct 显式披露有据可查
- **WHEN** 管理员配置 tunnel_route=direct 后 open
- **THEN** 响应含 route=direct 与 route_desc 警示文案；审计 tunnel_open 条目记录披露的目标机直连地址与 owner_account

### Requirement: 审计全覆盖（open/close/expire 三类事件）
`tcp_tunnel` SHALL 落审计三类事件（tool_name=`tcp_tunnel`，沿用审计表结构）：`tunnel_open`（含 host/port/route/tunnel_id/hub_port/owner_account，result=ok；准入拒绝按既有 denied/error 归类落审计）、`tunnel_close`（主动关闭，含 tunnel_id/owner_account，result=ok）、`tunnel_expire`（TTL 回收，result=ok，error_message 记 idle 到期）。审计 SHALL 能按 owner_account / tunnel_id / host 检索完整隧道生命周期。**隧道内字节流内容 SHALL NOT 进审计**（数据面零拦截的审计面延伸）。

#### Scenario: 生命周期三事件可追溯
- **WHEN** 账户开隧道→使用→主动 close；另一账户开隧道→闲置 30 分钟到期
- **THEN** 审计中前者有 tunnel_open+tunnel_close、后者有 tunnel_open+tunnel_expire，均可按账户过滤查到，条目含 host/port/route

#### Scenario: 准入拒绝有审计
- **WHEN** 端口白名单拒绝、主机白名单拒绝、开关未开各发生一次
- **THEN** 审计分别落 denied 三条（rule 注明端口白名单/主机白名单/工具开关），无任何隧道产生

### Requirement: agent 端点滥用防线
agent 的 `/tunnel/open` `/tunnel/close` SHALL 纳入既有 Bearer token 防线（与 9 个既有端点同级：无 token/错 token 一律 401 不回显）；agent SHALL 对 `/tunnel/open` 实施本机并发上限（复用活动隧道表计数，默认 **8 条**，超限 accepted=false）。Bearer token 为 192bit 随机值、单机 scope、泄露仅危及该机（既有 R6 结论适用）；非壳来源直连 agent 需先通过目标机防火墙（仅 hub 源 IP 放行 9701，部署前提不变）与 token 两道防线——**接受该防线并文档化**（自审结论：token+防火墙双层已达标，不引入额外一次性令牌）。

#### Scenario: 无 token 调用 /tunnel/open 被拒
- **WHEN** 内网某主机（假设穿透防火墙）对 agent POST /tunnel/open 无 Authorization 头
- **THEN** 401 拒绝，无隧道建立，响应无环境信息

#### Scenario: agent 侧隧道并发上限
- **WHEN** agent 已有 8 条活动隧道，壳再派 /tunnel/open
- **THEN** 返回 accepted=false，壳归一 EXEC_ERROR（目标机隧道数达上限）转给账户
