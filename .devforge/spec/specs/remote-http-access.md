# remote-http-access 能力规格

> v3.2 (2026-12-28) 新增 capability（D-v3-9 http_fetch）——AI 经壳→agent→目标机本机发 HTTP，API 级验证目标机网页/服务。配套决策记录见 design.md D-v3-9；漏洞自审见 security-review-v3-9-11.md（第 5 项 redirect 重查已合入本规格 R2）。

## Purpose

为 B 机 AI 提供目标机侧的 HTTP 客户端能力：AI 调用 `http_fetch` 工具后，壳经能力路由把请求派给目标机 agent，由 agent 在**目标机本机**以标准库 urllib 发起 HTTP 请求（典型目标 `http://127.0.0.1:<port>/...`），验证目标机上部署的网页/服务是否正常。解决两个问题：① AI（B 机）与目标机网络不通，无法直接发请求；② 经 `proc_exec` + curl 验证存在命令白名单/拦截器/输出解析三重摩擦。本能力是 **API 级验证**（状态码/响应头/响应体/耗时），浏览器渲染级验证由 tcp-tunnel-access（D-v3-11）承接。

语义边界（用户拍板）：指令面/数据面分离——**检查 URL 准入（scheme/SSRF 黑名单）与权限，不检查响应内容**。响应体原样回传，不做内容审查。

## Requirements

### Requirement: http_fetch 工具契约与参数校验
壳 SHALL 新增 MCP 工具 `http_fetch`（权限矩阵第 8 项，`TOOL_KEYS` 追加），入参契约：`host`（必填，目标机主机名，走既有能力路由）、`url`（必填，字符串）、`method`（可选，枚举 `GET|POST|PUT|DELETE|HEAD`，默认 `GET`）、`headers`（可选，对象，≤20 项且每项值 ≤2KB，超出报参数错误）、`body`（可选，字符串，≤1MB，仅 `POST`/`PUT` 允许携带，其余 method 携带 body 报参数错误）、`timeout_s`（可选，整数，钳制到 [1, 60]，默认 15）。壳 SHALL 在派活前完成全部参数校验，非法参数 SHALL 返回 `EXEC_ERROR` 且审计落 `error`，不产生对 agent 的调用。

#### Scenario: 缺失必填参数被拒
- **WHEN** 调用 `http_fetch` 只传 `{"host": "win-build-01"}`（缺 url）
- **THEN** 返回 `EXEC_ERROR`（参数不合法），审计落 error，agent 无任何请求产生

#### Scenario: 非法 method 被拒
- **WHEN** `method: "PATCH"`（不在枚举内）
- **THEN** 返回 `EXEC_ERROR`（method 枚举说明），审计 error

#### Scenario: timeout 越界被钳制
- **WHEN** `timeout_s: 300`
- **THEN** 实际执行按 60 秒钳制，agent 侧超时按 60s 计时，不报错

#### Scenario: GET 携带 body 被拒
- **WHEN** `method: "GET"` 且携带 `body`
- **THEN** 返回 `EXEC_ERROR`（GET/HEAD 不允许 body），审计 error

### Requirement: URL 准入（SSRF 防护，壳侧前置 + agent 侧逐跳双层）
URL 准入规则（用户拍板三条 + 自审修订的逐跳重查）SHALL 为：
1. scheme 白名单：仅 `http` / `https`，其余 scheme（ftp/file/gopher 等）一律拒绝；
2. IP 黑名单：对 URL 主机名做解析（IP 字面量直接判定；域名用 `socket.getaddrinfo` 解析出**全部**地址），任一解析结果落在 `169.254.0.0/16`（链路本地，含云元数据端点 169.254.169.254）即拒绝；
3. 主机名黑名单：URL 主机名（去端口、小写化）含子串 `metadata` 即拒绝；
4. **重定向逐跳重查**（自审采纳）：跟随重定向 ≤5 跳，**每一跳的新 URL 重跑上述全部规则**，任一跳命中即终止并拒绝（`redirect_blocked`）。

壳 SHALL 在派活前对初始 URL 执行准入（快速失败，审计归因壳侧）；agent SHALL 在执行时对初始 URL 与每一跳重定向 URL 再次执行准入（纵深，覆盖两侧 DNS 解析差异）。准入拒绝 SHALL 归一为 `PERMISSION_DENIED`（rule 标注 `url-policy` 或 `redirect_blocked`），审计落 `denied`。

#### Scenario: 云元数据地址被拒
- **WHEN** `url: "http://169.254.169.254/latest/meta-data/"`
- **THEN** 壳侧准入拒绝，返回 `PERMISSION_DENIED`（rule 含 169.254 黑名单），审计 denied，agent 无调用

#### Scenario: 主机名含 metadata 被拒
- **WHEN** `url: "http://cloud-metadata.internal/admin"`（解析 IP 不在 169.254/16）
- **THEN** 仍被拒绝（主机名含 `metadata` 子串），审计 denied

#### Scenario: 非 http/https scheme 被拒
- **WHEN** `url: "ftp://127.0.0.1/files"` 或 `url: "file:///etc/passwd"`
- **THEN** 壳侧准入拒绝（scheme 白名单），审计 denied

#### Scenario: 重定向跳入黑名单被第 2 跳拦截
- **WHEN** 目标机 `http://127.0.0.1:8080/redirect` 返回 302 → `Location: http://169.254.169.254/`
- **THEN** agent 对第 2 跳重查命中，终止跟随，返回 `error_type=redirect_blocked`，壳归一 `PERMISSION_DENIED`（rule 含 redirect_blocked），审计 denied，未向 169.254.169.254 发出请求

#### Scenario: 重定向跳数超限
- **WHEN** 目标连续重定向 6 次（均合法地址）
- **THEN** 第 5 跳后终止，返回超跳数错误（EXEC_ERROR 语义，审计 error），不无限跟随

### Requirement: 错误语义与审计归类（连接类错误是有效测试结论）
HTTP 执行结果按语义分三类审计：
1. **连接类结论**（agent 发起请求阶段的确定性失败）：`error_type ∈ {connect_refused, timeout, dns_error, ssl_error}`——这些是**有效测试结论**（"服务没起/端口没开"正是验证目标），工具正常返回结构化结论，审计落 **`ok`**；
2. **准入/权限类拒绝**：初始 URL 准入、`redirect_blocked`、工具开关未开、主机不在白名单 → 审计落 **`denied`**；
3. **链路类错误**：agent offline / 不可达 / token 校验失败 / 路由四查失败 / 参数不合法 / 重定向超跳数 → `EXEC_ERROR`，审计落 **`error`**。

`error_type` 结论的返回形态 SHALL 为正常结果对象（`status_code: null` + `error_type` + `message`），SHALL NOT 以 MCP 错误形式抛出（避免 AI 把"服务未启动"误判为工具故障）。

#### Scenario: 目标机服务未启动返回有效结论
- **WHEN** 目标机 8080 端口无服务，调用 `http_fetch {host, url: "http://127.0.0.1:8080/health"}`
- **THEN** 正常返回 `{status_code: null, error_type: "connect_refused", message: ...}`，审计落 ok（tool_name=http_fetch，command_line 含 URL）

#### Scenario: agent 不可达落 error
- **WHEN** 目标机 agent 心跳超时已标 offline 后调用 http_fetch
- **THEN** 能力路由返回 `EXEC_ERROR(agent offline)`，审计落 error，不落 ok

### Requirement: 响应规格
agent 执行成功（收到 HTTP 响应）SHALL 返回：`status_code`（整数）、`reason`（状态短语）、`headers`（**摘要**：仅白名单头 `Content-Type / Content-Length / Location / Server / Date / Content-Encoding / Last-Modified / ETag / Cache-Control`，值超 512 字符截断）、`headers_total`（实际响应头总数，供判断摘要外还有哪些头）、`body`（UTF-8 解码 `errors="replace"` 的文本，**上限 32KB**，超出截取前 32KB 并置 `truncated: true`）、`elapsed_ms`、`final_url`（跟随重定向后的最终地址，未重定向时等于请求 URL）、`redirects`（实际跳数）。响应体 SHALL NOT 做任何内容审查或改写（数据面零拦截语义）。

#### Scenario: 正常 200 响应返回全字段
- **WHEN** 目标机 `http://127.0.0.1:8080/` 返回 200（Content-Type: text/html，正文 5KB）
- **THEN** 返回 `status_code=200`、headers 摘要含 Content-Type、`truncated=false`、`elapsed_ms>0`、`final_url` 等于请求 URL

#### Scenario: 超大响应体截断
- **WHEN** 目标机某接口返回 1MB 文本
- **THEN** body 仅含前 32KB，`truncated=true`，elapsed_ms 反映完整接收耗时

### Requirement: 权限、路由与文档同步
`http_fetch` SHALL 受独立工具开关控制且**默认关闭**（既有账户与 4 内置角色模板种子不追加该开关，默认拒绝，管理员按需在模板或账户覆盖项开启）；`allowed_ips` / `allowed_hosts` 等其余权限维度语义不变。调用链 SHALL 为：工具开关 → URL 准入 → 能力路由四查（复用 `scheduler.route_check`，host 存在/online/disabled/账户白名单；无 tool 解释器维度）→ 派活（`AgentClient` 新增 `/fetch` 调用）。**命令白名单与高危拦截器不适用**（本工具无 command 维度，URL 准入即其指令面安检）。`HELP_DOCS` / `HELP_TOOL_ONE_LINERS` / `HELP_TOPICS` SHALL 同步追加 `http_fetch` 条目（help 单一数据源约束不变）；`validate_permission_input` 对 tools 键名校验自动覆盖新工具名（沿用 TOOL_KEYS）。

#### Scenario: 工具开关未开被拒
- **WHEN** 账户 tools 开关未含 `http_fetch` 时调用
- **THEN** 返回 `PERMISSION_DENIED`（工具开关未开启），审计 denied，tools/list 不向该账户返回此工具

#### Scenario: host 不在账户白名单被拒
- **WHEN** 账户 allowed_hosts=["win-build-01"]，调用 `http_fetch {host: "win-build-02", ...}`
- **THEN** 能力路由拒绝（主机不在白名单），`EXEC_ERROR`，审计 error

#### Scenario: help 文档同步
- **WHEN** 调用 `help topic=http_fetch`
- **THEN** 返回该工具的参数表/示例/错误码/注意事项文档（与 MCP 工具契约一致，无第二份文档）

### Requirement: agent /fetch 端点契约
agent SHALL 新增 `POST /fetch` 端点（Bearer token 鉴权，与既有 9 端点同级防线），入参 `{request_id, url, method, headers, body?, timeout_s, max_redirects: 5}`；agent SHALL 用标准库 `urllib.request`（或 `http.client`）实现，**零 pip 依赖不变**；SHALL 自行执行 URL 准入（R2 双层中的 agent 侧）并逐跳重查；执行明细 SHALL 记入本地 `logs/executions.log`（复用 `log_execution`，tool 字段记 `http_fetch`，命令字段记 method+URL）；本端点属于 target-agent 最小暴露面契约的**增量端点**（实施时同步 target-agent spec 端点清单）。

#### Scenario: 零依赖实现
- **WHEN** 静态检查 agent.py 新增代码的 import
- **THEN** 仅标准库（urllib/http.client/socket 等），无第三方包

#### Scenario: 执行明细留痕
- **WHEN** agent 完成 1 次 http_fetch 派活
- **THEN** logs/executions.log 追加一行（时间/来源 IP/request_id/http_fetch/GET http://.../结果），无 token 明文
