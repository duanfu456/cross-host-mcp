# README-hub — 管理端部署与运维手册（hub 机）

> 适用版本 v3.1.1 | 适用读者:**hub 机的部署与运维人员**(摆放一时即 A 机管理员;
> 摆放二时即 B 机使用者本人)。B 机接入请看 [README-client.md](README-client.md)。

## 一、你适合读这份文档吗

| 你要做什么 | 看这份 |
|---|---|
| 在 hub 机安装/启动权限壳,管账户、管权限、看审计 | ✅ 本文档 |
| 拷 agent 到 Windows 目标机并上线 | 本文档「四、agent 部署」 |
| 在 B 机 WorkBuddy 里接入 MCP 远程工具 | ❌ 改看 [README-client.md](README-client.md) |

## 二、环境要求

| 项 | 要求 |
|---|---|
| 系统 | hub 机 Windows 或 Linux 均可 |
| Python | **3.10+**(壳侧;`python --version` 确认) |
| pip 依赖 | **仅 hub 机需要**:`pip install -r requirements.txt`(钉版 fastapi==0.115.6 / uvicorn==0.34.0 / httpx==0.28.1 / bcrypt==4.1.3) |
| 目标机 agent | **零 pip 依赖**(纯标准库),只需目标机预装 Python 3.8+ |

## 三、安装与首次启动(5 步)

```bat
:: 1. 建目录
mkdir mcp-gateway && cd mcp-gateway

:: 2. 装依赖(仅 hub 机)
pip install -r requirements.txt

:: 3. 前台启动壳
cd hub && python server.py
```

**首启输出解读**:

```
================================================================
cross-host-mcp 壳 v3.4(FastAPI/uvicorn)
  MCP 端点   : 0.0.0.0:18765  (B 机接入)
  管理页     : http://127.0.0.1:18766  (仅本机)
  [i] agent 接入方式(D-v4-3 纯被动收养):目标机 agent 侧 add-manager
      生成凭据 → 管理页「接入已有 agent」输地址+凭据
================================================================
```

- **默认管理员凭据**(用户决策):全新库首启为固定 `admin / Admin@123`。
  **首次部署后必须立即改密**:登录管理页 → 侧栏「🔑 改密」→ 输旧口令+新口令
  (≥8 位)即生效(当前会话不断开,下次登录用新口令)。固定默认口令属已知
  风险敞口,改动是用户拍板的易部署取舍——忘了口令重装部署即可恢复默认。
  老库(首启时已存在 admin)不受影响,原口令继续有效。
- **自助改密接口**:`POST /api/me/password`(需登录 session,改当前登录账户
  自己,验旧口令);管理员改他人口令仍走「账户管理」PATCH。
- **agent 接入(D-v4-3)**:注册协议已删——agent 侧 `add-manager` 生成纳管方
  凭据(打印一次),管理页「接入已有 agent」填地址+凭据 adopt 接入;凭据丢失
  = agent 侧 rotate 重新签发后更新壳侧(POST /api/agents/credential)。

**端口自动选择**:config.json 的 `mcp_port`/`admin_port` 设 **0** = 自动选空闲端口
(默认具体值;端口冲突换机时用)。设 0 后壳启动完成时控制台会打印
`[实际端口] MCP 端点 -> <N>` / `[实际端口] 管理页 -> <N]`——部署者需从该输出
读出实际端口,再填 agent 的 `hub_url` 与 B 机 mcp.json(`hub_url`/SSE 地址
必须写具体端口,不支持 `:0` 语义);防火墙放行规则也按实际端口调整。

```bat
:: 4. 防火墙(仅摆放一 hub=A 机需要;三条各司其职)
netsh advfirewall firewall add rule name="cross-host-mcp-mcp" dir=in action=allow protocol=TCP localport=18765
:: 上面这条:18765 对内网放行(B 机 WorkBuddy 与目标机 agent 都要连它)
:: 8766 永远不放行 —— 管理页只绑 127.0.0.1 回环,免防火墙配置,外网不可达
:: 9701 不在 hub 机配置 —— 那是目标机端口,放行规则在目标机上做且限 hub 源(见下节)

:: 5. 浏览器打开 http://127.0.0.1:18766,admin + Admin@123 登录,先改密再建账户
::    「账户管理」页建接入账户(三步:用户名 + 口令 + 选角色模板)
```

> **摆放二(hub=B 机本体)**:WorkBuddy 连 `http://127.0.0.1:18765`,**无需任何入站放行**,
> 上面第 4 步的 netsh 命令整段跳过。

### 便捷启动(pyw 无控制台 / bat 停止)

不想占一个控制台窗口时,用双击式启停(Windows,标准库实现,无新依赖):

| 文件 | 用法 | 说明 |
|---|---|---|
| `start_hub.pyw` | 双击,或 `pythonw start_hub.pyw` | 后台启动壳(无控制台窗口);凭据/实际端口写入 **hub_console.txt**;弹窗提示凭据文件位置;PID 落 **hub.pid**;壳已在运行时不会重复拉起 |
| `stop-hub.bat` | 双击 | 读 hub.pid 精准 `taskkill /T /F`,停完删 PID 文件 |

- **pyw 无控制台,首启口令不打在屏幕上**:admin 默认口令 /
  `[实际端口]` 全部落在启动目录的 `hub_console.txt`(每次启动覆盖写),弹窗里
  也会给出该文件路径;首启弹窗会额外显示默认凭据行。
- 前台 `cd hub && python server.py` 方式不受影响,两种启动可任选;
  运行态文件（hub_console.txt /
  hub.pid 属运行态文件,回滚时随目录删除即可。
- 目标机侧配套:`agent` 包内含 `start-agent.bat`(双击启动 agent,pyz 优先、
  exe 次之、回退 `python agent.py`;零配置直接启动等待收养),详见 agent 包内 README。

## 四、目标机 agent 部署下发流程(每台 Windows 一次)

前提:目标机预装 Python 3.8+。

1. **拷 agent 目录**:`agent/`(agent.py + app/ 十模块,或单文件 agent.pyz + config.json)
   → 目标机 `mcp-agent\` 目录。
2. **签发纳管方凭据**(agent 目录下,打印一次立即保存;agent.db 仅存哈希):

```bat
python agent.py add-manager <纳管方名> --role full
```

3. **按需改 config.json**(零配置也可启动——纯被动收养,唯一接入=壳侧 adopt):

| 字段 | 必改 | 说明 |
|---|---|---|
| `listen_port` | 默认即可 | 9701;被占才改,需同步改防火墙规则 |
| `path_boundary` | 建议 | **仅约束 fs_list/file_read/file_write 三端点与 exec 的 cwd 参数**（本机绝对路径红线,如 `["D:\\data"]`;空=不限）。⚠️ exec/job 的 **command 文本不受其约束**——命令能触达的路径由命令白名单+拦截器约束;exec 权限实际等价较高信任,请按账户模板分级控制 |
| `command_blacklist` | 建议 | 本机命令黑名单,只放绝对红线(如 `"format "`);细粒度规则归壳 |
| `tools` | 可选 | 声明自定义工具(path 必填,自定义项 desc 必填;内置项可覆盖 desc/timeout_s) |
| `job_timeout_minutes` / `max_concurrent_jobs` / `heartbeat_interval_s` | 默认即可 | 120 分钟 / 3 个 / 30 秒 |

3. **目标机防火墙放行 9701 且仅限 hub 源**(关键安全步骤):

```bat
netsh advfirewall firewall add rule name="mcp-agent-9701" dir=in action=allow protocol=TCP localport=9701 remoteip=<hub机IP>
```

   双向验证必须执行:B 机(非 hub 源)`Test-NetConnection <目标机> -Port 9701` **不通**;
   hub 机同命令**通**。

4. **启动 agent 并在壳侧收养**:

```bat
cd mcp-agent
python agent.py
:: 看到 [WAIT] 未被纳管…等待壳接入 即监听就绪(零配置,不出站)
```

   壳侧管理页「接入已有 agent」填 `http://<目标机IP>:9701` + 纳管方名 + 凭据 +
   hostname → 接入;agent 心跳按纳管方独立上报,该机转 **online**,能力清单
   (pwsh/cmd/python/git/node…)经心跳上报与实际安装一致。
   凭据 rotate 后用 `POST /api/agents/credential` 更新壳侧(或壳重启自动从
   token_enc 恢复,无需人工)。

5. 可选常驻:schtasks 计划任务(标注**需在管控机自测**;本方案不写注册表 Run/启动文件夹):

```bat
schtasks /Create /TN "mcp-agent" /TR "python D:\mcp-agent\agent.py" /SC ONSTART /RU SYSTEM
```

## 五、管理页五页签操作摘要(127.0.0.1:18766)

| 页签 | 干什么 | 常用操作 |
|---|---|---|
| **账户管理** | 接入账户全生命周期 | 新建(三步:用户名+口令+选模板);行内**角色下拉切换**(即时生效,覆盖项重置);锁定解锁;禁用/启用;删 |
| **角色模板** | 4 内置模板(readonly/builder/deployer/admin-cli)+自建 | 编辑模板=改一处全体继承账户即时生效(提示影响 N 账户);自建必须「复制现有模板」起步;内置可改不可删 |
| **权限编辑** | 单账户覆盖项(模板基线之上) | 加路径白名单/命令白名单/主机白名单/IP 白名单等九类覆盖;「脱离模板完全自定义」是例外操作 |
| **拦截规则** | CRITICAL/HIGH 高危黑名单 | 增删改/启停即时生效;正则编译失败 400;命中次数列可观测 |
| **审计查询** | 四态(ok/denied/blocked/error)全量检索 | 账户+IP 双维度过滤、时间窗、行展开看完整命令行与 rule_hit;清理需输入确认词 DELETE |

> **活动隧道可视化**:「目标机」页下方区块可查看当前所有活动隧道代理(AI 经
> tcp_tunnel 工具创建):归属账户/目标机/目标地址/壳侧临时端口/路由模式
> (direct|via_hub)/剩余秒数,10 秒自动刷新;闲置超 TTL(默认 30 分钟)自动回收。
> 接口:`GET /api/tunnels`、`GET /api/tunnels/summary`(需登录)。

## 六、help 工具(接入账户自助文档)

接入账户在 MCP 里可直接调 **help** 工具(第 8 个工具,任何账户可调,不占权限矩阵):

- 无参 → 目录层:8 工具一句话用途 + 当前账户动态状态(可用工具开关/主机白名单/读写级/
  HIGH 行为/在线目标机及各自 capabilities)+ 可用 topic 列表;
- `{"topic": "proc_exec"}` → 该工具参数表、3 个可复制 JSON 示例、错误码与拒绝原因;
- 专题:`jobs`(作业模式 30 分钟长任务教程)/ `auth`(鉴权三要素与锁定)/ `errors`(全部错误码表)。

管理端同内容:`GET /api/help`(目录层 JSON)、`GET /api/help/{topic}`(详情层,需登录 session)。

## 七、常见问题(FAQ)

| 现象 | 排查 |
|---|---|
| **端口占用**(壳起不来,日志 10048 bind error) | `netstat -ano | findstr "8765 8766"` 找 PID → `tasklist /fi "PID eq <pid>"` 确认 → 杀旧进程或改 config.json 端口 |
| **防火墙拦 8765**(B 机 Test-NetConnection 不通) | 摆放一确认执行了 netsh 放行命令;公司管控机可能有额外弹窗策略,观察首次监听时是否弹窗 |
| **心跳 offline**(目标机页变灰) | agent 进程死了→目标机重启 agent(自动重注册);心跳超 3 周期(默认 90s)壳自动标 offline;恢复心跳后自动转回 online |
| **接入被拒** | 凭据不符(401 试调用)→ agent 侧 rotate 重签;ping 不通 → 查防火墙 9701 限源;hostname 冲突 → 换 hostname 或清壳侧旧行 |
| **改了模板账户没生效** | 不存在——权限每次调用实时查库,保存即生效;确认改的是账户**继承的那个**模板 |
| **误删 admin 口令** | bcrypt 单向无法找回;停壳→删 gateway.db→重启(全量重建,审计丢失,慎用);重建后回到默认凭据 admin/Admin@123,登录后立即改密 |

## 八、回滚(零残留)

```bat
:: hub 机
:: 1. 结束壳进程(Ctrl+C 或杀 python 进程)
:: 2. 删整个目录(账户/审计/agent 注册表全在 gateway.db,随目录消失)
rmdir /s /q mcp-gateway
:: 3. 删防火墙规则(摆放一才需要)
netsh advfirewall firewall delete rule name="cross-host-mcp-mcp"
```

```bat
:: 目标机(每台)
:: 1. 停 agent 进程(Ctrl+C / 杀 python)
:: 2. 删目录(含 token 与 jobs 落盘)
rmdir /s /q mcp-agent
:: 3. 删防火墙规则
netsh advfirewall firewall delete rule name="mcp-agent-9701"
:: 可选:schtasks /Delete /TN "mcp-agent" /F
```

B 机:删 `~/.workbuddy/mcp.json` 中 `remote-hub` 条目,重启 WorkBuddy。
agents 表随库删除、agent token 随目录消失,无悬空凭据。

## 九、安全注意事项

1. **内网明文**:全链路 HTTP(含 Basic 凭据 base64 与 agent Bearer token)按内网直连
   场景设计;跨不可信网段需单独立项评估 TLS。
2. **凭据保管**:默认口令 admin/Admin@123 是公开知识,**部署后第一件事就是改密**;
   纳管方凭据(add-manager 打印)仅显示一次,勿贴聊天记录——丢失走 agent 侧
   rotate 重签;mcp.json 的 base64 串即等价口令,提醒 B 机用户勿外发
   (审计只记 username,不记完整凭据串)。
3. **审计查询**:安全事件追溯靠「审计查询」页——四态过滤+双维度组合;审计清理功能
   日常不用,用了会落 admin 审计留痕。
4. **纵深非沙箱**:壳拦截器+agent 复核是纵深防御(防呆防误操作可追溯),不是沙箱;
   目标机 `path_boundary`/`command_blacklist` 请按实际红线配置。
5. **IP 来源判定**只取直连 RemoteAddr,不信任 X-Forwarded-For——不要在壳前放反代。
6. **失败锁定**:MCP 端点连错 5 次锁 60 分钟(落库跨重启有效);管理页连错 5 次锁
   60 秒(内存态)。均可在管理页解锁。
