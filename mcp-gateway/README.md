# cross-host-mcp 跨主机 MCP 远程受控执行平台

> **v3.4.0**(2026-12-30)—— 自研权限壳(hub 机)+ 自研目标机 agent 服务(纯标准库,
> 独立 SQLite 管理面),B 机 WorkBuddy 经唯一 MCP 入口(SSE + HTTP Basic)远程操作
> 多台目标机上的文件与命令,全程鉴权、权限、拦截、审计四层防线 + agent 侧复核纵深;
> **D-v4-3 纯被动收养**:agent 零配置装好即待收养,删除整条主动注册协议。

## 这是什么(一句话)

让 WorkBuddy(AI 客户端)安全地远程操作另一台(或多台)机器上的文件与命令:
每个账户有独立权限边界,高危命令被拦截,每一步操作落审计可追溯;
agent 是机器主人的独立服务——谁接入、给什么权限、记什么日志,全部 agent 侧说了算。

## 架构(3 行)

1. **壳(hub 机)**:唯一 MCP 入口(`0.0.0.0:18765`,SSE + Basic 三要素鉴权:账号+口令+
   来源 IP)+ 管理页(`127.0.0.1:18766`,仅本机)——鉴权→权限→拦截→审计四层防线;
2. **agent(每台目标机)**:纯标准库 HTTP 服务(`:9701`,防火墙仅限 hub 源可达),
   **零配置启动即监听等待收养(adopt)**——纳管方凭据/权限/限额/日志策略存本地
   agent.db,收壳派活后**独立复核**再 subprocess 执行,心跳按纳管方独立上报;
3. **AI 客户端(B 机 WorkBuddy)**:`mcp.json` 一条 SSE 条目接入,tools/list 只见
   该账户被授权的工具(hosts/fs_*/proc_*/http_fetch/tcp_tunnel/tools/help)。

```
B 机 WorkBuddy ──(SSE+Basic, 18765)──► 壳(hub 机)──(HTTP+Bearer, 9701)──► agent(目标机)
                                            ▲ adopt(地址+纳管方凭据,唯一接入)
```

## 快速开始(5 步)

1. **hub 机装壳**:`cd hub` → `pip install -r requirements.txt` →
   `python server.py`（或双击 `hub/start_hub.pyw`）,
   首启默认凭据 admin / Admin@123(★ 登录后立即在侧栏「改密」修改);
2. **目标机装 agent**:拷 `agent/`(agent.py+app/ 或 agent.pyz)到目标机,
   `python agent.py add-manager <名称> --role full` 生成纳管方凭据(打印一次,
   agent.db 仅存哈希),`python agent.py` 启动——零配置直接监听 9701 等待收养;
3. **放行防火墙**:hub 机放 18765(仅 hub=B 摆放时免);目标机放 9701 限 hub 源 IP;
4. **壳侧收养**:管理页「接入已有 agent」填 agent 地址 + 纳管方名称 + 凭据 +
   hostname → 接入,连通与凭据即时校验,heartbeat 上线;
5. **B 机接入**:`~/.workbuddy/mcp.json` 加 SSE 条目(SSE+query 凭据主路径),重启
   WorkBuddy,调 `help` / `tools` / `hosts` 验证。

详细步骤:管理端看 **[docs/README-hub.md](docs/README-hub.md)**,
B 机接入看 **[docs/README-client.md](docs/README-client.md)**。

## 10 个工具速览

`help`(自助文档,任何账户可调)/ `hosts`(目标机与能力清单,含工具描述)/
`tools`(查询某机工具清单:name/desc/version/timeout——D-v4-3 新增)/
`fs_list`(列目录)/ `file_read`(读文件,≤1MB)/ `file_write`(写文件,需 rw)/
`proc_exec`(同步执行 ≤120s)/ `proc_start`+`proc_status`(异步作业:启动→增量日志
轮询→终态/取消)/ `http_fetch`(目标机本机 HTTP)/ `tcp_tunnel`(动态反向隧道)。

## 安全基线(D-v4-3-SEC 五批次加固,2026-12-31)

评审(多维评审+对抗审计双路,总分 70)发现的 P0×2+P1×8+P2×10 已全部修复,
591 项断言回归全绿:

- **管理面物理隔离**:管理 API+前端仅绑 `127.0.0.1:18766`,对外 18765 无
  `/api` 路由(天然 404);`/api/login` 仅 admin-cli 角色可登录
- **agent 管理面**:`/manager/login` 5 次锁 60s;Bearer 鉴权 401 线性退避
  (免凭据 pbkdf2 放大 DoS 钳制);非 root 纳管方仅可见自身审计/配置
- **首启强制改密**:admin 默认口令未改前管理端点 423(仅放行改密/登出)
- **编码执行拦截**:pwsh -enc / python -c / bash -c / base64 解码等
  编码形态入 CRITICAL 拦截(HIGH=allow 账户同样拦)
- **凭据恢复**:库外密钥文件 `hub_secret.key`(与 DB 分离,DB+源码同拖
  不可还原);审计增量对账回传壳侧(/manager/* 提权操作可见)
- **作业归属**:proc_status 按账户归属校验,横向读取他人作业封死

## 文档导航

| 文档 | 内容 | 给谁看 |
|---|---|---|
| [docs/README-hub.md](docs/README-hub.md) | hub 部署、防火墙、agent 收养、管理页页签、FAQ、回滚 | hub 机管理员 |
| [docs/README-client.md](docs/README-client.md) | mcp.json 三种接入、工具速查、调用示例全流程、错误码速查、FAQ | B 机使用者 |
| [docs/CLI-manual.md](docs/CLI-manual.md) | agent CLI 手册：init 引导/user 用户模板/add-manager/固定 k 口径 | 目标机机器主人 |
| [docs/VERIFICATION.md](docs/VERIFICATION.md) | 验证报告:历轮断言矩阵与攻击式验证结论(v3.1.1 时点) | 验收方 |
| [docs/spec/](docs/spec/) | 规格全文:proposal / design(含全部决策)/ tasks / 11 份 capability specs / 安全评审记录(均含 security-review) | 想了解设计与边界的人 |

## 目录结构(速览,D-v4-3-SEC 重组后:hub/agent 两个部署单元)

```
mcp-gateway/
├── hub/                 ★ MCP 管理端完整部署单元(与 agent/app 对齐的包化布局)
│   ├── server.py        入口(MCP 18765 + 管理页 18766,双实例:管理面仅回环)
│   ├── app/             后端包(相对导入互联):
│   │   ├── scheduler.py     心跳/派活路由/凭据恢复(token_enc)
│   │   ├── admin_api.py     管理页 REST API(账户/权限/拦截器/审计/adopt)
│   │   ├── tools.py         10 个 MCP 工具实现
│   │   ├── auth.py          Basic 鉴权 + bcrypt + IP 前置 + 失败锁定
│   │   ├── db.py            SQLite(gateway.db schema/审计/账户/模板)
│   │   ├── permissions.py   账户权限与工具开关
│   │   ├── interceptor.py   高危命令拦截器(壳层)
│   │   ├── tunnels.py       tcp_tunnel 中继(壳侧)
│   │   ├── config.py        配置加载
│   │   └── agent_version.py 版本单一来源
│   ├── web/index.html   管理页前端
│   ├── config.json      hub 配置(db_path=data/gateway.db)
│   ├── requirements.txt hub 依赖(fastapi/uvicorn/httpx/bcrypt)
│   ├── data/            运行库 gateway.db + 凭据恢复密钥 hub_secret.key(不入库)
│   ├── logs/            hub.pid / hub_console.txt(运行态,不入库)
│   └── start_hub.pyw / hub_manager.pyw / stop-hub.bat
│                        hub 一键启停(带 GUI)
├── agent/               ★ 目标机 agent 完整部署单元(独立,零依赖 hub 代码)
│   ├── start-agent.bat  agent 一键启动(双击,pyz 优先)
│   ├── agent.py         85 行兼容 shim(入口)
│   ├── agent.pyz        zipapp 分发版(build_pyz.py 生成)
│   ├── app/             十模块实现(conf/store/cred/audit/policy/runner/uplink/api/cli…)
│   ├── build_pyz.py / build_exe.py  构建脚本
│   └── config.json / agent.db / jobs/ / logs/   运行态(不入库)
├── tests/               七套件测试(591 断言)+测试总驱动 run_matrix.py
├── docs/                README-hub / README-client / VERIFICATION
│   └── spec/            11 份能力规格全文(归档副本,真目录)
├── make_split_packages.py   发布打包(三包:hub/agent-win/agent-linux)
├── prepackage_check.py  交付前全量检查
├── spawn_all.py         跨单元一键引导(hub+agent)
├── _archive/            历史调试存档(不随 git,不打包)
└── dist/agent.exe       PyInstaller 产物(build_exe.py 生成,不入库)
```

## 当前版本

**v3.4.0**(2026-12-30,D-v4-3 纯被动收养):删除整条主动注册协议——agent 零配置
装好即待收养,唯一接入 = 壳侧 adopt(地址+纳管方凭据);新增 **tools 声明与三层披露**
(声明 > 探测 > 披露过滤,壳侧 tools 工具 + proc_exec 枚举放开 + hosts 带工具描述);
**每用户 config**(凭据/角色模板 readonly|ops|full/权限五维/limits 限额/日志策略
all|fail-only/权限回显 show+export+import);**审计溯源**(来源 IP/request_id/
stdout_digest/按纳管方查询/90 天留存);壳重启凭据恢复(token_enc)。
**v3.4.0-SEC 重组**(2026-12-31):仓库布局 hub/agent 两个完整部署单元
(hub:server.py 入口+app/ 后端包+web+data+logs;agent 同构),测试驱动归位
tests/,11 份能力规格落 docs/spec/,回归后自动清理,安全五批次加固 591 项
断言全绿。
历轮:v4.3-SEC 安全五批次(P0 越权/命令体绕过/横向泄露/枚举 oracle 全修)
→ v4.2 拆分 app/ 包+zipapp 分发 → v4.1 主权化(agent.db/managers+分权分域+
多壳心跳) → v3.12 韧性+config 分层 → v3.11 tcp_tunnel → v3.9 http_fetch →
v3.8 help → v3.7 角色模板 → v3.1 权限三要素。
