# agent-sovereignty 能力规格

> **拍板确认(主理人)**: cred_hash 采用标准库 hashlib.pbkdf2_hmac(SHA-256, ≥100k 迭代, 16 字节随机盐)——维持 agent 零 pip 依赖红线,安全语义与 bcrypt 等价。


> v4 增量(D-v4-1)新增 capability —— agent 主权化:agent 侧为独立服务端,本地 SQLite(managers/audit 两表)+ 纳管方身份模型 + per-manager 分权分域 + 每纳管方独立心跳与多壳上报 + 壳侧"接入已有 agent"模式 + 既有单壳凭据迁移。
> 四项定案均经用户批准(D1 本地 DB 与纳管方身份 / D2 分权分域 / D3 心跳与多壳上报 / D4 壳接入模式),本 spec 逐条转为 Requirement + WHEN/THEN。
> 唯一待用户拍板偏差见 design.md D-v4-1 Decisions D1:agent 侧凭据哈希以标准库 `hashlib.pbkdf2_hmac`(SHA-256,≥100k 迭代,随机 16 字节盐)实现 bcrypt 语义(agent 零 pip 依赖红线,代码事实 agent.py:3 "零 pip 依赖" + design D-v3-2),安全强度等价。

## Purpose

把目标机 agent 从"单壳的执行端"升级为"机器主人持有的独立服务端":由机器主人在本机登记一个或多个纳管方(managers 表,bcrypt/PBKDF2 语义凭据哈希),并为每个纳管方配置独立权限(permissions JSON,与壳侧权限模型同构,叠加全机边界取交集);agent 本地 SQLite 全量留痕每次执行明细(audit 表),执行明细可选回传各壳对账;agent 对每个 enabled 纳管方独立心跳(带 manager_name + cfg_hash,兼容 v3.2 {ok,reload,ops} 协商语义,404×3 自愈与热重载 per-manager 独立);壳侧新增"接入已有 agent"模式(壳凭 name+cred+url 主动接入,agents 表增 auth_mode 字段,与现行 register_token 主动注册并存)。迁移路径:存量 AGENT_TOKEN 平移为首条 name="default" 的 managers 记录,老壳派活零中断。

## 术语与语义基线

- **纳管方(manager)**:被 agent 主人授权可对该机派活的身份,登记于 agent 本地 managers 表,含名称/凭据哈希/权限 JSON/enabled 标志/注册时登记的 hub_url。
- **机器主人的底线 vs 管理端的自我约束**:agent 侧 per-manager permissions 是机器主人设置的底线(本机红线);壳侧账户权限集是管理端的自我约束。双层检查顺序:壳校验在前,agent 复核在后(纵深防御,沿 design D-v3-5)。
- **bootstrap 凭据**:agent 本地管理 API(/manager/*)的初始凭据,两个来源任选其一(定案 D1):①config.json `bootstrap_cred` 字段(明文,首次使用后作废并要求改密);②CLI 子命令 `python agent.py add-manager <name>` 交互式生成凭据(随机生成,打印一次,不落盘明文)。

## Requirements

### Requirement: agent 本地 DB(managers/audit 两表)

agent SHALL 在 BASE_DIR 下维护本地 SQLite `agent.db`(标准库 `sqlite3`,零 pip 依赖,遵循 D-v3-2 红线),WAL 模式,含两表:

```sql
managers(
  name TEXT UNIQUE,          -- 纳管方名称(唯一键,派活凭 Bearer 凭据哈希比对定位)
  cred_hash TEXT,            -- bcrypt(凭据);agent 侧以标准库 pbkdf2_hmac-SHA256
                             -- (≥100k 迭代+16 字节随机盐,存 "pbkdf2$<iter>$<salt>$<hash>"
                             -- 格式串)实现同一安全语义,见 design D-v4-1 D1 待拍板项
  permissions TEXT,          -- JSON(tools/paths_allow/paths_deny/cmd_deny/rw_level)
  hub_url TEXT,              -- 该纳管方注册时登记的壳地址(per-manager 心跳上报目标)
  enabled INTEGER DEFAULT 1, -- 0=停用(心跳跳过、派活 401)
  created_at TEXT,
  last_seen TEXT)            -- 最近一次派活或心跳成功时间

audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT,                   -- ISO 时间戳
  manager_name TEXT,         -- 纳管方名称(单壳迁移期 name="default")
  tool TEXT,                 -- 工具/事件名(proc_exec/http_fetch/tcp_tunnel/fs_write/ops_config…)
  command TEXT,              -- 命令或路径文本,截断 2000 字符
  result TEXT,               -- ok/denied/blocked/error + 简要原因(recheck 拒绝原因/exit 码)
  duration_ms INTEGER)       -- 执行耗时毫秒
```

- `agent.db` SHALL 与 config.json 同目录(BASE_DIR),删除 agent 目录即完全卸载(零残留,沿 D8 部署语义)。
- **并发访问语义**:agent 进程内多线程(ThreadingHTTPServer 请求线程 + 心跳线程)并发读写 agent.db,SHALL 以"单例连接 + threading.Lock 串行化写"或"每线程独立连接 + busy_timeout"其一实现(实现任务 10.1 定夺);锁粒度为单条语句级(短事务,WAL 允许并发读),SHALL NOT 出现 "database is locked" 未处理异常扩散到请求链路。
- audit 表 SHALL 覆盖**全部**执行类端点(/exec /job/start /fetch /tunnel/open /tunnel/close /fs/write /ops-config)的受理、拒绝与完成,以及 /manager/* 管理操作(tool 记 `manager_<op>`,manager_name 记操作者凭据对应纳管方)与无凭据请求(manager_name 记 `"anonymous"`);**读类高频端点(fs_list / fs_read / job_status / job_log / ping)放行 SHALL NOT 落 audit**(job/log 壳侧秒级轮询,全记即膨胀),仅在**拒绝**时落 audit(越界/未授权留痕,放行明细仍可查 executions.log 双写过渡)——该裁剪是防 audit 膨胀的明确决策(design D-v4-1 D1 备注);既有 `logs/executions.log` 文本日志 SHALL 保留双写过渡期。
- 落库失败(磁盘满/DB 损坏)SHALL NOT 阻断执行请求本身的响应(降级打印 [WARN],执行照常返回;audit 完整性靠 WAL+磁盘巡检,非请求链路强一致)。
- managers 表 CRUD 与 audit 查询 SHALL 提供本地管理 API(`/manager/*` 端点,见下一 Requirement)。

#### Scenario: 首启建库幂等
- **WHEN** agent 首次启动,BASE_DIR 无 agent.db
- **THEN** agent 创建 agent.db(WAL 模式),managers/audit 两表结构齐备;agent 重启后不重复建表、不报错,既有 managers 记录与 audit 历史保留

#### Scenario: 派活明细全量落 audit
- **WHEN** 某纳管方经 /exec 同步执行一条命令(成功 exit=0),随后对 /fs/list 提交越界路径被拒
- **THEN** audit 表新增 2 行:成功行(result 含 "ok"+exit/duration_ms)与拒绝行(result 含 "denied"+越界原因),两行 command 字段均 ≤2000 字符、manager_name 正确;fs/list 的放行调用(若有)不产生额外 audit 行

#### Scenario: 无凭据请求也留痕
- **WHEN** 内网某机器(非纳管方)不带 Bearer 或带错误 Bearer 请求 /exec
- **THEN** agent 返回 401,audit 表新增一行 manager_name="anonymous"、result 含 "denied unauthorized",command 记录其尝试内容截断 2000 字符

#### Scenario: audit 落库失败不阻断执行
- **WHEN** agent.db 文件被人工改为只读(模拟磁盘故障)后纳管方派活 /exec
- **THEN** 控制台打印 [WARN] audit 落库失败,该请求仍正常执行并返回结果(exit_code/stdout 正常);恢复写权限后后续明细恢复落库

### Requirement: 纳管方身份与本地管理 API(/manager/*)

agent SHALL 以 managers 表为派活鉴权数据源:`check_token` SHALL 改为 Bearer 凭据 → 按哈希比对 managers.cred_hash 定位纳管方(name 为查询键,enabled=1 且哈希匹配才通过;单值 AGENT_TOKEN 全局变量 SHALL 移除,兼容迁移见独立 Requirement)。鉴权失败 SHALL 一律 401 不回显(既有语义)。

agent SHALL 提供本地管理 API(`POST /manager/*`,凭 bootstrap 或 admin 凭据)。**凭据同步红线(自审项 2 修正)**:default 记录的凭据与 config.json `agent_token` 是**同一凭据的两份存储**——任何流程更新其中一份(重注册轮换、迁移落库、rotate)SHALL 同步更新另一份(同一锁内先后写,两边一致才返回成功),SHALL NOT 出现"agent_token 已轮换而 default.cred_hash 仍是旧值"(否则老壳持新 token 派活 401):

| 端点 | 方法 | 说明 |
|---|---|---|
| `/manager/login` | POST | `{bootstrap_cred}` 或 `{name, cred}` → 返回一次性会话 token(内存有效 15 分钟,仅本 API 面) |
| `/manager/list` | POST | 列出 managers(name/enabled/last_seen/权限摘要,不回 cred_hash) |
| `/manager/add` | POST | `{name, permissions?, hub_url?}` → 生成随机凭据(如 `mgr_<32hex>`)**打印一次**,哈希落库;name 已存在 → 400 |
| `/manager/set-perms` | POST | `{name, permissions}` → 校验合法(见分权分域 Requirement)后覆盖,即时生效 |
| `/manager/enable` / `/manager/disable` | POST | 停用 = 心跳跳过 + 派活 401;启用恢复 |
| `/manager/rotate` | POST | `{name, new_cred?}` → 轮换凭据(缺省随机生成,打印一次),旧凭据立即失效 |
| `/manager/remove` | POST | `{name}` → 删除记录;**name="default" SHALL 拒绝删除**(迁移锚点,见迁移 Requirement) |
| `/manager/audit` | POST | `{name?, from?, to?, limit?}` → 查询 audit 表(倒序分页) |

- 管理 API 的网络可达性 SHALL 与派活端口一致(复用 9701,无新增监听端口;防火墙仅 hub 机可达的既有部署约束不变,机器主人本机可用 127.0.0.1 访问)。
- bootstrap 凭据 SHALL 两个来源任选其一(定案 D1):①config.json `bootstrap_cred` 字段——SHALL 在首次成功使用后**立即从 config.json 移除并要求改密**(响应体提示"bootstrap 凭据已作废,请为 default 纳管方调用 /manager/rotate 改密");②CLI 子命令 `python agent.py add-manager <name>`——交互式生成随机凭据打印一次(不落盘明文),支持 `--permissions <json文件>` 与 `--hub-url <url>` 参数。
- 未配置任何 bootstrap 且库中无 managers 记录时(全新部署、config.json 无 bootstrap_cred),agent SHALL 在启动日志打印指引(`[SETUP] 无纳管方。运行 python agent.py add-manager <name> 创建首个纳管方`)并 SHALL NOT 注册到任何壳(无凭据可迁移即无从注册)。

#### Scenario: bootstrap_cred 首次使用即作废
- **WHEN** config.json 含 bootstrap_cred,机器主人首次以 {bootstrap_cred} 调 /manager/add 创建纳管方 "ops-hub"
- **THEN** add 成功返回随机纳管方凭据(仅响应体一次);config.json 中 bootstrap_cred 字段被移除(原子写回,沿 _persist_config 语义);再次以同一 bootstrap_cred 调 /manager/* 返回 401,响应提示 bootstrap 已作废需 rotate 改密

#### Scenario: CLI 创建纳管方打印一次凭据
- **WHEN** 机器主人在目标机执行 `python agent.py add-manager build-hub --hub-url http://10.0.0.5:8765`
- **THEN** 控制台打印形如 `凭据(仅显示一次,请立即保存): mgr_xxx…` 的随机凭据,managers 表新增 name="build-hub" 记录(hub_url 已登记,permissions 默认全拒基线);文件系统任何位置不出现凭据明文

#### Scenario: 默认纳管方禁删
- **WHEN** 管理凭据调 /manager/remove {name:"default"}
- **THEN** 返回 400(error 含 "default 不可删除"),managers 表仍含 default 记录;删除其他自建纳管方(如 ops-hub)则成功,其未完成心跳不再上报

#### Scenario: 凭据轮换即时生效
- **WHEN** 纳管方 "ops-hub" 持旧凭据正在轮询心跳,机器主人对其 /manager/rotate
- **THEN** 旧凭据的下一个派活/心跳请求返回 401;新凭据打印一次后立即可用于心跳与派活,manager 记录的 permissions/hub_url 保持不变

#### Scenario: 管理 API 凭据与会话
- **WHEN** 未携带会话 token 或 bootstrap_cred 直接调 /manager/list
- **THEN** 返回 401 不回显任何环境信息;/manager/login 换取的会话 token 超过 15 分钟后再次使用返回 401(需重新登录)

### Requirement: 分权分域(per-manager permissions + 全机边界交集)

managers.permissions SHALL 为 JSON,字段与壳侧权限模型同构(permissions.py:25 TOOL_KEYS 九工具,但 agent 侧按"端点"归并映射):

```json
{
  "tools": {"exec": true, "job": true, "fs_list": false, "fs_read": true,
            "fs_write": false, "fetch": false, "tunnel": false},
  "paths_allow": ["D:\\work"],
  "paths_deny":  ["D:\\work\\secrets"],
  "cmd_deny":    ["format ", "reg add HKLM"],
  "rw_level":    "ro"
}
```

- `tools` 键 SHALL 为端点族枚举:exec/job/fs_list/fs_read/fs_write/fetch/tunnel(七族,覆盖 agent 全部执行面;ops_config 协商属**运维层**全机通道,凭据经壳侧 Bearer 鉴权后不受 per-manager tools 开关控制,但操作本身 SHALL 落 audit tool=ops_config)。
- **叠加语义(定案 D2)**:实际放行 = per-manager permissions × 全机边界(path_boundary/command_blacklist/config-protected)**取交集,更严者生效**:
  - 路径:check_path_boundary 既有全机白名单先行,per-manager `paths_allow`(非空时)作为第二层白名单取交——路径须同时在两份白名单内;`paths_deny` 任一命中即拒;
  - 命令:check_command_blacklist 既有全机黑名单与 per-manager `cmd_deny` **串联匹配**(两份黑名单都过才放行);
  - config-protected 与心跳 404 自愈、URL 准入(fetch)等全机级防线 SHALL NOT 受 per-manager 影响(任何纳管方都绕不过)。
- **默认拒绝(定案 D2)**:managers.permissions 为 NULL、缺失或非法 JSON 的纳管方 = **默认全拒**(全部 tools=false,等价 permissions.py:47 全拒绝基线);SHALL NOT 存在"未配置即全放行"的纳管方。
- agent 侧复核 SHALL 发生在壳侧校验**之后**(纵深,沿 D-v3-5):壳放行但 agent 拒绝时,响应沿用 403 `{recheck:true, error:<原因>}`,壳归一 PERMISSION_DENIED(agent-recheck);agent 拒绝原因 SHALL 标注拒绝层(`per-manager: tool exec 未授权` / `per-manager: 路径越界: …` / `本机黑名单: …`),壳审计 rule_hit 可区分两层。
- `rw_level=ro` SHALL 拒全部写语义端点(/fs/write、含写语义的命令由 config-protected 之外的 per-manager 写复核处理:命令文本含写语义标记时对 ro 纳管方拒绝,复用 _CONFIG_WRITE_MARKS 形态判定但目标是通用写形态)。

#### Scenario: per-manager 工具开关拦截
- **WHEN** 纳管方 A permissions tools.exec=false,壳(账户权限已放行 proc_exec)对其派活 /exec
- **THEN** agent 返回 403 {recheck:true, error 含 "per-manager: tool exec 未授权"},命令未执行;壳审计 denied 且 rule_hit 可见 per-manager 层标注

#### Scenario: 双层路径白名单取交集
- **WHEN** 全机 path_boundary=["D:\\","C:\\Users\\agent"],纳管方 A paths_allow=["D:\\work"],其派活读 "C:\\Users\\agent\\notes.txt"
- **THEN** 被拒(在 path_boundary 内但不在 per-manager paths_allow 内,error 含 per-manager 路径越界);读 "D:\\work\\a.txt" 放行;读 "D:\\work\\secrets\\k.txt" 被 paths_deny 拒(黑名单优先于白名单交集)

#### Scenario: 双份命令黑名单串联
- **WHEN** 全机 command_blacklist=["format "],纳管方 A cmd_deny=["git push --force"],其分别派活 "format d:" 与 "git push --force main"
- **THEN** 两条都被 403 拒绝(前者命中全机黑名单、后者命中 per-manager cmd_deny);command_blacklist 之外且不在 cmd_deny 的命令("git status")放行

#### Scenario: 未配置 permissions 默认全拒
- **WHEN** 新建纳管方时未传 permissions(或库里 permissions 为 NULL/非法 JSON),壳对其派活任何端点
- **THEN** 全部 403 {recheck:true}(error 含 per-manager 未授权),无任何端点被放行;管理 API /manager/list 显示其权限摘要为"全拒"

#### Scenario: ro 级纳管方写语义被拒
- **WHEN** rw_level=ro 的纳管方派活 /fs/write,或 /exec 提交 "Set-Content D:\work\a.txt hello"
- **THEN** /fs/write 被 403 拒(error 含 rw_level ro);/exec 命令被 403 拒(error 含 per-manager 写语义拒绝),文件未写入

#### Scenario: 全机红线不受 per-manager 影响
- **WHEN** 纳管方 B permissions 放行 fs_write,壳也放行,其派活写 agent 自身 config.json
- **THEN** 仍被 config-protected 403 拒(全机级防线独立于 per-manager);URL 准入(fetch 命中 169.254 元数据地址)同理被拒

### Requirement: 心跳与多壳上报(per-manager)

agent SHALL 维护**每个 enabled 纳管方独立的心跳循环**(单线程顺序遍历或每纳管方独立线程均可,实现任务 10.x 定夺,本 spec 只约束行为):遍历 managers 中 enabled=1 且 hub_url 非空的纳管方,分别向各自登记的 `hub_url/heartbeat` 上报,请求体 `{"hostname":…, "cfg_hash":…, "manager_name":<name>}`,Bearer 头为**该纳管方凭据**(哈希前明文,等价现行 AGENT_TOKEN 语义)。

- 壳侧心跳响应语义 SHALL 保持 v3.2 兼容:`{ok, reload, ops}` per-manager 生效——某纳管方对应壳的 ops_config_json 要求 reload 时,仅该纳管方的心跳响应 reload=true,agent 对其应用 ops 热重载(运维层字段全局生效,沿 D-v3-12:运维层是全机配置不随纳管方分域);其余纳管方心跳不受影响。
- **404×3 自愈 per-manager 独立**:某纳管方心跳连续 3 次 404(unknown host)SHALL 仅对该纳管方触发恢复动作,按纳管方类型分派:**default**(迁移锚点,凭据与壳侧 register_token 同源)→ 按现行路径向其 hub_url 调 register_to_hub 重注册轮换 token(轮换后凭据同步红线:config.json agent_token 与 default.cred_hash 同步更新);**非 default 纳管方**(凭据由机器主人签发,该壳可能是 agent-local 接入的壳,本地无 register_token)**SHALL NOT 触发重注册**——改为对该纳管方连续 404 计数达 3 次后**暂停其心跳并置本地标记 offline-wait**(日志 [WARN] 提示机器主人检查该壳,机器主人修复壳库或 rotate 后下一轮心跳自动恢复,计数清零),SHALL NOT 用 default 的 register_token 冒名向该壳注册;计数器 SHALL per-manager 独立(某纳管方成功或非 404 失败只重置其自身计数),其余纳管方心跳 SHALL NOT 被波及。
- **心跳参数**:interval 沿 CFG["heartbeat_interval_s"] 全机统一(运维层);audit 回传(定案 D3 可选项):agent SHALL 在心跳请求体携带增量 audit 摘要(`audit_since` 游标 + 条数),壳实现"audit 对账"端点按需拉取全量明细(SHALL NOT 把全量明细塞进心跳体);壳不实现对账时忽略该字段(兼容)。
- 某纳管方 disabled 或 hub_url 为空 SHALL 跳过其心跳;**全部纳管方均无 hub_url 时**(纯本地模式)agent SHALL 跳过全部外发心跳、仅本地服务(不报错)。

#### Scenario: 双壳独立心跳各自成功
- **WHEN** managers 含 "default"(hub_url=http://hubA:8765)与 "ops-hub"(hub_url=http://hubB:8765),两壳均在线
- **THEN** 每 interval 内 agent 分别向 hubA、hubB 各发一次心跳(各带自身 manager_name 与同一 cfg_hash),两壳各自 agents 表 last_heartbeat 刷新,互不干扰

#### Scenario: 单壳 404 自愈不波及另一壳
- **WHEN** hubB 重建数据库(agents 表空),纳管方 "ops-hub" 心跳连续 3 次 404;"default"→hubA 心跳正常
- **THEN** agent 仅对 "ops-hub" 触发恢复动作,hubA 链路全程无重注册动作、无心跳中断、"default" 计数器保持 0

#### Scenario: 非 default 纳管方 404 暂停不冒名注册
- **WHEN** hubB 重建库后 "ops-hub"(agent-local 接入,该纳管方非 default)心跳连续 3 次 404
- **THEN** agent 不向 hubB 发起任何 /register(本地无该纳管方 register_token,不用 default 凭据冒名),打印 [WARN] 后暂停 "ops-hub" 心跳并置 offline-wait 标记;"default"→hubA 心跳持续正常;机器主人经壳侧重新接入(壳库重建后 adopt 回该机)后下一轮 "ops-hub" 心跳恢复 200、标记清除

#### Scenario: default 404 重注册后凭据两份存储一致
- **WHEN** hubA 重建库(agents 表空),"default" 心跳 404×3 触发重注册成功轮换新 token
- **THEN** config.json agent_token 与 managers 表 default.cred_hash 同时更新为新凭据哈希(先于下一次心跳生效);老壳凭新 token 派活 Bearer 鉴权通过(两份存储一致,无 401 窗口)

#### Scenario: reload 协商 per-manager 生效
- **WHEN** 管理员仅在 hubB 给 "ops-hub" 配置 ops_config_json(heartbeat_interval_s 30→10),hubA 未配置
- **THEN** "ops-hub" 心跳响应 reload=true,agent 热重载该运维层字段并原子写回 config.json(PID 不变);下一轮起两壳心跳均以新 interval 节奏运转(全机生效),hubA 心跳响应 reload=false 不重复下发

#### Scenario: disabled 纳管方跳过心跳
- **WHEN** 机器主人 /manager/disable "ops-hub"
- **THEN** 其后 hubB 不再收到来自该 agent 的 "ops-hub" 心跳(hubB 侧 3 周期后标 offline);hubA 的 "default" 心跳持续正常;重新 enable 后下一周期心跳恢复

#### Scenario: 壳不识别 manager_name 字段仍兼容
- **WHEN** v3.2 旧壳(不认识 manager_name/cfg_hash 之外的 audit_since 字段)收到多壳心跳请求
- **THEN** 旧壳按既有逻辑读 hostname/cfg_hash 正常响应 {ok,reload,ops}(多余字段忽略,代码事实 scheduler.py:137-148 只取所需键),心跳不断链;壳侧 agents 表仍以 hostname 定位该 agent(壳侧行为见壳接入 Requirement 的 auth_mode 字段)

### Requirement: 壳侧"接入已有 agent"模式(auth_mode)

壳 SHALL 支持两种 agent 来源并存:

1. **hub-issued(现行)**:agent 主动 `POST /register`(register_token 校验 → 壳签发 agent token)——既有语义零变化,agents 表存量记录 auth_mode 补默认值 `hub-issued`;
2. **agent-local(新)**:壳主动接入已独立运行的 agent——管理员在管理页/REST 提供 **agent 地址 + 纳管方名称 + 纳管方凭据 + 壳侧显示名(hostname)**,壳 SHALL 先**校验连通**(GET `<agent_url>/ping` 成功),再经一次真实凭据试调用确认凭据有效(如 POST `<agent_url>/exec` 提交无害探测命令 `echo ok`,或专用轻量探测),通过后落 agents 表:`auth_mode='agent-local'`,token_hash 存**纳管方凭据的哈希**(壳对 agent 派活 Bearer = 纳管方凭据,派活协议不变)。

- agents 表 SHALL 新增 `auth_mode TEXT DEFAULT 'hub-issued'` 列(ALTER TABLE 幂等迁移,沿 D-v3-12 先例);派活/心跳/离线标记全链路 SHALL NOT 因 auth_mode 分叉(壳只按 token_hash 校验 Bearer,不关心凭据由谁签发)。
- agent-local 接入时壳 SHALL 对 hub-issued 的 register 流程零侵入(register_token 校验/签发/轮换逻辑不动);同名冲突(hostname 已存在)SHALL 返回 400 并提示(两种模式不混用同一 hostname 记录)。
- 壳→agent 的 401 reauth 自愈(`/ping?reauth=1` 触发 agent 重注册轮换)SHALL 仅对 auth_mode='hub-issued' 记录执行;**agent-local 记录 401 时 SHALL NOT 触发 reauth**(agent-local 凭据由机器主人签发,壳无权轮换),SHALL 直接返回 EXEC_ERROR(auth) 并审计提示"接入凭据失效,请机器主人 rotate 后更新壳侧"。
- 壳管理页"目标机"页签 SHALL 新增"接入已有 agent"表单(地址/名称/凭据/hostname 四项 + 连通校验按钮),接通后列表按 auth_mode 列标注来源;REST 端点 `POST /api/agents/adopt`(session 鉴权)与管理页同源。
- 壳侧对 agent-local 记录的 ops-config 下发(POST /api/agents/{id}/ops-config)SHALL 正常工作(与 hub-issued 同路径,Bearer=纳管方凭据)。

#### Scenario: 壳接入已有 agent 全流程
- **WHEN** 管理员在管理页提交 {agent_url:"http://10.0.0.9:9701", name:"ops-hub", cred:"mgr_xxx", hostname:"win-build-01"}(该 agent 已独立运行且 managers 表含 ops-hub)
- **THEN** 壳先 GET /ping 返回 version/hostname、再凭据试调用通过;agents 表新增记录 auth_mode='agent-local'、token_hash=纳管方凭据哈希;列表可见该机 online 且 auth_mode 列标 "agent-local";随后 proc_exec 派活成功(Bearer=纳管方凭据,agent 侧 audit manager_name 记 "ops-hub")

#### Scenario: 凭据错误接入被拒
- **WHEN** 管理员提交接入表单但 cred 与 agent 侧任何纳管方凭据不符
- **THEN** 壳连通校验(ping)通过但凭据试调用被 agent 401 拒;接入失败,agents 表无新记录,响应 error 含"凭据校验失败";agent 侧 audit 落一行 anonymous/401 留痕

#### Scenario: agent-local 401 不触发 reauth
- **WHEN** 机器主人对 "ops-hub" /manager/rotate 轮换凭据后,壳(仍持旧凭据)对该机派活
- **THEN** agent 返回 401;壳 SHALL NOT 发起 /ping?reauth=1,直接 EXEC_ERROR(auth) 且审计 rule_hit 提示接入凭据失效;机器主人 rotate 后把新凭据更新进壳(重新接入或凭据更新端点)后派活恢复

#### Scenario: hub-issued 存量记录迁移零变化
- **WHEN** 存量壳升级到本版后启动(ALTER TABLE 幂等加 auth_mode 列)
- **THEN** 存量 agents 记录 auth_mode='hub-issued',注册/心跳/派活/reauth 全链路行为与本版前完全一致(既有回归套件通过)

#### Scenario: 同名冲突拒绝接入
- **WHEN** agents 表已存在 hostname="win-build-01"(hub-issued),管理员再以同 hostname 提交 agent-local 接入
- **THEN** 壳返回 400(error 含 hostname 冲突),原记录不变;管理员换 hostname(如 "win-build-01-local")后接入成功

### Requirement: 迁移兼容(单壳凭据 → default 纳管方)

存量单壳部署升级 SHALL 零中断:agent 首次以新版启动且检测到 config.json 含 `agent_token` 而 agent.db 无 managers 记录时,SHALL 自动迁移:创建 managers 记录 **name="default"**、cred_hash=哈希(现 agent_token)、hub_url=CFG["hub_url"]、enabled=1、permissions=**NULL(默认全拒基线待机器主人显式配置——迁移期 SHALL 以"仅 default 记录的既有 token 匹配即通过鉴权"过渡,见下)**、created_at=now;迁移 SHALL 幂等(agent.db 已有 managers 记录时 SHALL NOT 重复迁移、SHALL NOT 覆盖既有 default)。

- **鉴权过渡语义**:迁移产出的 default 记录在机器主人显式调用 `/manager/set-perms` 配置 permissions 之前,SHALL 保持与旧版等价的鉴权/执行语义(Bearer=原 agent_token 即通过,default 记录的执行不受 per-manager 拦截,仅落 audit);即:**permissions IS NULL 的 default(迁移锚点记录)是唯一"迁移期全通过"特例,其余任何新纳管方未配 permissions 一律默认全拒**——避免升级瞬间老壳全线派活被拒。机器主人配置 default 的 permissions 后,该特例立即失效,转入标准交集校验。
- register_token 主动注册模式 SHALL 保留(定案 D4 ①不废除):新 agent 在无 agent_token 时仍按现行 register_with_retry 向 CFG["hub_url"] 注册,注册成功后签发 token 按迁移同路径落为/更新 default 记录。
- 老壳(不认识 per-manager 心跳/audit_since 字段)与新 agent 组合 SHALL 完全可用:心跳多带字段被壳忽略(scheduler.py 心跳处理只读 hostname/cfg_hash,代码事实),派活 Bearer=迁移凭据与旧版一致,壳侧无任何感知。
- executions.log 与 audit 双写 SHALL 在本批保留(不做删文件动作);迁移 SHALL NOT 改写 config.json 的 register_token/hub_url/path_boundary/command_blacklist(核心安全层字段原值保留)。

#### Scenario: 存量升级自动迁移零中断
- **WHEN** 存量 agent(config.json 含 agent_token,agent.db 不存在)以新版启动,老壳在线
- **THEN** agent 自动创建 agent.db 并落 managers(name="default", cred_hash=哈希(现 token), hub_url=旧壳地址);老壳下一次派活 Bearer=原 token → 鉴权通过、执行成功(audit 落 manager_name="default");老壳心跳正常;全程无人工干预、无派活失败

#### Scenario: 迁移幂等不覆盖
- **WHEN** 已迁移过的 agent(agents/db 已含 default)重启,且机器主人此后已对 default 配置过 permissions
- **THEN** 启动检测到 managers 非空即跳过迁移;default 的 permissions/hub_url 保持机器主人配置值,不被 config.json 旧值覆盖

#### Scenario: default 显式配置后转入标准校验
- **WHEN** 机器主人对迁移产出的 default 调 /manager/set-perms {permissions:{tools:{exec:true,fs_read:true,…}}}
- **THEN** 下一次派活起 default 转入 per-manager 交集校验(未授权端点 403 per-manager),迁移期"全通过"特例失效;shell 审计与 agent audit 均可查到转变后的拒绝记录

#### Scenario: 老壳对新 agent 全链路兼容回归
- **WHEN** v3.2 老壳 + v4 新 agent 组合:老壳派活(旧 token)/心跳(响应无感知新字段)/ops-config 下发(reload 协商)
- **THEN** 三链路全部正常:派活成功且 audit 落 default;心跳 200 且 reload 协商照旧工作(响应多余字段忽略);既有 v3.2 验收场景(registers/reauth/404 自愈/config-protected)全部回归通过

#### Scenario: 全新部署无迁移入口
- **WHEN** 全新目标机部署(config.json 无 agent_token,含 bootstrap_cred 或走 CLI add-manager),agent 启动
- **THEN** 不触发迁移(无 agent_token 可迁),走 bootstrap/CLI 创建首个纳管方;未创建前仅本地管理 API 可用,不注册任何壳(与纳管方身份 Requirement 的 SETUP 指引一致)

---

## 自审记录(PROPOSE 阶段,5 项指定审查点 + 3 项自加)

| # | 审查点 | 结论 | 已固化位置 |
|---|---|---|---|
| 1 | **多壳心跳并发写 agent.db** | 已覆盖。ThreadingHTTPServer 每请求一线程 + 心跳线程并发读写同一 SQLite;spec R1 增补"并发访问语义"条款(单例连接+锁串行化写 或 每线程连接+busy_timeout,二选一由 10.1 定夺;短事务 WAL 并发读);audit 落库失败降级 [WARN] 不阻断请求,锁异常 SHALL NOT 扩散到请求链路。与壳侧 WAL+短事务先例同构。 | R1 条款 + Scenario"audit 落库失败不阻断执行" |
| 2 | **凭据哈希迁移兼容** | 发现并修正一处真实缺口:定案 D3 保留了 404×3 重注册,但重注册轮换 token 后 config.json agent_token 与 managers.cred_hash(default) 失配,老壳持新 token 派活将 401。已修正:R2 增补**凭据同步红线**(同一凭据两份存储,任何轮换/迁移/rotate 同步双写)+R4 增补 Scenario"default 404 重注册后凭据两份存储一致";迁移幂等(10.2 任务含二次启动不覆盖验证)。另:Q8 bcrypt→PBKDF2 偏差已在 spec 头部与 design Open Questions 双处标注待拍板。 | R2 凭据同步红线 + R4 新增 Scenario + design Q8 |
| 3 | **分权交集的逃逸** | 逐端点核查逃逸面并堵死:①未配 permissions=默认全拒(R3 SHALL 条款,无"未配置即放行"路径);②迁移期 default 特例是唯一口子,收敛为"permissions IS NULL 的 default 且由迁移产出",set-perms 即关闭,且全程落 audit;③写语义经 /exec 命令文本绕过 fs_write 开关 → R3 增加 rw_level=ro 命令写形态复核(复用 _CONFIG_WRITE_MARKS 判定形态);④全机红线(config-protected/URL 准入)独立于 per-manager,R3 Scenario 明确"全开纳管方仍被拦";⑤/manager/* 与 ops_config 不受 per-manager tools 控制,但落 audit(tool=ops_config/manager_*)可追责。残余接受面:命令写语义文本级判定有误杀理论面(与 D-v3-12 config-protected 同性质的已知取舍,审计可查)。 | R3 五个条款 + 六 Scenario + tasks 10.4 |
| 4 | **audit 膨胀** | 发现初稿覆盖面过宽,已修正:job_status/job_log 是壳侧秒级轮询、fs_list/fs_read 高频,放行全记必然膨胀。修正后:执行类(/exec /job/start /fetch /tunnel/* /fs/write /ops-config)+管理操作(/manager/*)+匿名 401 全记;**读类高频端点(fs_list/fs_read/job_status/job_log/ping)放行不记、仅拒绝记**;command 截断 2000;本批不做自动清理(Non-Goal),后续批次可加 purge(壳侧 audit purge 先例存在)。 | R1 audit 覆盖条款(修正版) |
| 5 | **旧壳(不认识 per-manager 心跳)兼容** | 已覆盖并核实代码事实:scheduler.py heartbeat() 只读 payload 的 hostname/cfg_hash(scheduler.py:137-148),多余字段(manager_name/audit_since)自然忽略——R4 Scenario"壳不识别 manager_name 字段仍兼容"固化;心跳 Bearer=迁移凭据与旧版一致;R6 Scenario"老壳对新 agent 全链路兼容回归"(派活/心跳/ops-config 三链路)+tasks 10.8 组合矩阵(老壳+新 agent、新壳+旧 agent)各跑一轮。 | R4 兼容 Scenario + R6 兼容 Scenario + tasks 10.8 |
| 6 | (自加)**非 default 纳管方 404 自愈无 register_token** | 定案 D3 说"404×3 自愈 per-manager 独立",但非 default 纳管方(agent-local 接入)本地没有对应 register_token,无法重注册——若用 default 的 register_token 冒名注册,会把该 agent 以 default 身份注册进壳 B(身份污染)。已修正:非 default 404×3 → 暂停心跳置 offline-wait + [WARN] 提示,机器主人修壳后自动恢复;SHALL NOT 冒名注册。 | R4 404 自愈分派条款 + 新增 Scenario |
| 7 | (自加)**reauth 对 agent-local 记录的破坏面** | reauth(/ping?reauth=1 触发重注册轮换)只对 hub-issued 凭据合法;agent-local 凭据由机器主人签发,壳触发轮换=吊销机器主人凭据。已在壳接入 Requirement 固化:reauth 仅限 auth_mode='hub-issued' 分支;agent-local 401 直接 EXEC_ERROR(auth)+审计提示 rotate。 | R5 reauth 门控条款 + Scenario"agent-local 401 不触发 reauth" |
| 8 | (自加)**双写过渡期口径漂移** | executions.log 与 audit 双写若语义不一(截断长度 1500 vs 2000、覆盖面不同)会造成对账困惑。已在 R1 明确:双写保留但 audit 为准绳(2000 截断、结构化),executions.log 维持现状(1500 截断)仅作过渡期冗余,归档阶段文档注明差异,不做删文件动作。 | R1 双写条款 |

**自审结论**:5 项指定审查点全部有明确落点,其中 #2/#4 发现初稿真实缺口并已修正,#6/#7/#8 为自加审查发现的协议级缺口(均已在 spec 固化)。遗留 1 项待用户拍板(Q8:PBKDF2 替代 bcrypt,零依赖红线内的等价实现)。
