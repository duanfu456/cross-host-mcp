# agent-modular 能力规格（D-v4-2：agent 单文件拆多模块包 + zipapp 分发）

> 变更类型：纯重构（零行为变化）+ 分发形态增量（zipapp 入口 / BASE_DIR 三态）
> 上游定案：用户已批准"agent 拆多文件便于修改 + zipapp 分发"方向（D-v4-2，design.md）
> 兼容铁律：七套件 537 断言全绿、测试文件零修改；既有 agent/agent.db 与 config.json 原样可用

## Purpose

把 `agent/agent.py`（2391 行单文件）拆为 `agent/app/` 多模块包（10 模块），每模块单一职责、全局单例唯一归属，使后续增量修改定位到具体文件而非千行大文件；同时提供 zipapp（.pyz）分发形态——单文件产物、免 PyInstaller（构建快、体积小、无杀软误报面），Windows 经 start-agent.bat 关联解释器启动。源码单文件形态经兼容 shim `agent/agent.py` 全量保留，runpy 引导、CLI、importlib 加载三类入口零改动。

## Requirements

### Requirement: R1 模块拆分映射与兼容 shim

系统 SHALL 将 `agent/agent.py`（2391 行）拆分为 `agent/app/` 包，模块数量 8-11 个，职责边界与全局单例归属按 D-v4-2 拆分映射表执行，且 SHALL 提供兼容 shim `agent/agent.py`（sys.path 处理 + `from app.cli import main` + re-export 测试依赖符号），使既有测试与引导脚本零改动。

拆分映射表（唯一权威拆法，agent.py 现行号 → 新模块；实现时行号偏移 ±30 行内有效）：

| 模块 | 职责 | 承接 agent.py 功能段（行号范围） |
|---|---|---|
| `app/__init__.py` | 包标识与版本 | AGENT_VERSION（50） |
| `app/__main__.py` | zipapp/`python -m` 入口 | 新增（`from .cli import main` + `__main__` 守卫） |
| `app/conf.py` | BASE_DIR 三态定位 / CFG / 配置读写 | 头部常量与路径（52-60）、_python_exe（123-128）、load_config（131-154）、load_config_quiet（2307-2319）、运维层配置常量与取值（1962-1979：OPS_KEYS/_SAFE_LAYER_KEYS/ops_config_values/_ops_cfg_hash）、_persist_config（2024-2030）、consume_bootstrap_cred（1928-1938） |
| `app/store.py` | agent.db 全部 | _ADB_CONN/_ADB_LOCK（161-162）、_MGR_TOOL_FAMILIES（165）、adb_init（199-229）、adb_q（232-240）、adb_ex（243-254）、migrate_legacy_token（257-283）、managers CRUD 辅助（301-332：default_permissions_denied/manager_permissions/summarize_mgr_perms）、sync_default_token（2070-2083） |
| `app/cred.py` | 凭据哈希与明文缓存 | hash_credential（172-178）、verify_credential（181-191）、new_manager_credential（194-196）、get_manager_credential（2177-2183）、_MGR_CRED_PLAIN（2189）及写入访问函数 cache_manager_credential（承接 2301 处 CLI 的 `_MGR_CRED_PLAIN[name]=cred` 写入） |
| `app/policy.py` | 鉴权定位与分权复核策略 + config-protected 归一化 + 运维层校验应用 | _AUDIT_READ_ENDPOINTS 迁 audit；_iter_decode/normalized_config_target/command_writes_config 与 _CONFIG_WRITE_MARKS/_CONFIG_NAME_RE（72-113）、_bearer_token（380-384）、_recheck_reason（387-388）、check_manager（391-419）、check_token（422-425）、cmd_write_semantic（428-432）、check_command_blacklist（435-441）、check_path_boundary（444-463）、check_path_boundary_relaxed（466-474）、check_mgr_tool（477-487）、check_mgr_path（490-513）、check_mgr_cmd（516-530）、check_mgr_rw_write（533-541）、check_url_policy（553-592）、_validate_ops_value（1982-1988）与 apply_ops_config（1991-2021，因内部调 audit.log_execution——归 conf 将成 conf↔audit 环，归 policy 则 policy→audit 单向无环） |
| `app/audit.py` | 审计落库与执行明细日志 | _LOG_LOCK（64）、_AUDIT_READ_ENDPOINTS（169，audit_record 域内常量）、audit_record（286-298）、audit_since_cursor（2192-2198）、log_execution（868-875） |
| `app/runner.py` | 执行面：能力探测/argv/子进程/作业/fetch 执行/隧道数据面 | detect_capabilities（335-375）、build_argv（880-904）、child_env（913-936）、decode_output（939-950）、作业管理段（953-1053：_job_log_path/_sanitize_job_id/job_watchdog/kill_job/job_output_reader/recover_jobs_on_startup）、http_fetch 执行段（546-550 常量、595-613 _classify_fetch_error、616-700 do_fetch）、隧道段（114-118 TUNNELS/TUNNELS_LOCK/TUNNEL_MAX/DATA_POOL_MIN、705-863 pump/keeper/feed/ttl_guard/tunnel_close）、CFG_HUB_DATA_HOST（810）、job 作业表 JOBS/JOBS_LOCK/JOB_WATCHERS（65-69） |
| `app/api.py` | AgentHandler 全部端点 + manager 会话 | AgentHandler（1056-1871 全部方法）、管理 API 辅助段（1873-1959：_MGR_SESSIONS/_MGR_SESSION_TTL/_MGR_PERMS_KEYS/mgr_session_put/mgr_session_get/validate_mgr_permissions/mgr_manager_add） |
| `app/uplink.py` | 注册/心跳出站 | register_to_hub（2035-2067）、register_with_retry（2086-2103）、manager_heartbeat_one（2106-2174）、heartbeat_loop（2201-2226）、_offline_wait_probe（2229-2248）、_local_ip（2251-2260） |
| `app/cli.py` | CLI 与组合根 | _cli_add_manager（2263-2304）、main（2322-2388） |

微调说明（相对定案清单的偏差与依据，实现时不得再改归属）：
- config-protected 归一化判定（normalized_config_target/command_writes_config/_CONFIG_WRITE_MARKS）**归 policy.py**（定案原文如此）：调用方为 policy 内部（check_mgr_cmd→cmd_write_semantic）与 api（api→policy 方向自然），且判定为纯文本匹配零配置依赖。
- apply_ops_config/_validate_ops_value **归 policy.py**（定案未显式指定，此处按耦合细化）：apply_ops_config 内部调用 audit.log_execution（agent.py:2017 代码事实）——若归 conf 将形成 conf→audit→conf 循环导入（log_execution 需 conf 的 EXEC_LOG/LOGS_DIR），归 policy 则依赖单向（policy→conf/audit 均无回边）。OPS_KEYS/_SAFE_LAYER_KEYS/ops_config_values/_ops_cfg_hash 保持归 conf（纯配置域，被 policy/api/uplink 引用）。
- `check_url_policy` 归 policy.py（准入策略域），`do_fetch`/`_classify_fetch_error` 归 runner.py（执行域）——runner→policy 单向依赖，策略可独立单测。
- 隧道数据面（pump/keeper/guard/close）归 runner.py：与 job_output_reader/job_watchdog 同为"后台线程执行体"域。
- `_AUDIT_READ_ENDPOINTS` 归 audit.py（audit_record 的域内常量）；`_MGR_TOOL_FAMILIES` 归 store.py（managers 表域常量，policy/api 引用）。
- CLI 对 `_MGR_CRED_PLAIN[name] = cred`（agent.py:2301）的跨模块写入改经 cred.cache_manager_credential(name, cred)——遵守全局单例唯一归属规则。

#### Scenario: 模块拆分落盘且 shim 兼容入口可用
- **WHEN** 实现完成后在仓库根执行 `python agent/agent.py --version`（或 `python -c "import sys; sys.path.insert(0,'agent'); import agent; print(agent.AGENT_VERSION)"`）
- **THEN** 输出版本号与拆分前一致（`3.3.0`），且 `agent/app/` 目录恰含上表 10 个 .py 文件、`agent/agent.py` 不超过 150 行（shim 薄壳）

#### Scenario: 全局单例唯一归属
- **WHEN** 对 `agent/app/` 全模块做静态检查（grep 模块级可变全局赋值：CFG/_ADB_CONN/JOBS/TUNNELS/_MGR_SESSIONS/_MGR_CRED_PLAIN/miss_counter/CFG_HUB_DATA_HOST/_LOG_LOCK）
- **THEN** 每个全局单例仅在其归属模块出现模块级定义，其他模块一律经归属模块提供的访问函数读写（`from .conf import get_config` 等），不存在跨模块 `CFG["k"]=v` 式直接赋值

#### Scenario: shim re-export 完整性
- **WHEN** 执行 shim 静态自检：`python -c "import sys; sys.path.insert(0, 'agent'); import agent"` 后逐一 `getattr` 断言 re-export 清单中每个符号（AGENT_VERSION/BASE_DIR/CONFIG_PATH/CFG/load_config/load_config_quiet/hash_credential/verify_credential/new_manager_credential/adb_init/adb_q/adb_ex/migrate_legacy_token/audit_record/audit_since_cursor/log_execution/check_manager/check_token/check_command_blacklist/check_path_boundary/check_mgr_tool/check_mgr_path/check_mgr_cmd/check_mgr_rw_write/command_writes_config/normalized_config_target/detect_capabilities/build_argv/child_env/kill_job/recover_jobs_on_startup/register_to_hub/register_with_retry/heartbeat_loop/apply_ops_config/AgentHandler/main 等，全清单以 D-v4-2 决策附录为准）
- **THEN** 全部符号非 None 且与 app 包内同名对象同一（`agent.hash_credential is app.cred.hash_credential`）

#### Scenario: 测试与引导脚本零修改
- **WHEN** 对 `tests/` 目录与 `run_matrix.py` 做内容比对（拆分前后 git diff）
- **THEN** `tests/_adv_agent_bootstrap.py`、`tests/test_sovereignty.py`、`tests/test_resilience.py`、`run_matrix.py` 零字节变化；`test_sovereignty.py` 的 `spec_from_file_location("agent_mod", AGENT_DIR/"agent.py")` 加载后 `agent_mod.hash_credential`/`agent_mod.verify_credential` 可用

### Requirement: R2 BASE_DIR 三态定位

系统 SHALL 在 `app/conf.py` 提供唯一函数 `locate_base_dir()`，按运行形态返回数据目录（config.json/agent.db/jobs/logs 所在目录）：zipapp 态返回 .pyz 文件所在目录；源码态返回 `agent/` 目录（与现状 `Path(agent.py).parent` 一致）；PyInstaller frozen 态返回 exe 所在目录（现状语义保留）。全部路径常量（CONFIG_PATH/JOBS_DIR/LOGS_DIR/EXEC_LOG/DB_PATH）SHALL 由该函数派生，模块内不得出现第二处 BASE_DIR 计算。

判定优先级：① `sys.frozen` → `dirname(abspath(sys.executable))`；② `sys.argv[0]` 以 `.pyz`/`.zip` 结尾且文件存在 → `dirname(abspath(sys.argv[0]))`；③ 回退源码语义 → `dirname(dirname(abspath(__file__)))`（conf.py 双亲 = agent/）。

#### Scenario: 源码态定位不变
- **WHEN** 以 `python agent/agent.py`（runpy/run_matrix/_adv_agent_bootstrap 同款）或 `python -m app`（cwd=agent/）启动
- **THEN** BASE_DIR == `agent/` 绝对路径，config.json/agent.db/jobs/logs 路径与拆分前逐字节一致（`str(BASE_DIR/"config.json")` == 拆分前 `str(CONFIG_PATH)`）

#### Scenario: zipapp 态定位到 pyz 同目录
- **WHEN** 构建 `agent/agent.pyz` 后复制到空目录 D 并在该目录执行 `python D/agent.pyz`（配 D/config.json）
- **THEN** agent 读写的 config.json/agent.db/jobs/logs 均落 D/（jobs/ 与 logs/ 在 D/ 下创建），`/ping` 响应 version 正常，D/ 之外无数据文件产生

#### Scenario: frozen exe 态定位保留
- **WHEN** PyInstaller 构建 dist/agent.exe 并复制 exe + config.json 到独立目录执行
- **THEN** BASE_DIR == exe 所在目录（`sys.frozen` 分支），行为与拆分前 build_exe 产物一致（`--version` 输出版本、config 缺失报 `[FATAL] 缺少配置文件` 指向 exe 目录路径）

#### Scenario: 定位函数唯一性
- **WHEN** grep `agent/app/` 全模块中 `__file__`、`sys.executable`、`sys.argv[0]` 的出现位置
- **THEN** 三者仅在 `conf.py` 的 `locate_base_dir()` 内出现（`__main__.py` 入口转发与 shim 的 sys.path 处理除外），其他模块经 `from .conf import BASE_DIR` 引用

### Requirement: R3 zipapp 构建与分发链路

系统 SHALL 提供 `agent/build_pyz.py` 构建脚本：组装 `app/` 包为临时目录 → `zipapp.create_archive` 产出 `agent/agent.pyz`（入口 `main="app.__main__:main"`，interpreter 置 None 不带 shebang）→ 构建后自检（以当前解释器运行 pyz 的 `--version` 参数，打印版本后退出码 0）。`start-agent.bat` SHALL 按 agent.pyz → agent.exe → agent.py 优先级启动并保留 hub_url 占位符拒启逻辑；`make_split_packages.py` SHALL 在 agent-win/linux 包打入 agent.pyz（已构建时）+ agent.py shim + app/ 源码目录（排除 __pycache__），agent.exe 保留可选（dist 存在才打入），校验段同步 pyz 断言；`build_exe.py` SHALL 保持以 `agent/agent.py`（shim）为入口可构建（静态 import 链完整则零改动，必要时追加 `--paths agent` 与 hiddenimports）。

#### Scenario: build_pyz 产物与自检
- **WHEN** 执行 `python agent/build_pyz.py`
- **THEN** 生成 `agent/agent.pyz`；随后脚本自检 `python agent/agent.pyz --version` 退出码 0 且 stdout 含版本号；pyz 内含 `app/` 全部 10 模块与 zipapp 根 `__main__.py`（`zipfile.ZipFile("agent/agent.pyz").namelist()` 断言）

#### Scenario: bat 启动优先级与占位符拒启
- **WHEN** 部署目录同时存在 agent.pyz 与 agent.py（无 exe），双击 start-agent.bat 且 config.json 含 `<hub` 占位符
- **THEN** 先触发占位符拒启提示（exit /b 1）；占位符修正后再次启动则日志显示以 python 运行 agent.pyz（非 agent.py）；仅当 pyz 不存在时回退 agent.exe / agent.py

#### Scenario: 分发包内容与校验
- **WHEN** 先 `python agent/build_pyz.py` 再执行 `python make_split_packages.py`
- **THEN** agent-win 与 agent-linux 包内同时含 agent.pyz、agent.py、app/ 全部源码（无 __pycache__/.pyc，递归过滤 app/ 子树）、config.json 模板、部署说明（README 表格新增 app/ 与 agent.pyz 行）；win 包另含 start-agent.bat 与 agent.exe（dist 存在时）；**junk 断言（basename 下划线开头过滤）必须豁免 `app/__init__.py` 与 `app/__main__.py` 两个包结构件**（否则校验段误判垃圾断言失败——代码事实 make_split_packages.py:230-231），agent.pyz 单文件不受影响；校验段断言 pyz 已打入（dist 构建存在时）且既有断言（hub_url 脱敏/无运行态字段/start-agent.bat 存在）全部保留；hub 全量包同步豁免（其 os.walk 覆盖 agent/app/ 子树）

#### Scenario: PyInstaller exe 构建兼容
- **WHEN** 执行 `python agent/build_exe.py`（以 shim agent.py 为入口）
- **THEN** 构建成功产 dist/agent.exe 且 ≤15MB（既有校验）；exe 冒烟 `dist/agent.exe --version` 输出版本（PyInstaller 静态分析 shim 的 `from app.cli import main` 链自动收集 app 包全部子模块；若分析缺失，build_exe.py 追加 `--paths agent` 修复并在脚本注释记录）

### Requirement: R4 兼容矩阵（入口与数据零破坏）

系统 SHALL 保证四类既有入口与数据在拆分后零改动可用：① runpy 引导（`runpy.run_path("agent/agent.py", run_name="__main__")`）；② CLI（`python agent.py add-manager <name>` 与 `python agent.pyz add-manager <name>` 等价）；③ 七套件测试（537 断言全绿，测试文件零修改）；④ 数据兼容（既有 agent/agent.db 与 config.json 原样可用，schema/字段零变化）。

#### Scenario: runpy 引导行为不变
- **WHEN** 以 `_adv_agent_bootstrap.py` 同款方式启动 agent（runpy run_path + cwd=agent/），壳就绪
- **THEN** 注册/心跳/派活全链路与拆分前一致（/register 成功、心跳 200、/exec 返回 exit=0），BASE_DIR 语义不变（agent/ 下 jobs/logs 正常落盘）

#### Scenario: CLI 双形态等价
- **WHEN** 分别执行 `python agent/agent.py add-manager m1` 与 `python agent/agent.pyz add-manager m2`（同一 agent.db 环境）
- **THEN** 两形态均打印 `凭据(仅显示一次,请立即保存): mgr_…` 且退出码 0，managers 表各新增一条 permissions=NULL 记录；`--permissions <json文件>` 与 `--hub-url <url>` 参数两形态解析结果一致

#### Scenario: 七套件回归零改动全绿
- **WHEN** 拆分合并后运行全部七套件（test_e2e/test_agent_live/test_permissions/test_interceptor/test_auth/test_resilience/test_sovereignty 及 test_fetch/test_tunnel/test_help/test_adversarial 全量，经 run_matrix 或等价单命令）
- **THEN** 全部断言通过（失败数 0），`git diff tests/` 为空；sovereignty/resilience 经 shim re-export 满足其对 agent 内部符号的 import

#### Scenario: 数据兼容原样可用
- **WHEN** 用拆分前产生的 agent/agent.db（含 managers/audit 数据）与 config.json（含 agent_token/path_boundary/黑名单）直接启动新版 agent
- **THEN** 不触发任何 schema 变更或数据迁移（sqlite3 `.schema` 输出与拆分前一致）；既有 default 纳管方凭据可正常心跳与派活；config.json 字段被原样读写（注册热回写后 diff 仅 agent_token/capabilities 等既有运行态字段）

### Requirement: R5 行为不变性（纯重构边界）

系统 SHALL 保持拆分零行为变化：12 个 REST 端点路由与出入参、鉴权复核链顺序（tool 族开关→全机黑名单→cmd_deny/ro 写→config-protected→全机路径→per-manager 路径）、心跳语义（per-manager 独立/404×3 自愈/reload 协商/audit 游标）、CLI 语义、审计落库语义（读类放行不记/拒绝必记/失败降级 WARN）逐项不变。新增行为 SHALL 仅限：zipapp 入口（`--version`/`--help` 帮助参数）与 BASE_DIR 三态定位。

#### Scenario: 端点面与复核链不变
- **WHEN** 对照拆分前后对 agent 发起全端点探测（/ping 免 Bearer、其余无凭据 401、错凭据 401、黑名单命令 403 recheck、per-manager 未授权 403、config.json 写 403 config-protected、fs/read config.json 200）
- **THEN** 每端点状态码与响应体结构与拆分前逐项一致（可用既有七套件断言背书——套件全绿即本场景通过）

#### Scenario: 心跳与 CLI 语义不变
- **WHEN** 观察新版 agent 运行期行为：心跳体含 manager_name/cfg_hash/audit_since；404×3 触发重注册（default）或 offline-wait（非 default）；`add-manager` 帮助文案与凭据打印格式不变
- **THEN** 日志关键词（`[WAIT] 壳未就绪`/`[OK] 运维配置已热重载`/`凭据(仅显示一次,请立即保存):`）与拆分前完全一致，无新增/丢失行为

#### Scenario: 新增面白名单
- **WHEN** 对拆分 diff 做行为审查：列出所有"新增的用户可观测行为"
- **THEN** 新增面仅为 ① `python agent.pyz` 可直接运行（源码态分发新形态）；② `--version`/`--help` 参数打印版本/帮助后退出 0（仅 zipapp 态与显式传参时；源码态 `python agent.py` 无参行为与拆分前一致：启动服务而非打印帮助——保持 main() 零参默认路径不变）；③ BASE_DIR 三态。此外无任何端点、鉴权、分权、审计、CLI 语义变化
