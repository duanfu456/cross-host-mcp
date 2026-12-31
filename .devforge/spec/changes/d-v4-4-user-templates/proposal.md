# D-v4-4 提案：agent 用户模板体系（users/ 目录 + 固定 k 明文容忍 + hub 按组接入）

## Why

agent 侧的多用户组能力（managers 表：凭据/权限五维/限额/日志策略）已存在，
但体验断裂：

1. **模板硬编码**——readonly/ops/full 三个角色写死在代码里，机器主人想自定义
   用户组必须改代码重发；
2. **凭据不可预置**——add-manager 一律随机生成打印一次，固定团队场景下
   "凭据预先配好、hub 端直接填"的运维习惯无法满足；
3. **hub 端不知道 agent 有哪些用户组**——adopt 只填凭据，凭据错了才报错，
   "该选哪个用户"全靠口头约定；
4. **一机一身份**——agents 表 hostname 唯一键，agent 侧配了多组也只用得上
   adopt 绑死的那一个。

用户决策（2026-12-31 会话）：**k 明文写入模板文件，用户明确容忍**——
agent 机器本就是机器主人自己的，文件可读=机器主人，信任边界自然；
换取"模板可编辑、凭据可预置、分发零摩擦"的运维体验。

## What Changes

### agent 侧（主要工作量）

1. **`agent/users/` 模板目录**（NEW）：
   - 首启播种 4 个默认模板：`_admin.json`（root 全权）/ `ops.json`（运维）/
     `readonly.json`（只读）/ `guest.json`（自定义示例）
   - 模板结构：
     ```json
     {
       "name": "ops",
       "desc": "运维组：可执行/可读/作业，禁写",
       "permissions": {"tools": {...}, "paths_allow": [], "cmd_deny": [],
                        "rw_level": "rw", "limits": {}},
       "k": "ops-team-2026"          ← 明文 k；null/缺省=add-manager 随机模式
     }
     ```
   - `_` 前缀文件（如 `_admin.json`）为内置模板，name 不可与自定义冲突
   - 文件改动热加载（mtime 检测，与 ops config 同款机制）

2. **CLI `user` 子命令**（NEW）：
   - `user list`：列出 users/ 全部模板（名称/desc/权限摘要/k 已配=✓）
   - `user add <name> --template ops`：按模板建模板文件副本
   - `user add <name> --k <明文> --rw rw ...`：自定义模板
   - `user remove <name>`（内置 `_admin` 不可删）
   - `user show <name>`：模板详情

3. **首启播种**：无 managers 行时按 users/ 模板批量创建（4 组），
   k 非 null 的组直接用模板 k 作为凭据（哈希落库），k 为 null 的组
   随机生成打印一次

4. **接入校验链改造**（hub 提交的组标识 = users/ **文件名带后缀**，如
   `ops.json`——用户明确口径）：
   hub 提交 `manager_name`（=模板文件名含后缀）+ `k` → agent 校验：
   a) `users/<manager_name>` 文件**存在**（精确文件名匹配，含后缀）
   b) 模板内 `k` 字段与提交的 k **完全一致**（字符串全等）
   两项都命中 → 接入成功，绑定该模板权限（managers 落哈希）；
   任一不命中 → 403（组名或 k 不匹配，不区分哪项失败——防枚举）
   特例：`default` 存量组与 k=null 随机模式维持既有链路（add-manager）

### hub 侧

5. **agents 表幂等加列 `manager_name TEXT DEFAULT 'default'`**：
   - adopt 表单新增两个字段：「用户组名」= users/ **文件名带后缀**（如
     `ops.json`）+「k」= 模板内 k 值——两者与 agent 侧模板**完全对应**
     才允许接入（机器主人把文件名+k 一起分发给 hub 管理员）
   - 唯一键语义 `(hostname, manager_name)`：同机不同组（不同模板文件）
     可分别接入（存量行迁移默认 'default'）
   - 派活路由按 (host, manager_name) 取对应凭据；审计双维度落库

6. **管理页**：adopt 表单加组名字段；目标机详情显示所属用户组

### Non-Goals

- 不做模板加密存储（用户明确容忍明文；将来如需可加 agent_secret.key
  加密层，接口已按 k_enc 预留）
- 不做 hub 远程创建 agent 用户组（组是机器主人本地资产，经 CLI/文件管理；
  hub 只消费"组名+凭据"）
- 不改 managers 权限模型本体（五维/limits/log_policy 语义不变）

## Impact

- agent：`conf.py`（users 目录常量/模板扫描）、`store.py`（managers 加列
  template_source）、`api.py`（接入校验链/组名路由）、`cli.py`（user 子命令/
  首启播种）、`users/` 目录（NEW 4 个内置模板）
- hub：`scheduler.py`（adopt 参数/唯一键/派活路由）、`db.py`（幂等加列）、
  `admin_api.py`（adopt 参数）、`web/index.html`（adopt 表单）
- 测试：users/ 模板加载、CLI user 子命令、固定 k 接入校验、一机多组接入、
  存量迁移 default——预计 +25 断言
- 数据兼容：存量 agent.db managers 行不动（无模板来源的组照常工作）；
  存量 gateway.db agents 行 manager_name 迁移为 'default'
