# D-v4-4 tasks：agent 用户模板体系

## 1. agent 侧 users/ 模板体系

- [ ] 1.1 conf.py 加 USERS_DIR 常量（agent/users/）+ 模板扫描函数
      `list_user_templates()`（返回 [{name, desc, k_set, permissions_summary}]，
      mtime 热加载缓存）。**验证**：无 users/ 目录 → 返回 []+自动播种；读 4 个
      内置模板返回 4 项
- [ ] 1.2 内置模板落盘：首启无 users/ 时播种 `_admin.json`/`ops.json`/
      `readonly.json`/`guest.json`（结构 name/desc/permissions/k=null；
      _admin permissions=全权+k 为 null 随机）。**验证**：首启后 4 文件存在
      且 JSON 可解析
- [ ] 1.3 cli.py `user` 子命令组：`user list` / `user show <name>` /
      `user add <name> [--template <t> | --k <明文> --rw <ro|rw>]` /
      `user remove <name>`（`_` 前缀内置拒绝删除）。**验证**：add 后模板文件
      存在且 k 与提交一致；remove 后消失；remove _admin 被拒
- [ ] 1.4 首启播种联动：managers 表空时按模板批量建行——k 非 null 组直接
      用模板 k 做哈希落库（凭据=模板 k）；k null 组随机生成打印一次。
      **验证**：全新 agent.db 首启后 managers 4 行（_admin/ops/readonly/guest），
      ops 组凭据=模板 k 能通过 verify_credential

## 2. agent 侧接入校验链（组名+k 匹配）

- [ ] 1.5 NEW 端点 `GET /manager/whoami`（纳管方凭据鉴权）：返回
      `{name, template_source(模板文件名含后缀，null=CLI 随机), k(模板内
      k 明文，null=随机模式)}`——hub adopt 流程双校验的数据源。
      **验证**：ops.json 组凭据调 whoami → template_source=ops.json 且
      k=模板 k；随机组 → template_source=null
- [ ] 1.6 managers 表幂等加列 `template_source`（模板文件名，null=CLI 随机），
      /manager/list 返回该字段。**验证**：模板接入行带 template_source

## 3. hub 侧按组接入与多身份

- [ ] 2.1 gateway.db agents 表幂等加列 `manager_name TEXT DEFAULT 'default'`；
      存量行迁移 'default'。**验证**：老库升级后行带 manager_name='default'
- [ ] 2.2 adopt 参数加 `manager_name`（=users/ 文件名含后缀，默认
      default）+ `k`——adopt 流程内双校验：①cred 打 /manager/login（既有）
      ②whoami 取 template_source/k 与提交值全等比对——任一不过 403
      「组名或 k 不匹配」；唯一键 (hostname, manager_name)，同机不同模板
      文件可分别接入。**验证**：同机 adopt ops.json（k 对）→ 接入；
      k 错 → 403；manager_name 与 template_source 错配 → 403；同组重复
      → 400 冲突；不同模板文件同机 → agents 表 2 行
- [ ] 2.3 派活路由：agent_client 按 (host, manager_name) 取凭据——
      tools.py proc_exec 等的 arguments 加可选 `manager` 字段（缺省 default）；
      B 机账户 allowed_hosts 语义不变（仍按 host）。**验证**：同机两组分别
      派活，audit 记录各自 manager_name；缺省走 default
- [ ] 2.4 admin_api adopt 端点收 manager_name（文件名含后缀）+ k，
      透传 scheduler 双校验；审计记录带组名与校验结果（k 明文不落审计）。
      **验证**：adopt 后 audit_log 命令行含组名；审计无 k 明文
- [ ] 2.5 web/index.html adopt 表单加「用户组名」输入框（默认 default）+
      目标机详情显示 manager_name。**验证**：手动 adopt 流程可见可选

## 4. 回归与交付

- [ ] 3.1 全量回归：run_matrix 七套件 591 断言全绿 + 新增断言 ≥25
- [ ] 3.2 数据兼容：存量 agent.db（default 行）/存量 gateway.db（无列）
      升级启动正常；resilience/sovereignty 两套件在迁移库上全绿
- [ ] 3.3 文档：README 快速开始第 2 步改「init 引导含用户组播种」；
      docs/README-hub.md adopt 段加组名说明；docs/spec/ 落
      d-v4-4-user-templates.md
- [ ] 3.4 打包：agent 包内含 users/ 目录（4 内置模板）；make_split_packages
      断言同步；重打三包落 release/v3.4.0/
