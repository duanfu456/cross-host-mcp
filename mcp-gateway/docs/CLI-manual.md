# cross-host-mcp agent CLI 手册（v3.4.0）

> 适用对象：目标机机器主人（agent 侧操作全部在 agent 目录下执行）
> 版本：v3.4.0（2026-12-31，含 D-v4-4 用户模板体系）

## 快速上手（3 条命令）

```bat
cd agent
python agent.py init                    ← 首次配置引导（无 config 时自动进入）
python agent.py user list               ← 查看用户模板
python agent.py add-manager ops --role ops   ← 建纳管方（打印凭据一次）
```

## 命令总览

| 命令 | 用途 |
|---|---|
| （无参数） | 启动 agent 服务（无 config 自动进入 init 引导） |
| `init` | 首次配置引导（交互五问 + 工具自动发现） |
| `add-manager <名称>` | 创建纳管方（生成凭据打印一次） |
| `user list / show / add / remove` | 用户模板管理（users/ 目录） |
| `--version` / `--help` | 版本 / 帮助 |

---

## 1. init —— 首次配置引导

```bat
python agent.py init
```

交互五问（全部有默认值，回车即过）：

```
① 监听端口 [9701]:
② path_boundary 文件红线 [C:\agent-data]:
③ 命令黑名单 [format , reg delete, shutdown]:
④ 审计留存天数 [90]:
⑤ 自动发现工具（扫描 PATH 与常见解释器）:
     1. curl       C:\Windows\system32\curl.exe
     2. git        C:\Program Files\Git\cmd\git.exe  2.40.0
     3. node       C:\nodejs\node.exe                20.11.0
     4. python     D:\python\python\python.exe       3.12.0
     5. pwsh       C:\Program Files\PowerShell\7\pwsh.exe  7.4.1
    写入 config.tools（回车=全部，输入编号如 1,3,5）:
```

**工具自动发现机制**：扫描 PATH 对 10 个内置工具（pwsh/powershell/cmd/
python/python3/bash/git/node/npm/curl）做存在性+版本探测；选中的以声明
形态写入 `config.json` 的 `tools` 段（真实路径+描述），后续可手改该文件增删。

**无 config 直接启动服务**也会自动进入此引导（生成后继续启动，不中断）。

非交互形态（无人值守）：

```bat
python agent.py init --port 9701 --boundary "C:\data,C:\logs" ^
                     --blacklist "format , shutdown" --retention 90 ^
                     --auto-detect
```

（`--auto-detect` = 跳过挑选，自动发现全部内置工具写入）

---

## 2. user —— 用户模板管理（D-v4-4 新增）

用户模板存放在 `agent/users/` 目录，**每个模板一个 json 文件**（文件名即
用户组名）。首次启动自动播种 4 个内置模板：

| 文件 | 说明 | k |
|---|---|---|
| `_admin.json` | 首纳管方/root（全权，机器主人自用） | — |
| `ops.json` | 运维组：可执行/可读/作业，禁写 | 可配 |
| `readonly.json` | 只读组：仅列目录/读文件 | 可配 |
| `guest.json` | 访客组（自定义示例，按需改） | 可配 |

模板结构（可直接编辑 json）：

```json
{
  "name": "ops",
  "desc": "运维组：可执行/可读/作业，禁写",
  "permissions": {
    "tools": {"exec": true, "fs_read": true, "fs_list": true,
               "fs_write": false, "job": true},
    "paths_allow": [], "cmd_deny": [], "rw_level": "rw"
  },
  "k": "ops-team-2026"    ← 可选；null=随机凭据模式
}
```

### 子命令

```bat
python agent.py user list                    ← 列出全部模板
python agent.py user show ops.json           ← 查看模板详情
python agent.py user add dev.json --template ops.json    ← 按 ops 复制新模板
python agent.py user add fixed.json --k "固定凭据"        ← 自定义模板+固定 k
python agent.py user remove dev.json         ← 删除模板（_ 前缀内置不可删）
```

### k（凭据）的两种模式

| 模板 k | 含义 | hub 接入时 |
|---|---|---|
| `"k": "你的固定凭据"` | **固定凭据模式**：凭据预置在模板里，所有 hub 用同一个 k 接入此组 | 填文件名 + 该 k，完全对应才接入 |
| `"k": null`（或缺省） | **随机凭据模式**：add-manager 随机生成打印一次 | 填文件名 + 打印的那次凭据 |

> 安全说明：k 明文写在 users/ 文件里（你已确认容忍）——文件可读=机器主人，
> 信任边界自然。agent.db 只存哈希；hub 侧存混淆密文。

---

## 3. add-manager —— 创建纳管方

```bat
python agent.py add-manager <名称> [--role readonly|ops|full] [--hub-url <url>]
```

- 凭据**随机生成打印一次**（不落盘明文，agent.db 仅存哈希）
- `--role` 三档模板；`--hub-url` 可选（心跳目标，后可改）
- 播种说明：**managers 表为空时首启会按 users/ 模板自动批量创建纳管方**
  （k 固定组直接用模板 k；k null 组随机生成打印一次）——见启动日志 `[SETUP]`

---

## 4. 服务运行

```bat
python agent.py        ← 前台启动（无 config 自动进 init 引导）
```

启动后：
- 监听 `0.0.0.0:9701`（防火墙仅允许 hub 机源 IP 访问）
- `[WAIT] 未被纳管` = 等待壳侧接入（adopt）
- `[SETUP] 已按用户模板播种 N 个纳管方` = users/ 模板已生效
- 心跳按纳管方独立上报（hub_url 非空的组）

---

## 5. hub 端接入口径（配合说明）

hub 管理页「接入已有 agent」弹窗需填：

| 字段 | 填什么 |
|---|---|
| agent 地址 | `http://<目标机IP>:9701` |
| 壳侧显示名 hostname | 列表行标识（如 `duanfu-win`） |
| **用户组名** | users/ 模板文件名**去 .json 后缀的短名**，如 `ops`（带后缀写也能识别，落表统一短名） |
| **接入凭据** | 固定 k 组 = 模板内 k 值；随机组 = 播种时打印一次的凭据 |

**单值口径**：接入凭据即模板 k——固定 k 组 add-manager 按模板签发凭据，
同一值过两道校验（agent 鉴权 + whoami 组名/k 对账）；随机组模板无 k，
凭据半边比对自然跳过。

**校验规则**：组名（短名）与凭据必须与 agent 侧模板**完全对应**才接入——
任一不匹配 → 403「组名或 k 不匹配」（不区分哪项失败，防枚举）。

**同一台机器可以用不同用户组分别接入**（hostname + 组名 组合唯一）：
如账户 A 以 `readonly` 只读操作、账户 B 以 `ops` 运维操作，
互不干扰，审计各记各的组名。

**接入错了？** 管理页目标机操作列「删除」即可移除该条接入（agent 侧不受
影响，可重新接入）；rotate 凭据用「更新凭据」按「主机+组」精确定位同步。

---

## 6. 常见问题

**Q: 首次启动提示进入配置引导？**
A: 无 config.json——按引导走完即自动生成并继续启动。

**Q: 工具自动发现少了某个工具？**
A: 该工具不在 PATH。手动在 `config.json` 的 `tools` 段补：
```json
"tools": { "mytool": {"path": "C:\\path\\to\\mytool.exe", "desc": "描述"} }
```

**Q: hub 接入报「组名或 k 不匹配」？**
A: 核对两点——① 组名与 users/ 模板对应（写短名如 `ops`，或文件名
`ops.json`，两者均可识别）；② 凭据与该模板签发的凭据完全一致（固定 k
组即模板内 `k` 字段值，区分大小写）。任一不符即 403。

**Q: 固定 k 想换掉？**
A: 编辑 users/ 模板的 k 字段 → `python agent.py add-manager` 重新落哈希
（或直接改 managers）→ 通知 hub 管理员更新壳侧凭据（POST /api/agents/credential）。
