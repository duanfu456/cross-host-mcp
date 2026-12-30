# README-client — MCP 客户端接入手册(B 机 WorkBuddy)

> 适用版本 v3.1.1 | 适用读者:**在 B 机 WorkBuddy 里接入并使用远程工具的人**。
> hub 机部署与目标机上线请看 [README-hub.md](README-hub.md)。

## 一、开始前你需要有

管理员已经完成的(没有就找管理员):

1. hub 机壳已启动(8765 可达);
2. 管理页给你建了接入账户(用户名+口令+角色模板,如 `b-work` / readonly);
3. 目标机已上线(你调 `hosts` 能看到机器)。

你手里要有:**base64(用户名:口令)**。生成方法(PowerShell):

```powershell
[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("b-work:你的口令"))
```

## 二、mcp.json 三种接入方式(按序尝试,前一种失败再换下一种)

编辑 `~/.workbuddy/mcp.json`,在 `mcpServers` 里追加条目(**三种任选其一,不要并存**):

> 端口说明:样例中的 `8765` 是壳 config.json `mcp_port` 的默认值;若管理员把
> `mcp_port` 设了 **0**(自动选空闲端口),请向管理员要壳启动控制台打印的
> **实际端口**,替换样例里的 8765(`:0` 不能直接填)。

### 方式 1(主路径):SSE + query 凭据

```json
{
  "mcpServers": {
    "remote-hub": {
      "type": "sse",
      "url": "http://<hub机IP>:8765/sse?auth=<base64(用户名:口令)>"
    }
  }
}
```

### 方式 2(备选):SSE + header 凭据(方式 1 实测失败时)

```json
{
  "mcpServers": {
    "remote-hub": {
      "type": "sse",
      "url": "http://<hub机IP>:8765/sse",
      "headers": { "Authorization": "Basic <base64(用户名:口令)>" }
    }
  }
}
```

### 方式 3(最终降级):mcp-remote stdio 桥接(两者皆败时;需 node/npx)

```json
{
  "mcpServers": {
    "remote-hub": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "http://<hub机IP>:8765/sse",
               "--header", "Authorization: Basic <base64(用户名:口令)>"]
    }
  }
}
```

改完**重启 WorkBuddy** 生效。三种都失败 → 报管理员(design Q1 记录的实测项)。

## 三、首次连接验证

1. 重启 WorkBuddy 后,MCP 列表出现 `remote-hub`;
2. `tools/list` 应**只看到你账户被授权的工具**(readonly 账户=4 个:hosts/fs_list/
   file_read/proc_status;看不到就是权限没配对,找管理员);
3. 调一次 `hosts`(无参数)→ 应返回目标机列表与各自 capabilities;
4. 每一步操作都会落审计——管理员在管理页「审计查询」能看到你的调用记录。

## 四、10 个工具速查表(D-v4-3)

| 工具 | 一句话用途 | 关键参数 |
|---|---|---|
| `help` | 自助文档:无参看目录+你账户的实时权限与在线机器;topic 看详情 | `topic?`(工具名或 jobs/auth/errors) |
| `hosts` | 列出白名单内目标机+能力清单(**每工具带 desc 描述**) | 无参 |
| `tools` | 查某机工具清单(name/desc/version/timeout_s——**D-v4-3 新增**) | `host` |
| `fs_list` | 列目标机目录内容 | `host`, `path`(绝对路径) |
| `file_read` | 读目标机文件(≤1MB 截断) | `host`, `path` |
| `file_write` | 写目标机文件(需 rw;默认不覆盖) | `host`, `path`, `content`, `overwrite?` |
| `proc_exec` | 同步执行命令(**≤120 秒**;tool 枚举放开到该机 capabilities) | `host`, `command`, `tool?`, `timeout_s?` |
| `proc_start` | 启动异步作业,立即返回 job_id | `host`, `command`, `tool?` |
| `proc_status` | 查作业:状态/增量日志/结果/取消 | `host`, `job_id`, `action?`, `log_offset?` |
| `http_fetch` / `tcp_tunnel` | 目标机本机 HTTP / 动态反向隧道(默认关,管理员按需开) | 见 help 详情 |

`tool` 可选值:该机 capabilities 动态集(内置 `pwsh`/`cmd`/`python`/`bash`/`git`/
`node`/`npm`/`curl` + 机器主人声明的自定义工具)——先 `tools` 或 `hosts` 看清单。

## 五、典型调用全流程

### 场景 A:看一眼再读文件(只读账户日常)

```
① help()                          ← 先学一遍,顺便看自己有哪些权限、哪些机器在线
② hosts()                          ← 确认目标机名(如 win-build-01)与有没有 python/git
③ fs_list(host="win-build-01", path="D:\data")
④ file_read(host="win-build-01", path="D:\data\config.ini")
```

### 场景 B:同步执行短命令(≤120 秒)

```
① proc_exec(host="win-build-01", command="git status", tool="git", timeout_s=30)
   → 直接拿 {exit_code, stdout, stderr}
② proc_exec(host="win-build-01", command="python -c \"print('你好')\"", tool="python")
   → 中文输出 OK(UTF-8 优先,GBK 兜底)
```

### 场景 C:30 分钟长作业全流程(build → 轮询 → 取结果)

```
① proc_start(host="win-build-01", command="python build_all.py --release", tool="python")
   → {"job_id": "a1b2c3d4e5f6", "accepted": true}

② proc_status(host, job_id, action="log", log_offset=0)
   → {"chunk": "...前段输出...", "next_offset": 4096, "done": false}
   ← 记下 next_offset,30~60 秒后再拉:
③ proc_status(host, job_id, action="log", log_offset=4096)
   → 只返回新增部分(增量,不重复消费)

④ proc_status(host, job_id, action="status")
   → state: running 继续等 / done 完成 / killed_timeout 超时 / cancelled 已取消 / lost 丢失

⑤ 终态后一步拿全量输出:
   proc_status(host, job_id, action="result")
   → {"state": "done", "exit_code": 0, "output": "...全量日志..."}

(中途反悔)
   proc_status(host, job_id, action="cancel")   → kill 进程树,state=cancelled
```

并发上限:每账户默认 3 个在途作业,超限报错;cancel 或终态后立即释放额度。

### 场景 D:写文件(需 rw 账户)

```
① file_write(host, path="D:\data\out.txt", content="hello")        ← 已存在会拒
② file_write(host, path="D:\data\out.txt", content="v2", overwrite=true)  ← 确认覆盖才传
```

## 六、help 工具用法(推荐:先 help() 学一遍再调用)

```json
{"name": "help", "arguments": {}}                            ← 目录层:工具简介 + 你的实时权限 + 在线机器
{"name": "help", "arguments": {"topic": "proc_exec"}}        ← 该工具参数表+3 个可复制示例+错误原因
{"name": "help", "arguments": {"topic": "jobs"}}             ← 作业模式完整教程(30 分钟长任务示例)
{"name": "help", "arguments": {"topic": "auth"}}             ← 鉴权三要素与锁定机制
{"name": "help", "arguments": {"topic": "errors"}}           ← 全部错误码表+处置建议
```

help 任何账户都能调(只读元信息,不含任何凭据);topic 写错会回退目录层并提示可用列表。

## 七、错误码速查表(完整版看 `help topic=errors`)

| 错误码 | 常见原因 | 你能做什么 |
|---|---|---|
| `PERMISSION_DENIED` | 工具没开/路径不在白名单/命令不在白名单 | 找管理员加覆盖项或换角色模板 |
| `PERMISSION_DENIED`(含 agent-recheck) | 目标机本机红线拒绝(路径边界/命令黑名单) | 壳侧权限改不了;找目标机管理员 |
| `READ_ONLY_ACCOUNT` | ro 账户调 file_write | 找管理员把账户改 rw |
| `COMMAND_BLOCKED` | 命中高危黑名单(CRITICAL 一律拦;HIGH 按账户) | 换安全的命令写法;确需放行走管理员 |
| `EXEC_ERROR`(agent offline) | 目标机掉线 | 等心跳恢复/通知管理员重启 agent |
| `EXEC_ERROR`(目标机离线/主机不在账户白名单) | 掉线超阈值/你的账户没这台机器的授权 | 重启目标机 agent;找管理员加主机覆盖项 |
| `EXEC_ERROR`(unsupported tool on host) | 该机没装你要的解释器 | 先 `hosts` 看该机 capabilities |
| `EXEC_ERROR`(unknown host) | 主机名写错(大小写敏感) | 核对 `hosts` 返回的准确主机名 |
| `IP_DENIED`(HTTP 403) | 你的来源 IP 不在账户白名单 | 找管理员把你的 IP 加进 allowed_ips |
| `AUTH_FAILED` / `ACCOUNT_LOCKED` | 口令错/连错 5 次锁 60 分钟 | 核对 base64 串;锁定等超时或让管理员解锁 |
| `SESSION_NOT_FOUND`(-32001) | SSE 会话失效(壳重启/账户被禁) | 重启 WorkBuddy 重连 |

## 八、FAQ

| 现象 | 排查 |
|---|---|
| **连接被拒**(连不上/401) | ① base64 串抄错或含空格→重新生成;② hub 机 8765 没放行→ping/Test-NetConnection 验证;③ query 方式不行→换 headers 方式,再换 mcp-remote;④ 都不行找管理员看壳是否在跑 |
| **账户被锁**(ACCOUNT_LOCKED) | 连续 5 次口令错误锁 60 分钟;确认 mcp.json 里的口令没写错后,等解锁或让管理员后台解锁 |
| **权限不足**(PERMISSION_DENIED) | 对照 `help()` 目录层里你的 effective_perms 摘要——想用哪个工具没开、哪台机器不在白名单一目了然;找管理员按需加覆盖项 |
| **tools/list 是空的** | 账户没绑模板也没覆盖项(默认全拒绝);找管理员选一个角色模板 |
| **中文乱码** | 极端混杂编码下可能出现替换符(GBK/UTF-8 混杂,agent 已做 UTF-8 优先+GBK 兜底+replace 保底),不影响结构与退出码 |
| **改了 mcp.json 没生效** | 必须重启 WorkBuddy;且三种方式只能留一个条目 |
