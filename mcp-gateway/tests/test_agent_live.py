# -*- coding: utf-8 -*-
"""真机 agent 端到端补充验证（需：壳 + 真实 agent 进程都在本机运行）。

覆盖 tasks 5.2/5.4 验证点（D-v4-3：凭据来源=纳管方凭据，agent.db managers 表）：
  - /exec 同步执行（python 中文输出 / cmd 超时 kill / 黑名单拒绝 agent-recheck）
  - /fs/list /fs/read /fs/write 往返 + 路径越界拒绝 + EXISTS_NO_OVERWRITE
  - /job/start → log 增量 → status → cancel 全流程

运行：python tests/test_agent_live.py
"""
import base64
import json
import sqlite3
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ports import AGENT  # 端口集中定义（CHM_AGENT_PORT 环境变量可覆盖）

PASS = 0


def ok(cond, name):
    global PASS
    assert cond, f"FAIL: {name}"
    PASS += 1
    print(f"  ok  {name}")


_last_resp = {}  # 最近一次 /fs/write 响应（失败证据定位用）


def http(method, path, body=None, token=None, timeout=30):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(AGENT + path, data=data, method=method,
                                 headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode("utf-8") or "{}")
        except ValueError:
            return e.code, {}


def main():
    # D-v4-3：凭据来源=环境变量 CHM_TEST_MGR_CRED（run_matrix adopt 后注入）
    # 或 agent.db managers 首行（凭据明文不可逆——无明文时提示需环境变量）
    import os
    tok = os.environ.get("CHM_TEST_MGR_CRED") or ""
    if not tok:
        print("SKIP: 未设 CHM_TEST_MGR_CRED（纳管方凭据明文不落盘，"
              "由 run_matrix/adopt 流程注入）")
        return 0
    ok(bool(tok), "纳管方凭据已注入（CHM_TEST_MGR_CRED）")

    print("== 鉴权 ==")
    st, _ = http("GET", "/ping")
    ok(st == 200, "/ping 免 token（健康探测）")
    st, _ = http("POST", "/exec", {"tool": "python", "command": "print(1)"})
    ok(st == 401, "无 token /exec 401")
    st, _ = http("POST", "/exec", {"tool": "python", "command": "print(1)"},
                 token="WRONG-TOKEN")
    ok(st == 401, "错 token /exec 401")
    st, _ = http("POST", "/shell", {"x": 1}, token=tok)
    ok(st == 404, "契约外端点 404")

    print("== /exec 同步 ==")
    st, d = http("POST", "/exec", {"request_id": "e2e-exec-1", "tool": "python",
                                   "command": "print('中文输出测试 OK')",
                                   "timeout_s": 30}, token=tok)
    ok(st == 200 and d["exit_code"] == 0, "python 同步执行 exit=0")
    ok("中文输出测试 OK" in d["stdout"], "中文输出可读（UTF-8 注入生效）")
    ok(d["duration_ms"] > 0, "耗时回传")
    st, d = http("POST", "/exec", {"request_id": "e2e-exec-2", "tool": "cmd",
                                   "command": "ping -n 30 127.0.0.1 >nul",
                                   "timeout_s": 3}, token=tok)
    ok(st == 200 and d.get("timed_out") is True, "超时 kill 标记（3s 对 30s 命令）")
    st, d = http("POST", "/exec", {"request_id": "e2e-exec-3", "tool": "cmd",
                                   "command": "format d:", "timeout_s": 10}, token=tok)
    ok(st == 403 and d.get("recheck") is True, "命令黑名单拒绝（agent-recheck）")
    ok("format" in d.get("error", ""), "拒绝原因回传")

    print("== /fs 三端点 ==")
    base = r"C:\Users\duanf\WorkBuddy\2026-12-28-21-42-24\mcp-gateway\hub"  # hub 目录化
    st, d = http("POST", "/fs/list", {"path": base}, token=tok)
    ok(st == 200 and any(e["name"] == "server.py" for e in d["entries"]), "fs/list 正常")
    st, d = http("POST", "/fs/list", {"path": r"C:\Windows"}, token=tok)
    ok(st == 403 and d.get("recheck"), "路径越界拒绝（path_boundary 外）")
    test_path = base + r"\_e2e_test_file.txt"
    # 幂等清理：上轮写入的残留文件会让本轮首写撞 EXISTS_NO_OVERWRITE
    # （run_matrix 自动清理清单不含此文件——测试自身保证可重复执行）
    try:
        os.remove(test_path)
    except OSError:
        pass
    st, d = http("POST", "/fs/write", {"path": test_path,
                                       "content_base64": base64.b64encode("你好e2e".encode()).decode(),
                                       "overwrite": False}, token=tok)
    _last_resp["fs/write"] = (st, d)
    ok(st == 200 and d["written_bytes"] > 0,
       f"fs/write 成功（返回字节数）——响应: st={st} d={json.dumps(d, ensure_ascii=False)[:150]}")
    st, d = http("POST", "/fs/write", {"path": test_path, "content_base64": "eA==",
                                       "overwrite": False}, token=tok)
    ok(st == 400 and d.get("error") == "EXISTS_NO_OVERWRITE", "默认不覆盖（EXISTS_NO_OVERWRITE）")
    st, d = http("POST", "/fs/write", {"path": test_path, "content_base64": "eA==",
                                       "overwrite": True}, token=tok)
    ok(st == 200, "overwrite 覆盖成功")
    st, d = http("POST", "/fs/read", {"path": test_path}, token=tok)
    content = base64.b64decode(d["content_base64"]).decode("utf-8")
    ok(content == "x", "fs/read 往返一致")

    print("== /job 作业全流程 ==")
    st, d = http("POST", "/job/start", {"job_id": "e2e-job-1", "tool": "python",
                                        "command": "import time\nfor i in range(3):\n"
                                                   "    print(f'line-{i}', flush=True)\n"
                                                   "    time.sleep(1)"}, token=tok)
    ok(st == 200 and d.get("accepted") is True, "作业受理")
    # 作业 python 冷启动到首行输出实测可达 1.6s+（杀软扫描/机器负载），
    # 固定 sleep 1.0s 单次拉取必然漏采——改为轮询至 line-0 出现或 8s 超时
    # （断言语义不变：首段日志增量可拉到）
    for _ in range(16):  # 16 × 0.5s = 8s 上限
        st, d = http("GET", "/job/log?job_id=e2e-job-1&offset=0", token=tok)
        if "line-0" in d["chunk"]:
            break
        time.sleep(0.5)
    ok("line-0" in d["chunk"], "log 增量第一段")
    off1 = d["next_offset"]
    ok(off1 > 0, "next_offset 单调")
    time.sleep(1.2)
    st, d2 = http("GET", f"/job/log?job_id=e2e-job-1&offset={off1}", token=tok)
    ok(d2["chunk"].startswith("line-1") or "line-1" in d2["chunk"],
       "第二次拉取仅新增内容（无重复）")
    st, d = http("GET", "/job/status?job_id=e2e-job-1", token=tok)
    ok(d["state"] in ("running", "done"), "status 查询正常")
    time.sleep(2.2)
    st, d = http("GET", "/job/status?job_id=e2e-job-1", token=tok)
    ok(d["state"] == "done" and d["exit_code"] == 0, "作业终态 done exit=0")
    # cancel 流程
    st, d = http("POST", "/job/start", {"job_id": "e2e-job-2", "tool": "cmd",
                                        "command": "ping -n 300 127.0.0.1 >nul"}, token=tok)
    ok(st == 200 and d.get("accepted"), "第二个作业受理")
    time.sleep(0.8)
    st, d = http("POST", "/job/cancel", {"job_id": "e2e-job-2"}, token=tok)
    ok(st == 200 and d.get("cancelled"), "cancel kill 作业")
    st, d = http("GET", "/job/status?job_id=e2e-job-2", token=tok)
    ok(d["state"] == "cancelled", "cancel 后状态 cancelled")
    st, d = http("GET", "/job/status?job_id=no-such-job", token=tok)
    ok(d.get("state") == "lost", "不存在作业报 lost")

    print("== 本地执行日志 ==")
    log = open("agent/logs/executions.log", encoding="utf-8", errors="replace").read()
    ok("REJECTED" in log and "黑名单" in log, "被拒执行已留痕")
    ok(tok not in log, "本地日志无凭据明文")

    try:
        import os
        os.remove(test_path)
    except OSError:
        pass
    print(f"\n共 {PASS} 项断言全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
