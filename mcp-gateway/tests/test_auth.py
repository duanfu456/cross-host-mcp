# -*- coding: utf-8 -*-
"""
test_auth.py — 鉴权模块单元测试（纯 assert）

运行：python test_auth.py
覆盖 tasks 2.2 验证点：
  - bcrypt 哈希/校验（$2b$ 前缀、错误口令拒）
  - 失败 5 次锁 60 分钟（含剩余秒数）
  - 成功鉴权清零计数
  - 锁定状态落库跨"重启"（重开连接仍锁定）
  - IP 前置检查不计锁定计数（403 IP_DENIED）
  - IP 空/CIDR 白名单
  - Basic 凭据解析（header + query 双形式）
追加（默认凭据固定值 + 自助改密）：
  - 新库首启 admin 口令 = Admin@123，可登录
  - 已有库（存在 admin）ensure_admin 跳过返回 None
  - POST /api/me/password：旧口令错 → 400；新口令 <8 → 400；
    正确改密后新口令可登录、旧口令失效；审计落 admin_account_password_change
共 19+ 断言。
"""

import base64
import json
import os
import sys
import tempfile

import base64
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "hub"))  # hub 目录化（D-v4-3-SEC 重组）

from app import db  # noqa: E402
from app.auth import (  # noqa: E402
    hash_password, verify_basic_credentials, parse_basic_from_header,
    parse_basic_from_query, check_ip_preflight, LOCK_THRESHOLD, LOCK_MINUTES,
)

PASS = 0


def ok(cond, name):
    global PASS
    assert cond, f"FAIL: {name}"
    PASS += 1
    print(f"  ok  {name}")


def main():
    import bcrypt as _bcrypt_mod  # 仅测试内检测依赖可用性

    tmp = tempfile.mktemp(suffix=".db")
    db.init(tmp)

    print("== bcrypt ==")
    h = hash_password("s3cret")
    ok(h.startswith("$2b$"), "bcrypt 哈希 $2b$ 前缀")
    ok(h != "s3cret", "哈希非明文")
    # 建测试账户
    db.ins("INSERT INTO accounts(username, password_hash, enabled, failed_attempts,"
           " locked_until, created_at, last_used_at, permissions_json)"
           " VALUES('u1', ?, 1, 0, NULL, '2026-01-01', NULL, '{}')", (h,))

    print("== Basic 解析 ==")
    b64 = base64.b64encode(b"u1:s3cret").decode()
    ok(parse_basic_from_header(f"Basic {b64}") == ("u1", "s3cret"), "header 形式解析")
    ok(parse_basic_from_query(b64) == ("u1", "s3cret"), "query 形式解析")
    ok(parse_basic_from_header("Bearer xyz") is None, "非 Basic 头返回 None")
    ok(parse_basic_from_query("!!!not-base64!!!") is None, "非法 base64 返回 None")

    print("== 鉴权成功/失败与锁定 ==")
    r = verify_basic_credentials("u1", "s3cret", client_ip="127.0.0.1")
    ok(r.get("ok") is True, "正确口令通过")
    for i in range(4):
        verify_basic_credentials("u1", "wrong", client_ip="127.0.0.1")
    r = verify_basic_credentials("u1", "wrong", client_ip="127.0.0.1")  # 第 5 次失败→锁
    ok(r.get("ok") is False and r.get("code") == "ACCOUNT_LOCKED", "第 5 次失败触发锁定")
    ok("remaining_s" in r, "锁定错误附剩余秒数")
    r = verify_basic_credentials("u1", "s3cret", client_ip="127.0.0.1")
    ok(r.get("ok") is False and r.get("code") == "ACCOUNT_LOCKED", "锁定中正确口令也拒")

    print("== 锁定跨重启 ==")
    # 模拟重启：重开数据库连接
    db.close()
    db.init(tmp)
    r = verify_basic_credentials("u1", "s3cret", client_ip="127.0.0.1")
    ok(r.get("ok") is False and r.get("code") == "ACCOUNT_LOCKED", "重启后锁定仍有效")

    print("== 解锁恢复 ==")
    db.ex("UPDATE accounts SET failed_attempts=0, locked_until=NULL WHERE username='u1'")
    r = verify_basic_credentials("u1", "s3cret", client_ip="127.0.0.1")
    ok(r.get("ok") is True, "解锁后恢复")

    print("== 成功清零计数 ==")
    for i in range(3):
        verify_basic_credentials("u1", "wrong", client_ip="127.0.0.1")
    verify_basic_credentials("u1", "s3cret", client_ip="127.0.0.1")  # 成功清零
    for i in range(4):
        verify_basic_credentials("u1", "wrong", client_ip="127.0.0.1")
    row = db.q1("SELECT failed_attempts FROM accounts WHERE username='u1'")
    ok(row["failed_attempts"] == 4, "成功清零后连续 4 次失败未锁定")

    print("== IP 前置检查不计锁定 ==")
    db.ex("UPDATE accounts SET failed_attempts=0, locked_until=NULL,"
          " permissions_json=? WHERE username='u1'",
          ('{"allowed_ips":["192.168.1.50"]}',))
    r = check_ip_preflight("192.168.1.77", {"allowed_ips": ["192.168.1.50"]})
    ok(r is not None and r.get("code") == "IP_DENIED", "白名单外 IP 被前置拒绝")
    before = db.q1("SELECT failed_attempts FROM accounts WHERE username='u1'")["failed_attempts"]
    verify_basic_credentials("u1", "s3cret", client_ip="192.168.1.77")
    after = db.q1("SELECT failed_attempts FROM accounts WHERE username='u1'")["failed_attempts"]
    ok(before == after, "IP 拒绝不计入口令失败计数")
    r = check_ip_preflight("10.0.8.37", {"allowed_ips": ["10.0.8.0/24"]})
    ok(r is None, "CIDR 段内 IP 通过前置检查")
    r = check_ip_preflight("172.16.9.9", {"allowed_ips": []})
    ok(r is None, "空白名单不限来源")
    # 伪造 XFF 不参与判定（IP 只取 RemoteAddr——由 server 层传值，此处验证纯函数不读头）

    print("== 常量 ==")
    ok(LOCK_THRESHOLD == 5, "失败阈值 N=5")
    ok(LOCK_MINUTES == 60, "锁定时长 M=60 分钟")

    # ============ 默认凭据固定值（用户决策 admin / Admin@123）============
    print("== ensure_admin 固定默认口令 ==")
    import bcrypt as _bc
    tmp2 = tempfile.mktemp(suffix=".db")
    db.close()
    db.init(tmp2)
    pwd = db.ensure_admin(_bc)
    ok(pwd == "Admin@123", "首启返回固定默认口令 Admin@123")
    r = verify_basic_credentials("admin", "Admin@123", client_ip="127.0.0.1")
    ok(r.get("ok") is True, "新库 admin/Admin@123 可通过鉴权")
    ok(db.ensure_admin(_bc) is None, "已有 admin 的库 ensure_admin 跳过返回 None")

    # ============ 自助改密 /api/me/password（HTTP 层，TestClient）============
    print("== POST /api/me/password ==")
    import app.admin_api as admin_api
    from fastapi import FastAPI
    app = FastAPI()
    admin_api.register_routes(app, agent_client=None)
    # D-v4-3-SEC 批次四：admin 实例带 Host 白名单（DNS rebinding 防护）——
    # TestClient 默认 Host=testserver 会被 421 拒，显式 base_url 指向 127.0.0.1
    client = admin_api_client = __import__("fastapi.testclient",
                                           fromlist=["TestClient"]).TestClient(
        app, base_url="http://127.0.0.1")
    admin_api._SESSIONS.clear()
    resp = client.post("/api/login",
                       json={"username": "admin", "password": "Admin@123"})
    ok(resp.status_code == 200, "admin/Admin@123 管理页登录成功")
    # P2 DNS rebinding：非白名单 Host → 421
    evil = __import__("fastapi.testclient",
                      fromlist=["TestClient"]).TestClient(
        app, base_url="http://evil.example.com")
    resp = evil.post("/api/login",
                     json={"username": "admin", "password": "Admin@123"})
    ok(resp.status_code == 421,
       f"Host 白名单外（evil.example.com）→ 421（实际 {resp.status_code}）")
    resp = evil.get("/api/accounts")
    ok(resp.status_code == 421, "rebinding 形态任意路径 → 421")
    resp = client.post("/api/me/password",
                       json={"old_password": "Wrong@123", "new_password": "NewPass@456"})
    ok(resp.status_code == 400, "旧口令不正确 → 400")
    resp = client.post("/api/me/password",
                       json={"old_password": "Admin@123", "new_password": "short"})
    ok(resp.status_code == 400, "新口令长度<8 → 400")
    resp = client.post("/api/me/password",
                       json={"old_password": "Admin@123", "new_password": "NewPass@456"})
    ok(resp.status_code == 200, "正确旧口令+合法新口令 → 200")
    r = verify_basic_credentials("admin", "NewPass@456", client_ip="127.0.0.1")
    ok(r.get("ok") is True, "改密后新口令可鉴权")
    r = verify_basic_credentials("admin", "Admin@123", client_ip="127.0.0.1")
    ok(r.get("ok") is False, "改密后旧口令失效")
    hit = db.q1("SELECT COUNT(*) AS n FROM audit_log WHERE"
                " tool_name='admin_account_password_change' AND username='admin'")
    ok(hit["n"] >= 1, "改密落审计 admin_account_password_change")

    # ============ D-v4-3-SEC 批次一修复断言 ============
    print("== P0-1: 非 admin-cli 角色登录管理页被拒 ==")
    # 建 readonly 角色账户（口令正确也不得登管理页）
    ro_hash = hash_password("ro-pass-1")
    db.ins("INSERT INTO accounts(username, password_hash, enabled, failed_attempts,"
           " locked_until, created_at, last_used_at, permissions_json)"
           " VALUES('ro-sec', ?, 1, 0, NULL, '2026-01-01', NULL, ?)",
           (ro_hash, '{"role":"readonly"}'))
    admin_api._SESSIONS.clear()
    from app.auth import _ADMIN_LOGIN_FAILS as _alf
    _alf.clear()
    resp = client.post("/api/login", json={"username": "ro-sec", "password": "ro-pass-1"})
    ok(resp.status_code == 401, f"readonly 账户登录管理页 → 401（实际 {resp.status_code}）")
    hit = db.q1("SELECT COUNT(*) AS n FROM audit_log WHERE"
                " tool_name='admin_login' AND result_status='denied'"
                " AND username='ro-sec'")
    ok(hit["n"] >= 1, "readonly 登录尝试落 denied 审计（ADMIN_ROLE_DENIED）")
    resp = client.post("/api/login", json={"username": "ro-sec", "password": "WRONG"})
    ok(resp.status_code == 401, "readonly 错口令同样 401（不泄露角色差异）")
    # admin-cli 角色仍可登录
    resp = client.post("/api/login", json={"username": "admin", "password": "NewPass@456"})
    ok(resp.status_code == 200, "admin-cli 角色登录不受影响")

    print("== P1 链4: 默认口令强制改密（423）==")
    # 新库重新首启 → default_pwd_pending=1 → 管理端点 423，仅改密/登出放行
    tmp3 = tempfile.mktemp(suffix=".db")
    db.close()
    db.init(tmp3)
    ok(db.ensure_admin(_bc) == "Admin@123", "新库首启种子（带 default_pwd_pending 标记）")
    ok(db.default_pwd_pending() is True, "首启后 default_pwd_pending=1")
    admin_api._SESSIONS.clear()
    resp = client.post("/api/login", json={"username": "admin", "password": "Admin@123"})
    ok(resp.status_code == 200, "默认口令可登录（仅用于引导改密）")
    resp = client.get("/api/accounts")
    ok(resp.status_code == 423, f"未改密时 /api/accounts → 423（实际 {resp.status_code}）")
    resp = client.post("/api/accounts", json={"username": "x", "password": "x", "role": "readonly"})
    ok(resp.status_code == 423, "未改密时建账户 → 423")
    resp = client.post("/api/me/password",
                       json={"old_password": "Admin@123", "new_password": "Changed@789"})
    ok(resp.status_code == 200, "423 期间自助改密仍放行 → 200")
    ok(db.default_pwd_pending() is False, "admin 改密后 default_pwd_pending 标记清除")
    resp = client.get("/api/accounts")
    ok(resp.status_code == 200, "改密后 /api/accounts 恢复 200")
    db.close()

    db.close()
    for p in (tmp, tmp2, tmp3):
        try:
            os.remove(p)
        except OSError:
            pass
    print(f"\n共 {PASS} 项断言全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
