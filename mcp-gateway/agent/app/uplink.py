# -*- coding: utf-8 -*-
"""uplink.py — per-manager 心跳出站（D-v4-3：主动注册协议已删除——agent 纯被动
收养，唯一接入方式为壳侧 adopt；本模块仅存心跳循环与 offline-wait 探测）。
依赖：conf（CFG 取值/_ops_cfg_hash）、store（adb_ex/adb_q）、
cred（get_manager_credential）、audit（audit_since_cursor）、policy（apply_ops_config）、
runner（detect_capabilities）。"""
import json
import platform
import socket
import time
import urllib.error
import urllib.request

from .audit import audit_since_cursor
from .conf import get_config, _ops_cfg_hash, _persist_config
from .cred import get_manager_credential
from .policy import apply_ops_config
from .runner import detect_capabilities
from .store import adb_ex, adb_q


def manager_heartbeat_one(row, miss_counter):
    """单纳管方一轮心跳（spec R4 per-manager 独立）。返回处理结论字符串。

    row: managers 表行（name/cred_hash/hub_url）；miss_counter: {name: 404 计数}。
    404 unknown host 连续 3 次 → offline-wait 暂停该纳管方心跳（壳侧无此纳管
    行——壳重建库/误删；D-v4-3 注册协议已删，不冒名重注册，等壳重新 adopt）。
    """
    name = row["name"]
    hub_url = row["hub_url"] or ""
    if not hub_url:
        return "skip"
    cred_plain = get_manager_credential(row)
    if cred_plain is None:
        return "skip"  # cred_hash 不可逆——无明文凭据可心跳（防御分支）
    miss = miss_counter.get(name, 0)
    declared_tools = sorted((get_config().get("tools") or {}).keys())
    body = json.dumps({"hostname": socket.gethostname(),
                       "cfg_hash": _ops_cfg_hash(),
                       "manager_name": name,
                       "capabilities": detect_capabilities(),
                       "declared_tools": declared_tools,
                       "audit_since": audit_since_cursor()}).encode("utf-8")
    req = urllib.request.Request(hub_url.rstrip("/") + "/heartbeat", data=body,
                                 method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": f"Bearer {cred_plain}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            e.read()
            miss += 1
            miss_counter[name] = miss
            print(f"[WARN] 心跳 404（unknown host）[{name}] 连续第 {miss} 次")
            if miss >= 3:
                # D-v4-3：注册协议已删——统一 offline-wait（不冒名重注册）
                print(f"[WARN] [{name}] 心跳 404×3（壳侧无此纳管方），"
                      "暂停其心跳并置 offline-wait：请机器主人检查该壳"
                      "（重建库后重新 adopt 或 rotate）；修复后下一轮自动恢复")
                miss_counter[name] = -1   # -1 = offline-wait 暂停标记
            return "404"
        print(f"[WARN] [{name}] 心跳失败: {e}（下周期重试）")
        miss_counter[name] = 0
        return "fail"
    except Exception as e:
        print(f"[WARN] [{name}] 心跳失败: {e}（下周期重试）")
        miss_counter[name] = 0
        return "fail"
    # 心跳成功：重置该纳管方 404 计数（含 offline-wait 恢复）
    if miss_counter.get(name) == -1:
        print(f"[OK] [{name}] 心跳恢复 200，offline-wait 标记清除")
    miss_counter[name] = 0
    adb_ex("UPDATE managers SET last_seen=? WHERE name=?",
           (time.strftime("%Y-%m-%dT%H:%M:%S"), name))
    if data.get("reload") and isinstance(data.get("ops"), dict):
        apply_ops_config(data["ops"])
    # D-v4-3-SEC 批次五（链8①）：心跳响应确认壳支持审计对账 → 推送增量行
    # （壳侧落 gateway.db audit_log，管理员对 /manager/* 提权操作不再失明）。
    # 推送体 audit_since=本纳管方水位；壳按 (manager_name, id) 幂等去重；
    # 壳 200 确认后推进游标。
    if data.get("audit_ack"):
        try:
            from .audit import audit_fetch_since, advance_audit_cursor
            watermark = audit_since_cursor(name)
            # V1 横向泄露收敛：只推本纳管方的审计行（manager_name 过滤）——
            # 推送凭据是该组的，其他组的行不能随本次心跳外带
            new_rows = audit_fetch_since(watermark, manager_name=name)
            if new_rows:
                push_body = json.dumps({"hostname": socket.gethostname(),
                                        "manager_name": name,
                                        "audit_rows": new_rows,
                                        "audit_since": watermark}).encode("utf-8")
                push_req = urllib.request.Request(
                    hub_url.rstrip("/") + "/heartbeat", data=push_body,
                    method="POST",
                    headers={"Content-Type": "application/json",
                             "Authorization": f"Bearer {cred_plain}"})
                with urllib.request.urlopen(push_req, timeout=10) as push_resp:
                    presp = json.loads(push_resp.read().decode("utf-8") or "{}")
                if presp.get("audit_ack"):
                    advance_audit_cursor(name, new_rows[-1]["id"])
        except Exception as e:
            print(f"[WARN] [{name}] 审计对账推送失败（下轮重试）: {type(e).__name__}")
    return "ok"


def heartbeat_loop():
    """心跳循环（v4 R4 per-manager）：遍历 managers 中 enabled=1 且 hub_url 非空的
    纳管方，各自独立心跳（独立 404 计数、独立自愈/暂停）。interval 每轮重读
    （热重载即时生效）。全部纳管方无 hub_url = 纯本地模式，跳过外发不报错。
    附带：audit 留存清理（D-v4-3 R5）挂本循环低频执行——每 100 轮（默认 interval
    30s ≈ 50 分钟一次）跑 audit_retention_cleanup，失败不影响心跳。
    """
    miss_counter = {}
    round_no = 0
    while True:
        time.sleep(int(get_config().get("heartbeat_interval_s", 30)))  # 每轮重读 interval
        round_no += 1
        if round_no % 100 == 0:
            try:
                from .audit import audit_retention_cleanup
                n = audit_retention_cleanup()
                if n:
                    print(f"[i] audit 留存清理: 删除超期 {n} 行")
            except Exception as e:
                print(f"[WARN] audit 留存清理失败: {type(e).__name__}")
        rows = adb_q("SELECT name, cred_hash, hub_url FROM managers"
                     " WHERE enabled=1 AND hub_url IS NOT NULL AND hub_url != ''")
        if not rows:
            continue  # 纯本地模式：无外发心跳、不报错
        for row in rows:
            if miss_counter.get(row["name"]) == -1:
                continue  # offline-wait 暂停中（壳修复后不恢复心跳——见下）
            try:
                manager_heartbeat_one(row, miss_counter)
            except Exception as e:
                print(f"[WARN] [{row['name']}] 心跳异常: {type(e).__name__} {e}")
        # offline-wait 自动恢复观测：机器主人修复壳库（重新 adopt）后，
        # 置 -1 的纳管方由下一轮"恢复观测"探测：向其 hub_url 发一次探测心跳，
        # 200 即清标记恢复常规心跳。
        for row in rows:
            if miss_counter.get(row["name"]) == -1:
                _offline_wait_probe(row, miss_counter)


def _offline_wait_probe(row, miss_counter):
    """offline-wait 恢复探测（spec R4：机器主人修复壳库/adopt 后下一轮心跳自动
    恢复、计数清零）。用该纳管方凭据发探测心跳；200 清标记，404/失败维持暂停。"""
    cred_plain = get_manager_credential(row)
    if cred_plain is None:
        return
    try:
        body = json.dumps({"hostname": socket.gethostname(),
                           "cfg_hash": _ops_cfg_hash(),
                           "manager_name": row["name"]}).encode("utf-8")
        req = urllib.request.Request(
            (row["hub_url"] or "").rstrip("/") + "/heartbeat", data=body,
            method="POST", headers={"Content-Type": "application/json",
                                    "Authorization": f"Bearer {cred_plain}"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status == 200:
                miss_counter[row["name"]] = 0
                print(f"[OK] [{row['name']}] offline-wait 探测 200，心跳恢复")
    except Exception:
        pass  # 维持暂停


def _local_ip():
    """探测本机内网 IP（心跳体上报用；注册协议已删，保留供扩展）。"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"
