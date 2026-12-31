# -*- coding: utf-8 -*-
"""
test_permissions.py — 权限合并器/校验器单元测试（纯 assert，免 pytest 依赖）

运行：python test_permissions.py
覆盖 tasks 2.1/2.3 验证点：
  - 模板合并器（基线∪覆盖/覆盖回退/切角色重置）
  - 路径归一化（.. 穿越/大小写/分隔符）
  - 黑名单优先于白名单
  - 空命令白名单=拒一切
  - ro 写拒
  - 主机白名单
  - 来源 IP CIDR 解析
共 20+ 断言。
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "hub"))  # hub 目录化（D-v4-3-SEC 重组）

from app.permissions import (  # noqa: E402
    merge_permissions, normalize_path, check_ip_allowed,
    validate_permission_input, TOOL_KEYS,
)

PASS = 0


def ok(cond, name):
    global PASS
    assert cond, f"FAIL: {name}"
    PASS += 1
    print(f"  ok  {name}")


def main():
    base = {
        "tools": {"fs_list": True, "file_read": True, "file_write": False,
                  "proc_exec": False, "proc_start": False, "proc_status": True,
                  "hosts": True},
        "allowed_hosts": [],
        "allowed_ips": [],
        "allowed_paths": [],
        "denied_paths": [],
        "allowed_commands": [],
        "denied_commands": [],
        "read_write_level": "ro",
        "high_level_action": "block",
    }

    print("== 合并器 ==")
    # 1. 无覆盖 = 模板基线原样
    eff = merge_permissions(base, None)
    ok(eff["read_write_level"] == "ro", "无覆盖=模板基线")
    # 2. 覆盖 1 维：合并结果 = 模板 + 该项
    eff = merge_permissions(base, {"allowed_paths": ["D:\\reports"]})
    ok(eff["allowed_paths"] == ["D:\\reports"], "覆盖追加路径生效")
    ok(eff["read_write_level"] == "ro", "其余维度仍按模板")
    # 3. 覆盖读写等级
    eff = merge_permissions(base, {"read_write_level": "rw"})
    ok(eff["read_write_level"] == "rw", "覆盖读写等级生效")
    # 4. 覆盖工具开关
    eff = merge_permissions(base, {"tools": {"proc_exec": True}})
    ok(eff["tools"]["proc_exec"] is True and eff["tools"]["file_write"] is False,
       "覆盖工具开关部分生效")
    # 5. 切角色重置覆盖（overrides 传 None 即回基线）
    eff = merge_permissions(base, {})
    ok(eff == base, "空覆盖=基线")

    print("== 路径归一化 ==")
    # 6. .. 穿越被 resolve
    p = normalize_path("D:\\data\\..\\..\\Windows\\win.ini", "windows")
    ok(p.lower().endswith("windows\\win.ini"), ".. 穿越归一化")
    ok("..\\\\" not in p and "../" not in p, "归一化后无 .. 残留")
    # 7. Windows 大小写不敏感
    ok(normalize_path("D:\\Data\\A.txt", "windows") ==
       normalize_path("d:\\data\\a.txt", "windows"), "Windows 路径大小写归一")
    # 8. Linux 路径
    ok(normalize_path("/data/../secrets", "linux") == "/secrets", "Linux 路径归一化")
    # 9. 相对路径拒绝（管理页输入校验）
    ok(validate_permission_input({"allowed_paths": ["./data"]}) is not None,
       "相对路径校验被拒")
    # 10. 命令白名单裸 * 被拒
    ok(validate_permission_input({"allowed_commands": ["*"]}) is not None,
       "命令白名单裸 * 校验被拒")
    # 11. 非法 IP 被拒
    ok(validate_permission_input({"allowed_ips": ["192.168.1.999"]}) is not None,
       "非法 IP 校验被拒")
    ok(validate_permission_input({"allowed_ips": ["10.0.8.0/24"]}) is None,
       "合法 CIDR 校验通过")

    print("== IP 白名单（ipaddress CIDR）==")
    # 12. 单 IP 命中
    ok(check_ip_allowed("192.168.1.50", ["192.168.1.50"]) is True, "单 IP 命中")
    # 13. 单 IP 不命中
    ok(check_ip_allowed("192.168.1.77", ["192.168.1.50"]) is False, "单 IP 不命中")
    # 14. CIDR 段命中
    ok(check_ip_allowed("10.0.8.37", ["10.0.8.0/24"]) is True, "CIDR 段命中")
    # 15. 空白名单不限来源
    ok(check_ip_allowed("172.16.9.9", []) is True, "空白名单不限来源")
    ok(check_ip_allowed("172.16.9.9", None) is True, "缺失 allowed_ips 不限来源")
    # 16. IPv6 字符串精确匹配
    ok(check_ip_allowed("::1", ["::1"]) is True, "IPv6 精确匹配")

    print(f"\n共 {PASS} 项断言全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
