# -*- coding: utf-8 -*-
"""
config.py — 壳配置加载（server.py 启动时读 config.json，缺项用默认值）。
"""

import json
import os

_DEFAULTS = {
    "mcp_host": "0.0.0.0",       # MCP SSE + agent 注册心跳（对外唯一入口）
    "mcp_port": 8765,
    "admin_host": "127.0.0.1",   # 管理页（仅回环）
    "admin_port": 8766,
    "db_path": "gateway.db",
    "lock_threshold": 5,         # MCP 端点失败锁定 N（auth 模块常量，配置仅文档化）
    "lock_minutes": 60,
    "heartbeat_interval_s": 30,
    "agent_timeout_s": 120,      # proc_exec 默认/上限
    "job_timeout_minutes": 120,  # 作业总超时默认（agent 侧实际执行）
    "max_concurrent_jobs_per_account": 3,
    # ---- v3.2（D-v3-11 tcp_tunnel）----
    "tunnel_route": "via_hub",   # direct | via_hub | auto（默认 via_hub 保守优先）
    "tunnel_ttl_s": 1800,        # 隧道默认 TTL（滑动续期：idle 30 分钟回收）
    "tunnel_allowed_ports": [],  # 目标端口白名单，默认空 = 拒绝一切端口
    # ---- D-v4-3：allowed_hostnames/register_token 已删（纯被动收养，接入=adopt）----
}

_cache = {}


def load(path=None):
    """加载配置（server 启动调用一次）。路径默认取 server.py 同目录 config.json。"""
    global _cache
    cfg = dict(_DEFAULTS)
    p = path or os.path.join(os.path.dirname(os.path.abspath(
        __import__("sys").argv[0] or __file__)), "config.json")
    if os.path.exists(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                cfg.update(json.load(f))
        except (OSError, ValueError) as e:
            print(f"[WARN] config.json 解析失败，使用默认配置: {e}")
    _cache = cfg
    return cfg


def get(key, default=None):
    """读取配置项（load 后生效；未 load 时返回内置默认）。"""
    if not _cache:
        return _DEFAULTS.get(key, default)
    return _cache.get(key, _DEFAULTS.get(key, default))


def all_config():
    return dict(_cache) if _cache else dict(_DEFAULTS)


def set_runtime(key, value):
    """运行时更新配置项并写回 config.json（保存后即时生效，无需重启壳）。
    写盘失败仅告警——运行态内存值已生效。"""
    if not _cache:
        _cache.update(dict(_DEFAULTS))
    _cache[key] = value
    path = os.path.join(os.path.dirname(os.path.abspath(
        __import__("sys").argv[0] or __file__)), "config.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            disk = json.load(f)
    except (OSError, ValueError):
        disk = {}
    disk[key] = value
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(disk, f, ensure_ascii=False, indent=2)
    except OSError as e:
        print(f"[WARN] config.json 写回失败（内存值已生效）: {e}")
