# -*- coding: utf-8 -*-
"""tests/ports.py — 测试端口集中定义（环境变量可覆盖，"可配"落地主体）。

默认 18765/18766/9701（与本机 config.json / agent/config.json 一致）。
换机端口冲突时设环境变量即可整体切换，测试文件一律 from ports import，
不再散落硬编码：
  CHM_MCP_PORT   → HUB_PORT   （壳 MCP 端点 + agent hub_url）
  CHM_ADMIN_PORT → ADMIN_PORT （壳管理页）
  CHM_AGENT_PORT → AGENT_PORT （agent listen_port）
"""
import os

HUB_PORT = int(os.environ.get("CHM_MCP_PORT", "18765"))
ADMIN_PORT = int(os.environ.get("CHM_ADMIN_PORT", "18766"))
AGENT_PORT = int(os.environ.get("CHM_AGENT_PORT", "9701"))

HUB = f"http://127.0.0.1:{HUB_PORT}"
ADMIN = f"http://127.0.0.1:{ADMIN_PORT}"
AGENT = f"http://127.0.0.1:{AGENT_PORT}"
