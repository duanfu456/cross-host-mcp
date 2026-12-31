# -*- coding: utf-8 -*-
"""agent_version.py — 壳版本单一来源（D-v4-3-SEC 批次三 P2-9 元数据统一）。

此前版本号散落三处（server.py 横幅 v3.4 / initialize serverInfo 3.1.0 /
make_split_packages 头注 v3.3.0）且互不相同——本模块为唯一事实来源，
横幅与 serverInfo 均从 HUB_VERSION 读取。
"""

HUB_VERSION = "3.4.0"
