# -*- coding: utf-8 -*-
"""agent.py — 兼容 shim（D-v4-2 拆分后薄壳，实现全部在 app/ 包）。

四种既有入口形态全部经本文件零改动可用（D-v4-2 兼容矩阵）：
  ① runpy 引导（tests/_adv_agent_bootstrap.py: runpy.run_path 本文件）
  ② importlib 文件加载（tests/test_sovereignty.py: spec_from_file_location）
  ③ CLI 子进程（python agent.py add-manager ...）
  ④ PyInstaller 入口（build_exe.py: 以本文件为入口，modulegraph 沿下方静态
     import 链收集 app 包全部子模块——禁止改为 PEP 562 __getattr__ 惰性转发）

re-export 清单 = spec R1 Scenario 清单 ∪ importlib 加载依赖符号；
sys.path 自举必须先于 from app.cli import main（importlib 加载本文件时
sys.path 未含 agent/ 目录，这是 shim 不可省的代码）。
D-v4-3：register_to_hub/register_with_retry/migrate_legacy_token/sync_default_token
已随主动注册协议删除，不在 re-export 清单（依赖它们的测试已同步改 adopt 语义）。
"""
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

# 全局单例访问函数与配置入口（CFG 经 get_config()——load_config 会整体重赋值）
from app.conf import (BASE_DIR, CONFIG_PATH, JOBS_DIR, LOGS_DIR, EXEC_LOG,
                      DB_PATH, locate_base_dir, get_config, load_config,
                      load_config_quiet, ops_config_values, OPS_KEYS,
                      consume_bootstrap_cred, validate_tools, BUILTIN_TOOLS,
                      BUILTIN_DESC)
from app.store import (adb_init, adb_q, adb_ex, manager_permissions,
                       default_permissions_denied, summarize_mgr_perms,
                       _MGR_TOOL_FAMILIES)
from app.cred import (hash_credential, verify_credential,
                      new_manager_credential, get_manager_credential,
                      cache_manager_credential)
from app.audit import (audit_record, audit_since_cursor, log_execution,
                       audit_query, audit_retention_cleanup)
from app.policy import (check_manager, check_token, check_command_blacklist,
                        check_path_boundary, check_path_boundary_relaxed,
                        check_mgr_tool, check_mgr_path, check_mgr_cmd,
                        check_mgr_rw_write, check_url_policy,
                        cmd_write_semantic, command_writes_config,
                        normalized_config_target, apply_ops_config,
                        _bearer_token)
from app.runner import (detect_capabilities, build_argv, child_env,
                        decode_output, kill_job, recover_jobs_on_startup,
                        tool_timeout_s, JOBS, JOBS_LOCK, TUNNELS, TUNNELS_LOCK,
                        CFG_HUB_DATA_HOST)
from app.api import (AgentHandler, mgr_session_put, mgr_session_get,
                     validate_mgr_permissions, mgr_manager_add, mgr_role_template)
from app.uplink import manager_heartbeat_one, heartbeat_loop
from app.cli import main
from app import AGENT_VERSION

# 兼容别名：拆分前单文件把 CFG 暴露为模块级名字；现经 get_config() 取最新对象。
# （只读语义；整体重赋值仍由 app.conf.load_config 内部完成）
CFG = {}


def _refresh_cfg_compat():
    new = get_config()
    CFG.clear()
    CFG.update(new)


__all__ = [
    "AGENT_VERSION", "BASE_DIR", "CONFIG_PATH", "JOBS_DIR", "LOGS_DIR",
    "EXEC_LOG", "DB_PATH", "locate_base_dir", "get_config", "CFG",
    "load_config", "load_config_quiet", "ops_config_values", "OPS_KEYS",
    "consume_bootstrap_cred", "validate_tools", "BUILTIN_TOOLS", "BUILTIN_DESC",
    "adb_init", "adb_q", "adb_ex", "manager_permissions",
    "default_permissions_denied", "summarize_mgr_perms", "hash_credential",
    "verify_credential", "new_manager_credential", "get_manager_credential",
    "cache_manager_credential", "audit_record", "audit_since_cursor",
    "audit_query", "audit_retention_cleanup", "log_execution",
    "check_manager", "check_token", "check_command_blacklist",
    "check_path_boundary", "check_path_boundary_relaxed", "check_mgr_tool",
    "check_mgr_path", "check_mgr_cmd", "check_mgr_rw_write", "check_url_policy",
    "cmd_write_semantic", "command_writes_config", "normalized_config_target",
    "apply_ops_config", "detect_capabilities", "build_argv", "child_env",
    "decode_output", "kill_job", "recover_jobs_on_startup", "tool_timeout_s",
    "JOBS", "TUNNELS", "manager_heartbeat_one", "heartbeat_loop",
    "AgentHandler", "mgr_session_put", "mgr_session_get",
    "validate_mgr_permissions", "mgr_manager_add", "mgr_role_template", "main",
]

if __name__ == "__main__":
    main()
