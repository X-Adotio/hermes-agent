#!/usr/bin/env python3
"""
Code Execution Tool -- Programmatic Tool Calling (PTC)

Lets the LLM write a Python script that calls Hermes tools via RPC,
collapsing multi-step tool chains into a single inference turn.

Architecture:
  1. Parent generates a `hermes_tools.py` stub module with RPC functions
  2. Parent opens a Unix domain socket and starts an RPC listener thread
  3. Parent spawns a child process that runs the LLM's script
  4. When the script calls a tool function, the call travels over the UDS
     back to the parent, which dispatches through handle_function_call
  5. Only the script's stdout is returned to the LLM; intermediate tool
     results never enter the context window

Platform: Linux / macOS only (Unix domain sockets). Disabled on Windows.
"""

import json
import logging
import os
import platform
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

_IS_WINDOWS = platform.system() == "Windows"
from typing import Any, Dict, List, Optional

# Availability gate: UDS requires a POSIX OS
logger = logging.getLogger(__name__)

SANDBOX_AVAILABLE = sys.platform != "win32"

# The 7 tools allowed inside the sandbox. The intersection of this list
# and the session's enabled tools determines which stubs are generated.
SANDBOX_ALLOWED_TOOLS = frozenset([
    "web_search",
    "web_extract",
    "read_file",
    "write_file",
    "search_files",
    "patch",
    "terminal",
])

# Resource limit defaults (overridable via config.yaml → code_execution.*)
DEFAULT_TIMEOUT = 300        # 5 minutes
DEFAULT_MAX_TOOL_CALLS = 50
MAX_STDOUT_BYTES = 50_000    # 50 KB
MAX_STDERR_BYTES = 10_000    # 10 KB


# --- STEP 18.13 code-execution governance (module-level flag reads) ---
_HERMES_GATE_GLOBAL_RAW = os.environ.get(
    "HERMES_GATE_ENABLED", "").strip().lower()
_HERMES_GATE_TOOL_RAW = os.environ.get(
    "HERMES_GATE_TOOL_ENABLED", "").strip().lower()
_HERMES_GATE_CODEEXEC_RAW = os.environ.get(
    "HERMES_GATE_TOOL_CODEEXEC_ENABLED", "").strip().lower()
_HERMES_GATE_CODEEXEC_ENTRY_RAW = os.environ.get(
    "HERMES_GATE_TOOL_CODEEXEC_ENTRY_ENABLED", "").strip().lower()
_HERMES_GATE_CODEEXEC_SEARCH_RAW = os.environ.get(
    "HERMES_GATE_TOOL_CODEEXEC_SEARCH_ENABLED", "").strip().lower()
_HERMES_GATE_CODEEXEC_FS_READ_RAW = os.environ.get(
    "HERMES_GATE_TOOL_CODEEXEC_FS_READ_ENABLED", "").strip().lower()
_HERMES_GATE_CODEEXEC_FS_WRITE_RAW = os.environ.get(
    "HERMES_GATE_TOOL_CODEEXEC_FS_WRITE_ENABLED", "").strip().lower()
_HERMES_GATE_CODEEXEC_SHELL_RAW = os.environ.get(
    "HERMES_GATE_TOOL_CODEEXEC_SHELL_ENABLED", "").strip().lower()
_HERMES_SHADOW_RAW = os.environ.get(
    "HERMES_GATE_SHADOW_MODE", "").strip().lower()

_HERMES_CODEEXEC_ENTRY_ACTION = "hermes.tool.code_execution.execute"

_HERMES_CODEEXEC_RPC_TOOL_CLASS_MAP = {
    "web_search":   ("search",   "hermes.tool.code_execution.rpc.search"),
    "web_extract":  ("search",   "hermes.tool.code_execution.rpc.search"),
    "search_files": ("fs_read",  "hermes.tool.code_execution.rpc.fs_read"),
    "read_file":    ("fs_read",  "hermes.tool.code_execution.rpc.fs_read"),
    "write_file":   ("fs_write", "hermes.tool.code_execution.rpc.fs_write"),
    "patch":        ("fs_write", "hermes.tool.code_execution.rpc.fs_write"),
    "terminal":     ("shell",    "hermes.tool.code_execution.rpc.shell"),
}

_HERMES_CODEEXEC_POLICY_HINTS = {
    "entry":    {"risk": "high", "reversible": False,
                 "channel": "code_execution"},
    "search":   {"risk": "low",  "reversible": True,
                 "channel": "code_exec_rpc"},
    "fs_read":  {"risk": "low",  "reversible": True,
                 "channel": "code_exec_rpc"},
    "fs_write": {"risk": "high", "reversible": False,
                 "channel": "code_exec_rpc"},
    "shell":    {"risk": "high", "reversible": False,
                 "channel": "code_exec_rpc"},
}

# Which classes fail-closed on gate_error.
_HERMES_CODEEXEC_FAIL_CLOSED = frozenset({"entry", "fs_write", "shell"})


def _hermes_shadow_mode_enabled() -> bool:
    return _HERMES_SHADOW_RAW in ("1", "true", "yes", "on")


def _hermes_codeexec_gate_enabled(action_class: str) -> bool:
    _OFF = ("0", "false", "no", "off")
    if _HERMES_GATE_GLOBAL_RAW not in ("1", "true", "yes", "on"):
        return False
    if _HERMES_GATE_TOOL_RAW in _OFF:
        return False
    if _HERMES_GATE_CODEEXEC_RAW in _OFF:
        return False
    class_raw = {
        "entry":    _HERMES_GATE_CODEEXEC_ENTRY_RAW,
        "search":   _HERMES_GATE_CODEEXEC_SEARCH_RAW,
        "fs_read":  _HERMES_GATE_CODEEXEC_FS_READ_RAW,
        "fs_write": _HERMES_GATE_CODEEXEC_FS_WRITE_RAW,
        "shell":    _HERMES_GATE_CODEEXEC_SHELL_RAW,
    }.get(action_class, "")
    if class_raw in _OFF:
        return False
    return True


def _hermes_codeexec_entry_guard(code, approved_pending_id=None):
    """Entry guard for execute_code. Returns (deny_dict_or_None, state)."""
    action_type = _HERMES_CODEEXEC_ENTRY_ACTION
    action_class = "entry"
    state = {
        "gate_id": None,
        "replay_item": None,
        "replay_mode": False,
        "immediate": False,
        "shadow": False,
        "shadow_decision": None,
        "action_type": action_type,
        "action_class": action_class,
    }
    if not _hermes_codeexec_gate_enabled(action_class):
        return None, state
    try:
        from tools import _gate as _hg_gate
        from tools import _audit as _hg_audit
        from tools import _pending as _hg_pending
    except Exception as exc:
        logger.warning(
            "Hermes code_execution entry gate helpers unavailable (%s); "
            "fall-through.", exc)
        return None, state

    policy_hints = _HERMES_CODEEXEC_POLICY_HINTS[action_class]
    code_preview = (code or "")[:200]
    audit_ctx = {
        "code_preview": code_preview,
        "code_len": len(code or ""),
    }

    # --- Shadow mode short-circuit ---
    if _hermes_shadow_mode_enabled():
        summary = "execute_code entry: %s" % code_preview[:80]
        try:
            gd = _hg_gate.gate_check(action_type, summary, audit_ctx,
                                     policy_hints, timeout=1.5)
        except Exception as exc:
            gd = {"allowed": False, "decision": "error",
                  "reason": "gate_exception: %s" % exc.__class__.__name__,
                  "gate_decision_id": None}
        raw_decision = gd.get("decision")
        shadow_decision = {
            "auto": "auto", "review": "queue", "block": "block",
        }.get(raw_decision, "error")
        state["shadow"] = True
        state["shadow_decision"] = shadow_decision
        state["gate_id"] = gd.get("gate_decision_id")
        state["audit_ctx"] = dict(audit_ctx)
        state["policy_hints"] = policy_hints
        state["gate_reason"] = gd.get("reason")
        state["gate_raw_decision"] = raw_decision
        return None, state

    # --- Approved replay branch ---
    if approved_pending_id:
        items = _hg_pending.load_pending()
        item = next(
            (i for i in items if i.get("id") == approved_pending_id), None)
        if (item and item.get("status") == "approved"
                and item.get("action_type") == action_type):
            now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            for it in items:
                if it.get("id") == approved_pending_id:
                    it["status"] = "executed"
                    it["executed_at"] = now
                    break
            _hg_pending.save_pending(items)
            state["replay_item"] = item
            state["replay_mode"] = True
            state["gate_id"] = item.get("gate_decision_id")
            return None, state
        _hg_audit.audit_log(
            action_type, "approved_replay_rejected", None,
            {**audit_ctx, "pending_id": approved_pending_id,
             "reason": "missing_or_consumed_or_mismatch"})
        return ({
            "approved": False,
            "status": "blocked",
            "reason": ("approved_pending_id invalid, already consumed, "
                       "or mismatched action_type"),
            "action_type": action_type,
            "decision": "block",
            "pending_id": approved_pending_id,
        }, state)

    # --- Normal gate check ---
    summary = "execute_code entry: %s" % code_preview[:80]
    try:
        gd = _hg_gate.gate_check(action_type, summary, audit_ctx,
                                 policy_hints, timeout=1.5)
    except Exception as exc:
        gd = {"allowed": False, "decision": "error",
              "reason": "gate_exception: %s" % exc.__class__.__name__,
              "gate_decision_id": None}
    gate_id = gd.get("gate_decision_id")
    outcome_ctx = {**audit_ctx, "gate_decision_id": gate_id,
                   "decision": gd.get("decision"),
                   "reason": gd.get("reason"),
                   "policy_hints": policy_hints}
    decision = gd.get("decision")

    if decision == "auto":
        _hg_audit.audit_log(action_type, "immediate_execute",
                            gate_id, outcome_ctx)
        state["gate_id"] = gate_id
        state["immediate"] = True
        return None, state

    if decision == "review":
        item = _hg_pending.create_pending(
            command_name="execute_code",
            action_type=action_type,
            original_command="tool:execute_code",
            original_user_message=code_preview,
            platform="tool",
            gate_decision_id=gate_id,
            summary=summary,
            context=audit_ctx,
        )
        _hg_audit.audit_log(
            action_type, "queued", gate_id,
            {**outcome_ctx, "pending_id": item["id"]})
        return ({
            "approved": False,
            "status": "approval_required",
            "reason": ("execute_code requires approval "
                       "and has been queued"),
            "action_type": action_type,
            "decision": "review",
            "pending_id": item["id"],
            "gate_decision_id": gate_id,
        }, state)

    if decision == "error":
        # entry always fail-closed
        _hg_audit.audit_log(action_type, "gate_error_failed_closed",
                            gate_id, outcome_ctx)
        return ({
            "approved": False,
            "status": "blocked",
            "reason": ("Hermes gate error (execute_code is irreversible): %s"
                       % gd.get("reason")),
            "action_type": action_type,
            "decision": "error",
            "gate_decision_id": gate_id,
        }, state)

    # block / anything else
    _hg_audit.audit_log(action_type, "gate_blocked", gate_id, outcome_ctx)
    return ({
        "approved": False,
        "status": "blocked",
        "reason": "Blocked by governance: %s" % gd.get("reason", decision),
        "action_type": action_type,
        "decision": decision,
        "gate_decision_id": gate_id,
    }, state)


def _hermes_codeexec_entry_post_audit(state, result):
    """Emit post-execution audit for execute_code entry gate.

    - Shadow mode: translates shadow_decision to shadow_* outcome.
    - Replay mode: emits approved_then_executed / approved_then_failed.
    - Immediate / gate_error_failed_open: already audited in guard.
    """
    try:
        from tools._audit import audit_log as _hg_audit_log
    except Exception:
        return
    success = False
    err = None
    try:
        obj = json.loads(result) if isinstance(result, str) else result
        if isinstance(obj, dict):
            ok_status = obj.get("status") in (None, "success", "ok")
            success = ok_status and not obj.get("error")
            if not success:
                err = obj.get("error") or obj.get("status")
    except Exception:
        pass

    if state.get("shadow"):
        sd = state.get("shadow_decision", "error")
        _map = {
            "auto": "shadow_would_auto",
            "queue": "shadow_would_queue",
            "block": "shadow_would_block",
            "error": "shadow_gate_error",
        }
        outcome = _map.get(sd, "shadow_gate_error")
        if not outcome.startswith("shadow_"):
            outcome = "shadow_" + outcome
        ctx = dict(state.get("audit_ctx") or {})
        ctx.update({
            "action_class": state.get("action_class"),
            "shadow_decision": sd,
            "gate_raw_decision": state.get("gate_raw_decision"),
            "gate_decision_id": state.get("gate_id"),
            "policy_hints": state.get("policy_hints"),
            "reason": state.get("gate_reason"),
            "executed_success": success,
            "executed_error": err,
        })
        _hg_audit_log(state.get("action_type"), outcome,
                      state.get("gate_id"), ctx)
        return

    if not state.get("replay_mode"):
        return
    pid = (state["replay_item"].get("id")
           if state.get("replay_item") else None)
    ctx = {"action_class": state.get("action_class"),
           "error": err, "pending_id": pid}
    outcome = "approved_then_executed" if success else "approved_then_failed"
    _hg_audit_log(state.get("action_type"), outcome,
                  state.get("gate_id"), ctx)


def _hermes_codeexec_rpc_guard(tool_name, args):
    """Per-RPC-call guard. Fresh per call — no replay in MVP.

    Returns (deny_dict_or_None, state_dict). Deny dict is returned over
    the RPC wire as JSON so the child script gets a structured refusal.
    """
    state = {
        "gate_id": None,
        "immediate": False,
        "shadow": False,
        "shadow_decision": None,
        "action_type": None,
        "action_class": None,
    }
    mapping = _HERMES_CODEEXEC_RPC_TOOL_CLASS_MAP.get(tool_name)
    if not mapping:
        return None, state
    action_class, action_type = mapping
    state["action_type"] = action_type
    state["action_class"] = action_class

    if not _hermes_codeexec_gate_enabled(action_class):
        return None, state
    try:
        from tools import _gate as _hg_gate
        from tools import _audit as _hg_audit
        from tools import _pending as _hg_pending
    except Exception as exc:
        logger.warning(
            "Hermes code_execution RPC gate helpers unavailable (%s); "
            "fall-through.", exc)
        return None, state

    policy_hints = _HERMES_CODEEXEC_POLICY_HINTS[action_class]
    args_preview = str(args)[:200]
    audit_ctx = {
        "rpc_tool": tool_name,
        "args_preview": args_preview,
    }

    # --- Shadow mode short-circuit ---
    if _hermes_shadow_mode_enabled():
        summary = "rpc.%s %s" % (action_class, tool_name)
        try:
            gd = _hg_gate.gate_check(action_type, summary, audit_ctx,
                                     policy_hints, timeout=1.5)
        except Exception as exc:
            gd = {"allowed": False, "decision": "error",
                  "reason": "gate_exception: %s" % exc.__class__.__name__,
                  "gate_decision_id": None}
        raw_decision = gd.get("decision")
        shadow_decision = {
            "auto": "auto", "review": "queue", "block": "block",
        }.get(raw_decision, "error")
        state["shadow"] = True
        state["shadow_decision"] = shadow_decision
        state["gate_id"] = gd.get("gate_decision_id")
        state["audit_ctx"] = dict(audit_ctx)
        state["policy_hints"] = policy_hints
        state["gate_reason"] = gd.get("reason")
        state["gate_raw_decision"] = raw_decision
        return None, state

    # --- Normal gate check ---
    summary = "rpc.%s %s" % (action_class, tool_name)
    try:
        gd = _hg_gate.gate_check(action_type, summary, audit_ctx,
                                 policy_hints, timeout=1.5)
    except Exception as exc:
        gd = {"allowed": False, "decision": "error",
              "reason": "gate_exception: %s" % exc.__class__.__name__,
              "gate_decision_id": None}
    gate_id = gd.get("gate_decision_id")
    outcome_ctx = {**audit_ctx, "gate_decision_id": gate_id,
                   "decision": gd.get("decision"),
                   "reason": gd.get("reason"),
                   "policy_hints": policy_hints}
    decision = gd.get("decision")

    if decision == "auto":
        _hg_audit.audit_log(action_type, "immediate_execute",
                            gate_id, outcome_ctx)
        state["gate_id"] = gate_id
        state["immediate"] = True
        return None, state

    if decision == "review":
        item = _hg_pending.create_pending(
            command_name="rpc_" + action_class,
            action_type=action_type,
            original_command="tool:execute_code.rpc." + tool_name,
            original_user_message=args_preview,
            platform="tool",
            gate_decision_id=gate_id,
            summary=summary,
            context=audit_ctx,
        )
        _hg_audit.audit_log(
            action_type, "queued", gate_id,
            {**outcome_ctx, "pending_id": item["id"]})
        return ({
            "approved": False,
            "status": "approval_required",
            "reason": ("RPC tool %s requires approval and has been queued "
                       "(MVP: no in-script replay)" % tool_name),
            "action_type": action_type,
            "decision": "review",
            "pending_id": item["id"],
            "gate_decision_id": gate_id,
        }, state)

    if decision == "error":
        if action_class in _HERMES_CODEEXEC_FAIL_CLOSED:
            _hg_audit.audit_log(action_type, "gate_error_failed_closed",
                                gate_id, outcome_ctx)
            return ({
                "approved": False,
                "status": "blocked",
                "reason": ("Hermes gate error (RPC %s is irreversible): %s"
                           % (action_class, gd.get("reason"))),
                "action_type": action_type,
                "decision": "error",
                "gate_decision_id": gate_id,
            }, state)
        _hg_audit.audit_log(action_type, "gate_error_failed_open",
                            gate_id, outcome_ctx)
        state["gate_id"] = gate_id
        state["immediate"] = True
        return None, state

    # block
    _hg_audit.audit_log(action_type, "gate_blocked", gate_id, outcome_ctx)
    return ({
        "approved": False,
        "status": "blocked",
        "reason": "Blocked by governance: %s" % gd.get("reason", decision),
        "action_type": action_type,
        "decision": decision,
        "gate_decision_id": gate_id,
    }, state)


def _hermes_codeexec_rpc_post_audit(state, result):
    """Post-audit for RPC gate. Only emits in shadow mode."""
    if not state.get("shadow"):
        return
    try:
        from tools._audit import audit_log as _hg_audit_log
    except Exception:
        return
    success = False
    err = None
    try:
        obj = json.loads(result) if isinstance(result, str) else result
        if isinstance(obj, dict):
            if obj.get("error"):
                err = obj.get("error")
            else:
                success = True
    except Exception:
        pass
    sd = state.get("shadow_decision", "error")
    _map = {
        "auto": "shadow_would_auto",
        "queue": "shadow_would_queue",
        "block": "shadow_would_block",
        "error": "shadow_gate_error",
    }
    outcome = _map.get(sd, "shadow_gate_error")
    if not outcome.startswith("shadow_"):
        outcome = "shadow_" + outcome
    ctx = dict(state.get("audit_ctx") or {})
    ctx.update({
        "action_class": state.get("action_class"),
        "shadow_decision": sd,
        "gate_raw_decision": state.get("gate_raw_decision"),
        "gate_decision_id": state.get("gate_id"),
        "policy_hints": state.get("policy_hints"),
        "reason": state.get("gate_reason"),
        "executed_success": success,
        "executed_error": err,
    })
    _hg_audit_log(state.get("action_type"), outcome,
                  state.get("gate_id"), ctx)
# --- END STEP 18.13 helpers ---


def check_sandbox_requirements() -> bool:
    """Code execution sandbox requires a POSIX OS for Unix domain sockets."""
    return SANDBOX_AVAILABLE


# ---------------------------------------------------------------------------
# hermes_tools.py code generator
# ---------------------------------------------------------------------------

# Per-tool stub templates: (function_name, signature, docstring, args_dict_expr)
# The args_dict_expr builds the JSON payload sent over the RPC socket.
_TOOL_STUBS = {
    "web_search": (
        "web_search",
        "query: str, limit: int = 5",
        '"""Search the web. Returns dict with data.web list of {url, title, description}."""',
        '{"query": query, "limit": limit}',
    ),
    "web_extract": (
        "web_extract",
        "urls: list",
        '"""Extract content from URLs. Returns dict with results list of {url, title, content, error}."""',
        '{"urls": urls}',
    ),
    "read_file": (
        "read_file",
        "path: str, offset: int = 1, limit: int = 500",
        '"""Read a file (1-indexed lines). Returns dict with "content" and "total_lines"."""',
        '{"path": path, "offset": offset, "limit": limit}',
    ),
    "write_file": (
        "write_file",
        "path: str, content: str",
        '"""Write content to a file (always overwrites). Returns dict with status."""',
        '{"path": path, "content": content}',
    ),
    "search_files": (
        "search_files",
        'pattern: str, target: str = "content", path: str = ".", file_glob: str = None, limit: int = 50, offset: int = 0, output_mode: str = "content", context: int = 0',
        '"""Search file contents (target="content") or find files by name (target="files"). Returns dict with "matches"."""',
        '{"pattern": pattern, "target": target, "path": path, "file_glob": file_glob, "limit": limit, "offset": offset, "output_mode": output_mode, "context": context}',
    ),
    "patch": (
        "patch",
        'path: str = None, old_string: str = None, new_string: str = None, replace_all: bool = False, mode: str = "replace", patch: str = None',
        '"""Targeted find-and-replace (mode="replace") or V4A multi-file patches (mode="patch"). Returns dict with status."""',
        '{"path": path, "old_string": old_string, "new_string": new_string, "replace_all": replace_all, "mode": mode, "patch": patch}',
    ),
    "terminal": (
        "terminal",
        "command: str, timeout: int = None, workdir: str = None",
        '"""Run a shell command (foreground only). Returns dict with "output" and "exit_code"."""',
        '{"command": command, "timeout": timeout, "workdir": workdir}',
    ),
}


def generate_hermes_tools_module(enabled_tools: List[str]) -> str:
    """
    Build the source code for the hermes_tools.py stub module.

    Only tools in both SANDBOX_ALLOWED_TOOLS and enabled_tools get stubs.
    """
    tools_to_generate = sorted(SANDBOX_ALLOWED_TOOLS & set(enabled_tools))

    stub_functions = []
    export_names = []
    for tool_name in tools_to_generate:
        if tool_name not in _TOOL_STUBS:
            continue
        func_name, sig, doc, args_expr = _TOOL_STUBS[tool_name]
        stub_functions.append(
            f"def {func_name}({sig}):\n"
            f"    {doc}\n"
            f"    return _call({func_name!r}, {args_expr})\n"
        )
        export_names.append(func_name)

    header = '''\
"""Auto-generated Hermes tools RPC stubs."""
import json, os, socket, shlex, time

_sock = None


# ---------------------------------------------------------------------------
# Convenience helpers (avoid common scripting pitfalls)
# ---------------------------------------------------------------------------

def json_parse(text: str):
    """Parse JSON tolerant of control characters (strict=False).
    Use this instead of json.loads() when parsing output from terminal()
    or web_extract() that may contain raw tabs/newlines in strings."""
    return json.loads(text, strict=False)


def shell_quote(s: str) -> str:
    """Shell-escape a string for safe interpolation into commands.
    Use this when inserting dynamic content into terminal() commands:
        terminal(f"echo {shell_quote(user_input)}")
    """
    return shlex.quote(s)


def retry(fn, max_attempts=3, delay=2):
    """Retry a function up to max_attempts times with exponential backoff.
    Use for transient failures (network errors, API rate limits):
        result = retry(lambda: terminal("gh issue list ..."))
    """
    last_err = None
    for attempt in range(max_attempts):
        try:
            return fn()
        except Exception as e:
            last_err = e
            if attempt < max_attempts - 1:
                time.sleep(delay * (2 ** attempt))
    raise last_err

def _connect():
    global _sock
    if _sock is None:
        _sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        _sock.connect(os.environ["HERMES_RPC_SOCKET"])
        _sock.settimeout(300)
    return _sock

def _call(tool_name, args):
    """Send a tool call to the parent process and return the parsed result."""
    conn = _connect()
    request = json.dumps({"tool": tool_name, "args": args}) + "\\n"
    conn.sendall(request.encode())
    buf = b""
    while True:
        chunk = conn.recv(65536)
        if not chunk:
            raise RuntimeError("Agent process disconnected")
        buf += chunk
        if buf.endswith(b"\\n"):
            break
    raw = buf.decode().strip()
    result = json.loads(raw)
    if isinstance(result, str):
        try:
            return json.loads(result)
        except (json.JSONDecodeError, TypeError):
            return result
    return result

'''

    return header + "\n".join(stub_functions)


# ---------------------------------------------------------------------------
# RPC server (runs in a thread inside the parent process)
# ---------------------------------------------------------------------------

# Terminal parameters that must not be used from ephemeral sandbox scripts
_TERMINAL_BLOCKED_PARAMS = {"background", "check_interval", "pty"}


def _rpc_server_loop(
    server_sock: socket.socket,
    task_id: str,
    tool_call_log: list,
    tool_call_counter: list,   # mutable [int] so the thread can increment
    max_tool_calls: int,
    allowed_tools: frozenset,
):
    """
    Accept one client connection and dispatch tool-call requests until
    the client disconnects or the call limit is reached.
    """
    from model_tools import handle_function_call

    conn = None
    try:
        server_sock.settimeout(5)
        conn, _ = server_sock.accept()
        conn.settimeout(300)

        buf = b""
        while True:
            try:
                chunk = conn.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk

            # Process all complete newline-delimited messages in the buffer
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.strip()
                if not line:
                    continue

                call_start = time.monotonic()
                try:
                    request = json.loads(line.decode())
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    resp = json.dumps({"error": f"Invalid RPC request: {exc}"})
                    conn.sendall((resp + "\n").encode())
                    continue

                tool_name = request.get("tool", "")
                tool_args = request.get("args", {})

                # Enforce the allow-list
                if tool_name not in allowed_tools:
                    available = ", ".join(sorted(allowed_tools))
                    resp = json.dumps({
                        "error": (
                            f"Tool '{tool_name}' is not available in execute_code. "
                            f"Available: {available}"
                        )
                    })
                    conn.sendall((resp + "\n").encode())
                    continue

                # Enforce tool call limit
                if tool_call_counter[0] >= max_tool_calls:
                    resp = json.dumps({
                        "error": (
                            f"Tool call limit reached ({max_tool_calls}). "
                            "No more tool calls allowed in this execution."
                        )
                    })
                    conn.sendall((resp + "\n").encode())
                    continue

                # Strip forbidden terminal parameters
                if tool_name == "terminal" and isinstance(tool_args, dict):
                    for param in _TERMINAL_BLOCKED_PARAMS:
                        tool_args.pop(param, None)

                # --- STEP 18.13 RPC governance gate ---
                _hg_rpc_deny, _hg_rpc_state = _hermes_codeexec_rpc_guard(
                    tool_name, tool_args)
                if _hg_rpc_deny is not None:
                    resp = json.dumps(_hg_rpc_deny)
                    call_duration = time.monotonic() - call_start
                    tool_call_log.append({
                        "tool": tool_name,
                        "args_preview": str(tool_args)[:80],
                        "duration": round(call_duration, 2),
                        "governance": _hg_rpc_deny.get("decision"),
                    })
                    conn.sendall((resp + "\n").encode())
                    continue
                # --- END RPC gate ---

                # Dispatch through the standard tool handler.
                # Suppress stdout/stderr from internal tool handlers so
                # their status prints don't leak into the CLI spinner.
                try:
                    _real_stdout, _real_stderr = sys.stdout, sys.stderr
                    devnull = open(os.devnull, "w")
                    try:
                        sys.stdout = devnull
                        sys.stderr = devnull
                        result = handle_function_call(
                            tool_name, tool_args, task_id=task_id
                        )
                    finally:
                        sys.stdout, sys.stderr = _real_stdout, _real_stderr
                        devnull.close()
                except Exception as exc:
                    logger.error("Tool call failed in sandbox: %s", exc, exc_info=True)
                    result = json.dumps({"error": str(exc)})

                _hermes_codeexec_rpc_post_audit(_hg_rpc_state, result)

                tool_call_counter[0] += 1
                call_duration = time.monotonic() - call_start

                # Log for observability
                args_preview = str(tool_args)[:80]
                tool_call_log.append({
                    "tool": tool_name,
                    "args_preview": args_preview,
                    "duration": round(call_duration, 2),
                })

                conn.sendall((result + "\n").encode())

    except socket.timeout:
        logger.debug("RPC listener socket timeout")
    except OSError as e:
        logger.debug("RPC listener socket error: %s", e, exc_info=True)
    finally:
        if conn:
            try:
                conn.close()
            except OSError as e:
                logger.debug("RPC conn close error: %s", e)


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def execute_code(
    code: str,
    task_id: Optional[str] = None,
    enabled_tools: Optional[List[str]] = None,
    approved_pending_id: Optional[str] = None,
) -> str:
    """
    Run a Python script in a sandboxed child process with RPC access
    to a subset of Hermes tools.

    Args:
        code:          Python source code to execute.
        task_id:       Session task ID for tool isolation (terminal env, etc.).
        enabled_tools: Tool names enabled in the current session. The sandbox
                       gets the intersection with SANDBOX_ALLOWED_TOOLS.
        approved_pending_id: Pending item id for STEP 18.13 approved replay.

    Returns:
        JSON string with execution results.
    """
    if not SANDBOX_AVAILABLE:
        return json.dumps({
            "error": "execute_code is not available on Windows. Use normal tool calls instead."
        })

    if not code or not code.strip():
        return json.dumps({"error": "No code provided."})

    # --- STEP 18.13 entry governance gate ---
    _hg_entry_deny, _hg_entry_state = _hermes_codeexec_entry_guard(
        code, approved_pending_id=approved_pending_id)
    if _hg_entry_deny is not None:
        return json.dumps(_hg_entry_deny)
    # --- END entry gate ---

    # Import interrupt event from terminal_tool (cooperative cancellation)
    from tools.terminal_tool import _interrupt_event

    # Resolve config
    _cfg = _load_config()
    timeout = _cfg.get("timeout", DEFAULT_TIMEOUT)
    max_tool_calls = _cfg.get("max_tool_calls", DEFAULT_MAX_TOOL_CALLS)

    # Determine which tools the sandbox can call
    session_tools = set(enabled_tools) if enabled_tools else set()
    sandbox_tools = frozenset(SANDBOX_ALLOWED_TOOLS & session_tools)

    if not sandbox_tools:
        sandbox_tools = SANDBOX_ALLOWED_TOOLS

    # --- Set up temp directory with hermes_tools.py and script.py ---
    tmpdir = tempfile.mkdtemp(prefix="hermes_sandbox_")
    # Use /tmp on macOS to avoid the long /var/folders/... path that pushes
    # Unix domain socket paths past the 104-byte macOS AF_UNIX limit.
    # On Linux, tempfile.gettempdir() already returns /tmp.
    _sock_tmpdir = "/tmp" if sys.platform == "darwin" else tempfile.gettempdir()
    sock_path = os.path.join(_sock_tmpdir, f"hermes_rpc_{uuid.uuid4().hex}.sock")

    tool_call_log: list = []
    tool_call_counter = [0]  # mutable so the RPC thread can increment
    exec_start = time.monotonic()
    server_sock = None

    try:
        # Write the auto-generated hermes_tools module
        # sandbox_tools is already the correct set (intersection with session
        # tools, or SANDBOX_ALLOWED_TOOLS as fallback — see lines above).
        tools_src = generate_hermes_tools_module(list(sandbox_tools))
        with open(os.path.join(tmpdir, "hermes_tools.py"), "w") as f:
            f.write(tools_src)

        # Write the user's script
        with open(os.path.join(tmpdir, "script.py"), "w") as f:
            f.write(code)

        # --- Start UDS server ---
        server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server_sock.bind(sock_path)
        server_sock.listen(1)

        rpc_thread = threading.Thread(
            target=_rpc_server_loop,
            args=(
                server_sock, task_id, tool_call_log,
                tool_call_counter, max_tool_calls, sandbox_tools,
            ),
            daemon=True,
        )
        rpc_thread.start()

        # --- Spawn child process ---
        # Build a minimal environment for the child. We intentionally exclude
        # API keys and tokens to prevent credential exfiltration from LLM-
        # generated scripts. The child accesses tools via RPC, not direct API.
        # Exception: env vars declared by loaded skills (via env_passthrough
        # registry) or explicitly allowed by the user in config.yaml
        # (terminal.env_passthrough) are passed through.
        _SAFE_ENV_PREFIXES = ("PATH", "HOME", "USER", "LANG", "LC_", "TERM",
                              "TMPDIR", "TMP", "TEMP", "SHELL", "LOGNAME",
                              "XDG_", "PYTHONPATH", "VIRTUAL_ENV", "CONDA")
        _SECRET_SUBSTRINGS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL",
                              "PASSWD", "AUTH")
        try:
            from tools.env_passthrough import is_env_passthrough as _is_passthrough
        except Exception:
            _is_passthrough = lambda _: False  # noqa: E731
        child_env = {}
        for k, v in os.environ.items():
            # Passthrough vars (skill-declared or user-configured) always pass.
            if _is_passthrough(k):
                child_env[k] = v
                continue
            # Block vars with secret-like names.
            if any(s in k.upper() for s in _SECRET_SUBSTRINGS):
                continue
            # Allow vars with known safe prefixes.
            if any(k.startswith(p) for p in _SAFE_ENV_PREFIXES):
                child_env[k] = v
        child_env["HERMES_RPC_SOCKET"] = sock_path
        child_env["PYTHONDONTWRITEBYTECODE"] = "1"
        # Ensure the hermes-agent root is importable in the sandbox so
        # repo-root modules are available to child scripts.
        _hermes_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        _existing_pp = child_env.get("PYTHONPATH", "")
        child_env["PYTHONPATH"] = _hermes_root + (os.pathsep + _existing_pp if _existing_pp else "")
        # Inject user's configured timezone so datetime.now() in sandboxed
        # code reflects the correct wall-clock time.
        _tz_name = os.getenv("HERMES_TIMEZONE", "").strip()
        if _tz_name:
            child_env["TZ"] = _tz_name

        proc = subprocess.Popen(
            [sys.executable, "script.py"],
            cwd=tmpdir,
            env=child_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            preexec_fn=None if _IS_WINDOWS else os.setsid,
        )

        # --- Poll loop: watch for exit, timeout, and interrupt ---
        deadline = time.monotonic() + timeout
        stderr_chunks: list = []

        # Background readers to avoid pipe buffer deadlocks.
        # For stdout we use a head+tail strategy: keep the first HEAD_BYTES
        # and a rolling window of the last TAIL_BYTES so the final print()
        # output is never lost.  Stderr keeps head-only (errors appear early).
        _STDOUT_HEAD_BYTES = int(MAX_STDOUT_BYTES * 0.4)   # 40% head
        _STDOUT_TAIL_BYTES = MAX_STDOUT_BYTES - _STDOUT_HEAD_BYTES  # 60% tail

        def _drain(pipe, chunks, max_bytes):
            """Simple head-only drain (used for stderr)."""
            total = 0
            try:
                while True:
                    data = pipe.read(4096)
                    if not data:
                        break
                    if total < max_bytes:
                        keep = max_bytes - total
                        chunks.append(data[:keep])
                    total += len(data)
            except (ValueError, OSError) as e:
                logger.debug("Error reading process output: %s", e, exc_info=True)

        stdout_total_bytes = [0]  # mutable ref for total bytes seen

        def _drain_head_tail(pipe, head_chunks, tail_chunks, head_bytes, tail_bytes, total_ref):
            """Drain stdout keeping both head and tail data."""
            head_collected = 0
            from collections import deque
            tail_buf = deque()
            tail_collected = 0
            try:
                while True:
                    data = pipe.read(4096)
                    if not data:
                        break
                    total_ref[0] += len(data)
                    # Fill head buffer first
                    if head_collected < head_bytes:
                        keep = min(len(data), head_bytes - head_collected)
                        head_chunks.append(data[:keep])
                        head_collected += keep
                        data = data[keep:]  # remaining goes to tail
                        if not data:
                            continue
                    # Everything past head goes into rolling tail buffer
                    tail_buf.append(data)
                    tail_collected += len(data)
                    # Evict old tail data to stay within tail_bytes budget
                    while tail_collected > tail_bytes and tail_buf:
                        oldest = tail_buf.popleft()
                        tail_collected -= len(oldest)
            except (ValueError, OSError):
                pass
            # Transfer final tail to output list
            tail_chunks.extend(tail_buf)

        stdout_head_chunks: list = []
        stdout_tail_chunks: list = []

        stdout_reader = threading.Thread(
            target=_drain_head_tail,
            args=(proc.stdout, stdout_head_chunks, stdout_tail_chunks,
                  _STDOUT_HEAD_BYTES, _STDOUT_TAIL_BYTES, stdout_total_bytes),
            daemon=True
        )
        stderr_reader = threading.Thread(
            target=_drain, args=(proc.stderr, stderr_chunks, MAX_STDERR_BYTES), daemon=True
        )
        stdout_reader.start()
        stderr_reader.start()

        status = "success"
        while proc.poll() is None:
            if _interrupt_event.is_set():
                _kill_process_group(proc)
                status = "interrupted"
                break
            if time.monotonic() > deadline:
                _kill_process_group(proc, escalate=True)
                status = "timeout"
                break
            time.sleep(0.2)

        # Wait for readers to finish draining
        stdout_reader.join(timeout=3)
        stderr_reader.join(timeout=3)

        stdout_head = b"".join(stdout_head_chunks).decode("utf-8", errors="replace")
        stdout_tail = b"".join(stdout_tail_chunks).decode("utf-8", errors="replace")
        stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace")

        # Assemble stdout with head+tail truncation
        total_stdout = stdout_total_bytes[0]
        if total_stdout > MAX_STDOUT_BYTES and stdout_tail:
            omitted = total_stdout - len(stdout_head) - len(stdout_tail)
            truncated_notice = (
                f"\n\n... [OUTPUT TRUNCATED - {omitted:,} chars omitted "
                f"out of {total_stdout:,} total] ...\n\n"
            )
            stdout_text = stdout_head + truncated_notice + stdout_tail
        else:
            stdout_text = stdout_head + stdout_tail

        exit_code = proc.returncode if proc.returncode is not None else -1
        duration = round(time.monotonic() - exec_start, 2)

        # Wait for RPC thread to finish
        server_sock.close()  # break accept() so thread exits promptly
        server_sock = None  # prevent double close in finally
        rpc_thread.join(timeout=3)

        # Strip ANSI escape sequences so the model never sees terminal
        # formatting — prevents it from copying escapes into file writes.
        from tools.ansi_strip import strip_ansi
        stdout_text = strip_ansi(stdout_text)
        stderr_text = strip_ansi(stderr_text)

        # Redact secrets (API keys, tokens, etc.) from sandbox output.
        # The sandbox env-var filter (lines 434-454) blocks os.environ access,
        # but scripts can still read secrets from disk (e.g. open('~/.hermes/.env')).
        # This ensures leaked secrets never enter the model context.
        from agent.redact import redact_sensitive_text
        stdout_text = redact_sensitive_text(stdout_text)
        stderr_text = redact_sensitive_text(stderr_text)

        # Build response
        result: Dict[str, Any] = {
            "status": status,
            "output": stdout_text,
            "tool_calls_made": tool_call_counter[0],
            "duration_seconds": duration,
        }

        if status == "timeout":
            result["error"] = f"Script timed out after {timeout}s and was killed."
        elif status == "interrupted":
            result["output"] = stdout_text + "\n[execution interrupted — user sent a new message]"
        elif exit_code != 0:
            result["status"] = "error"
            result["error"] = stderr_text or f"Script exited with code {exit_code}"
            # Include stderr in output so the LLM sees the traceback
            if stderr_text:
                result["output"] = stdout_text + "\n--- stderr ---\n" + stderr_text

        _out = json.dumps(result, ensure_ascii=False)
        _hermes_codeexec_entry_post_audit(_hg_entry_state, _out)
        return _out

    except Exception as exc:
        duration = round(time.monotonic() - exec_start, 2)
        logger.error(
            "execute_code failed after %ss with %d tool calls: %s: %s",
            duration,
            tool_call_counter[0],
            type(exc).__name__,
            exc,
            exc_info=True,
        )
        _out = json.dumps({
            "status": "error",
            "error": str(exc),
            "tool_calls_made": tool_call_counter[0],
            "duration_seconds": duration,
        }, ensure_ascii=False)
        _hermes_codeexec_entry_post_audit(_hg_entry_state, _out)
        return _out

    finally:
        # Cleanup temp dir and socket
        if server_sock is not None:
            try:
                server_sock.close()
            except OSError as e:
                logger.debug("Server socket close error: %s", e)
        import shutil
        shutil.rmtree(tmpdir, ignore_errors=True)
        try:
            os.unlink(sock_path)
        except OSError:
            pass  # already cleaned up or never created


def _kill_process_group(proc, escalate: bool = False):
    """Kill the child and its entire process group."""
    try:
        if _IS_WINDOWS:
            proc.terminate()
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError) as e:
        logger.debug("Could not kill process group: %s", e, exc_info=True)
        try:
            proc.kill()
        except Exception as e2:
            logger.debug("Could not kill process: %s", e2, exc_info=True)

    if escalate:
        # Give the process 5s to exit after SIGTERM, then SIGKILL
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                if _IS_WINDOWS:
                    proc.kill()
                else:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError) as e:
                logger.debug("Could not kill process group with SIGKILL: %s", e, exc_info=True)
                try:
                    proc.kill()
                except Exception as e2:
                    logger.debug("Could not kill process: %s", e2, exc_info=True)


def _load_config() -> dict:
    """Load code_execution config from CLI_CONFIG if available."""
    try:
        from cli import CLI_CONFIG
        return CLI_CONFIG.get("code_execution", {})
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# OpenAI Function-Calling Schema
# ---------------------------------------------------------------------------

# Per-tool documentation lines for the execute_code description.
# Ordered to match the canonical display order.
_TOOL_DOC_LINES = [
    ("web_search",
     "  web_search(query: str, limit: int = 5) -> dict\n"
     "    Returns {\"data\": {\"web\": [{\"url\", \"title\", \"description\"}, ...]}}"),
    ("web_extract",
     "  web_extract(urls: list[str]) -> dict\n"
     "    Returns {\"results\": [{\"url\", \"title\", \"content\", \"error\"}, ...]} where content is markdown"),
    ("read_file",
     "  read_file(path: str, offset: int = 1, limit: int = 500) -> dict\n"
     "    Lines are 1-indexed. Returns {\"content\": \"...\", \"total_lines\": N}"),
    ("write_file",
     "  write_file(path: str, content: str) -> dict\n"
     "    Always overwrites the entire file."),
    ("search_files",
     "  search_files(pattern: str, target=\"content\", path=\".\", file_glob=None, limit=50) -> dict\n"
     "    target: \"content\" (search inside files) or \"files\" (find files by name). Returns {\"matches\": [...]}"),
    ("patch",
     "  patch(path: str, old_string: str, new_string: str, replace_all: bool = False) -> dict\n"
     "    Replaces old_string with new_string in the file."),
    ("terminal",
     "  terminal(command: str, timeout=None, workdir=None) -> dict\n"
     "    Foreground only (no background/pty). Returns {\"output\": \"...\", \"exit_code\": N}"),
]


def build_execute_code_schema(enabled_sandbox_tools: set = None) -> dict:
    """Build the execute_code schema with description listing only enabled tools.

    When tools are disabled via ``hermes tools`` (e.g. web is turned off),
    the schema description should NOT mention web_search / web_extract —
    otherwise the model thinks they are available and keeps trying to use them.
    """
    if enabled_sandbox_tools is None:
        enabled_sandbox_tools = SANDBOX_ALLOWED_TOOLS

    # Build tool documentation lines for only the enabled tools
    tool_lines = "\n".join(
        doc for name, doc in _TOOL_DOC_LINES if name in enabled_sandbox_tools
    )

    # Build example import list from enabled tools
    import_examples = [n for n in ("web_search", "terminal") if n in enabled_sandbox_tools]
    if not import_examples:
        import_examples = sorted(enabled_sandbox_tools)[:2]
    if import_examples:
        import_str = ", ".join(import_examples) + ", ..."
    else:
        import_str = "..."

    description = (
        "Run a Python script that can call Hermes tools programmatically. "
        "Use this when you need 3+ tool calls with processing logic between them, "
        "need to filter/reduce large tool outputs before they enter your context, "
        "need conditional branching (if X then Y else Z), or need to loop "
        "(fetch N pages, process N files, retry on failure).\n\n"
        "Use normal tool calls instead when: single tool call with no processing, "
        "you need to see the full result and apply complex reasoning, "
        "or the task requires interactive user input.\n\n"
        f"Available via `from hermes_tools import ...`:\n\n"
        f"{tool_lines}\n\n"
        "Limits: 5-minute timeout, 50KB stdout cap, max 50 tool calls per script. "
        "terminal() is foreground-only (no background or pty). "
        "If the session uses a cloud sandbox backend, treat it as resumable task state rather than a durable always-on machine.\n\n"
        "Print your final result to stdout. Use Python stdlib (json, re, math, csv, "
        "datetime, collections, etc.) for processing between tool calls.\n\n"
        "Also available (no import needed — built into hermes_tools):\n"
        "  json_parse(text: str) — json.loads with strict=False; use for terminal() output with control chars\n"
        "  shell_quote(s: str) — shlex.quote(); use when interpolating dynamic strings into shell commands\n"
        "  retry(fn, max_attempts=3, delay=2) — retry with exponential backoff for transient failures"
    )

    return {
        "name": "execute_code",
        "description": description,
        "parameters": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": (
                        "Python code to execute. Import tools with "
                        f"`from hermes_tools import {import_str}` "
                        "and print your final result to stdout."
                    ),
                },
            },
            "required": ["code"],
        },
    }


# Default schema used at registration time (all sandbox tools listed)
EXECUTE_CODE_SCHEMA = build_execute_code_schema()


# --- Registry ---
from tools.registry import registry

registry.register(
    name="execute_code",
    toolset="code_execution",
    schema=EXECUTE_CODE_SCHEMA,
    handler=lambda args, **kw: execute_code(
        code=args.get("code", ""),
        task_id=kw.get("task_id"),
        enabled_tools=kw.get("enabled_tools"),
        approved_pending_id=args.get("approved_pending_id")),
    check_fn=check_sandbox_requirements,
    emoji="🐍",
)
