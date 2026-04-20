"""Hermes governance gate helper (Path 3).

Synchronous Profile API gate check for quick_command dispatch. Narrow
scope: this module covers Path 3 only. Shell/tool/LLM gating lives
elsewhere when those paths land.

Feature flags read at import time:
- HERMES_GATE_ENABLED         global kill switch (default: off)
- HERMES_GATE_QUICK_ENABLED   per-surface (default: on when global is on)
- HERMES_GATE_FORCE_ERROR     test hook: simulate Profile API unreachable
"""

import json
import logging
import os

logger = logging.getLogger(__name__)

_GATE_URL = "http://100.95.197.110:9310/gate/check"

_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off", "")

_GATE_ENABLED = os.environ.get("HERMES_GATE_ENABLED", "").strip().lower() in _TRUE
_QUICK_RAW = os.environ.get("HERMES_GATE_QUICK_ENABLED", "").strip().lower()
_FORCE_ERROR = os.environ.get("HERMES_GATE_FORCE_ERROR", "").strip() == "1"

_QUICK_HIGH_RISK = frozenset({"mail", "send", "stuur", "ja", "approve"})
_QUICK_READ_ONLY = frozenset({"status", "signals", "pending"})


def gate_enabled() -> bool:
    return _GATE_ENABLED


def quick_gate_enabled() -> bool:
    if not _GATE_ENABLED:
        return False
    if _QUICK_RAW in ("0", "false", "no", "off"):
        return False
    return True


def classify_quick_command(name: str) -> dict:
    n = (name or "").lower().strip()
    if n in _QUICK_HIGH_RISK:
        return {"risk": "high", "fail_mode": "closed"}
    if n in _QUICK_READ_ONLY:
        return {"risk": "low", "fail_mode": "open"}
    return {"risk": "unknown", "fail_mode": "closed"}


def _normalize(body: dict) -> dict:
    decision = (body.get("decision") or "").lower()
    reason = body.get("reason") or ""
    gdid = (body.get("gate_decision_id")
            or body.get("decision_id")
            or body.get("id"))
    allowed = decision == "auto"
    return {
        "allowed": allowed,
        "decision": decision if decision in ("auto", "review", "block") else "error",
        "reason": reason,
        "gate_decision_id": gdid,
    }


def gate_check(action_type: str, summary: str, context: dict,
               policy_hints=None, timeout: float = 1.5) -> dict:
    if _FORCE_ERROR:
        return {
            "allowed": False,
            "decision": "error",
            "reason": "forced test error (HERMES_GATE_FORCE_ERROR=1)",
            "gate_decision_id": None,
        }
    payload = {
        "source": "hermes",
        "action_type": action_type,
        "summary": summary,
        "context": context or {},
        "policy_hints": policy_hints or {},
    }
    try:
        import urllib.request
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            _GATE_URL,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
        body = json.loads(raw.decode("utf-8"))
        return _normalize(body)
    except Exception as exc:
        logger.warning("gate_check network error: %s", exc)
        return {
            "allowed": False,
            "decision": "error",
            "reason": "gate unreachable: %s" % exc.__class__.__name__,
            "gate_decision_id": None,
        }


def decide_quick(name: str, exec_cmd: str, platform: str) -> dict:
    policy = classify_quick_command(name)
    action_type = "hermes.quick_command.%s" % (name or "unknown")
    context = {
        "platform": platform,
        "command": name,
        "exec_cmd": exec_cmd,
        "risk": policy["risk"],
    }
    if not quick_gate_enabled():
        return {
            "allow": True,
            "decision": "disabled",
            "reason": "gate disabled by flag",
            "gate_decision_id": None,
            "action_type": action_type,
            "context": context,
        }
    gc = gate_check(
        action_type=action_type,
        summary="quick_command /%s" % (name or "unknown"),
        context=context,
        policy_hints={"risk": policy["risk"],
                      "reversible": policy["risk"] == "low"},
    )
    if gc["allowed"]:
        return {"allow": True, "decision": gc["decision"],
                "reason": gc["reason"],
                "gate_decision_id": gc["gate_decision_id"],
                "action_type": action_type, "context": context}
    if gc["decision"] == "error" and policy["fail_mode"] == "open":
        return {"allow": True, "decision": "fail_open",
                "reason": gc["reason"],
                "gate_decision_id": None,
                "action_type": action_type, "context": context}
    return {"allow": False, "decision": gc["decision"],
            "reason": gc["reason"],
            "gate_decision_id": gc["gate_decision_id"],
            "action_type": action_type, "context": context}
