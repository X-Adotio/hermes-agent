"""Hermes governance audit helper (Path 3).

Fire-and-forget POST to Profile API /audit/log. Never blocks the caller
on network failure; audit degradation must not gate production traffic.
"""

import json
import logging
import os
import threading

logger = logging.getLogger(__name__)

_AUDIT_URL = "http://100.95.197.110:9310/audit/log"


def _post(payload: dict, timeout: float) -> None:
    try:
        import urllib.request
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            _AUDIT_URL,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout):
            pass
    except Exception as exc:
        logger.debug("audit_log swallow: %s", exc)


def audit_log(action_type: str, outcome: str,
              gate_decision_id=None,
              context=None,
              timeout: float = 1.5) -> None:
    ctx = context or {}
    payload = {
        "framework": "hermes",
        "action_type": action_type,
        "decision": ctx.get("decision", "auto"),
        "outcome": outcome,
        "gate_decision_id": gate_decision_id,
        "context": ctx,
    }
    t = threading.Thread(target=_post, args=(payload, timeout), daemon=True)
    t.start()
