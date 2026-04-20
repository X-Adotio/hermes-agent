"""Hermes Path 3 pending-approval local store (STEP 18.9c).

Minimal JSON-on-disk queue of quick_commands that received decision=review
from the Profile API gate. Consumed by /approve or /ja, which replay the
queued command's original shell exec.

Narrow scope: one pending item per review decision; /approve pops the
latest item and runs its stored exec string. Not a workflow engine.
"""

import json
import logging
import os
import tempfile
import threading
import time
import uuid

logger = logging.getLogger(__name__)

_LOCK = threading.Lock()


def _path() -> str:
    home = os.environ.get("HERMES_HOME", os.path.expanduser("~/.hermes"))
    return os.path.join(home, "pending.json")


def pending_enabled() -> bool:
    val = os.environ.get("HERMES_PENDING_ENABLED", "").strip().lower()
    if val in ("0", "false", "no", "off"):
        return False
    return True


def load_pending() -> list:
    try:
        with open(_path()) as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except FileNotFoundError:
        return []
    except json.JSONDecodeError as exc:
        logger.warning("pending.json corrupt, starting fresh: %s", exc)
        return []
    except Exception as exc:
        logger.warning("load_pending error: %s", exc)
        return []


def save_pending(items: list) -> None:
    path = _path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".pending-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(items, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def create_pending(command_name, action_type, original_command,
                   original_user_message, platform, gate_decision_id,
                   summary, context) -> dict:
    item = {
        "id": "%d-%s" % (int(time.time()), uuid.uuid4().hex[:8]),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": platform,
        "command_name": command_name,
        "action_type": action_type,
        "original_command": original_command,
        "original_user_message": original_user_message or "",
        "gate_decision_id": gate_decision_id,
        "decision": "review",
        "status": "pending",
        "summary": summary,
        "context": context or {},
    }
    with _LOCK:
        items = load_pending()
        items.append(item)
        save_pending(items)
    return item


def list_pending(status="pending", limit=20) -> list:
    items = load_pending()
    if status:
        items = [i for i in items if i.get("status") == status]
    items.sort(key=lambda i: i.get("created_at", ""), reverse=True)
    return items[:limit]


def get_latest_pending(status="pending"):
    items = list_pending(status=status, limit=1)
    return items[0] if items else None


def mark_approved(item_id: str):
    with _LOCK:
        items = load_pending()
        for item in items:
            if item.get("id") == item_id:
                item["status"] = "approved"
                item["approved_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                     time.gmtime())
                save_pending(items)
                return item
        return None


def mark_cancelled(item_id: str):
    with _LOCK:
        items = load_pending()
        for item in items:
            if item.get("id") == item_id:
                item["status"] = "cancelled"
                item["cancelled_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                      time.gmtime())
                save_pending(items)
                return item
        return None
