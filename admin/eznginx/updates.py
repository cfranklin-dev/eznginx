"""State of the in-app updater (Settings -> Updates).

The admin container has no git, no source and no Docker access, and must never get any.
The work is done on the host by scripts/updater.py, which polls this app over loopback
with the `updater_token` secret:

    POST /updater/poll    -> {"action": "none" | "check" | "update", "target": sha}
    POST /updater/report  <- {"phase": "checked" | "progress" | "done" | "failed", ...}

An admin can only ask for a check, or confirm the exact commit the last check found. The
updater verifies that commit again itself. Its reports are untrusted text: they are
validated, capped here and only ever shown escaped.

The state is one JSON Setting, so it survives the restart an update causes. When an update
fails, the database is restored from the backup too, which rewinds this state to
"updating"; the updater's final report then carries the whole log.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from . import settings
from .models import CertJob
from .extensions import db
from .timeutil import utcnow

STATE_KEY = "update_state"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
PENDING = ("check", "checking", "update", "updating")
REQUEST_MAX_AGE = timedelta(minutes=2)    # a request the updater never picked up
SILENCE_MAX_AGE = timedelta(minutes=30)   # an updater that stopped reporting
SEEN_WITHIN = 30.0                        # seconds since the last poll to count as running
MAX_LOG = 20000
MAX_COMMITS = 50

# One gunicorn worker serves the admin UI, so process memory and a lock are enough.
_lock = threading.Lock()
_last_seen = 0.0


class UpdateRefused(Exception):
    """The request can't be accepted; the message is shown to the admin."""


class BadReport(Exception):
    pass


def _raw() -> Dict[str, Any]:
    try:
        state = json.loads(settings.get(STATE_KEY) or "{}")
    except ValueError:
        state = {}
    return state if isinstance(state, dict) else {}


def _save(state: Dict[str, Any]) -> None:
    state["at"] = utcnow().isoformat()
    settings.set_(STATE_KEY, json.dumps(state))


def load() -> Dict[str, Any]:
    """The state to show and act on: requests and updates that went silent count as failed."""
    state = _raw()
    status = state.get("status", "idle")
    state["status"] = status
    if status in PENDING:
        try:
            age = utcnow() - datetime.fromisoformat(state.get("at", ""))
        except ValueError:
            age = SILENCE_MAX_AGE * 2
        if status in ("check", "update") and age > REQUEST_MAX_AGE:
            state["status"] = "failed"
            state["error"] = "The updater on the server did not pick up the request. Is it running?"
        elif age > SILENCE_MAX_AGE:
            state["status"] = "failed"
            state["error"] = "The updater stopped reporting. Check it on the server."
    state["pending"] = state["status"] in PENDING
    return state


def mark_seen() -> None:
    global _last_seen
    _last_seen = time.monotonic()


def running() -> bool:
    return _last_seen > 0 and time.monotonic() - _last_seen < SEEN_WITHIN


# ---- requests from the admin ----------------------------------------------------------
def _require_ready(state: Dict[str, Any]) -> None:
    if state["pending"]:
        raise UpdateRefused("The updater is already working.")
    if not running():
        raise UpdateRefused("The updater is not running on the server. Start it first.")


def request_check(actor: str) -> None:
    with _lock:
        _require_ready(load())
        _save({"status": "check", "by": actor})


def request_update(target: str, actor: str) -> None:
    with _lock:
        state = load()
        _require_ready(state)
        if state["status"] != "checked" or not state.get("commits") or target != state.get("remote"):
            raise UpdateRefused("Check for updates again: that is no longer the latest check.")
        if db.session.scalars(select(CertJob).where(CertJob.status.in_(("queued", "running")))).first():
            raise UpdateRefused("A certificate job is running. Wait for it to finish, then update.")
        state.pop("pending")
        state.update(status="update", target=target, by=actor, log="", error="")
        _save(state)


# ---- the updater's side ----------------------------------------------------------------
def next_job() -> Dict[str, str]:
    """Hand out a pending request, once."""
    with _lock:
        state = load()
        state.pop("pending")
        if state["status"] == "check":
            _save(dict(state, status="checking"))
            return {"action": "check"}
        if state["status"] == "update":
            _save(dict(state, status="updating"))
            return {"action": "update", "target": state["target"]}
    return {"action": "none"}


def _line(value: Any, limit: int) -> str:
    return " ".join(str(value or "").split())[:limit]


def _sha(value: Any) -> str:
    if not isinstance(value, str) or not SHA_RE.match(value):
        raise BadReport("invalid commit")
    return value


def _commits(value: Any) -> List[Dict[str, Any]]:
    if not isinstance(value, list):
        raise BadReport("invalid commits")
    out = []
    for c in value[:MAX_COMMITS]:
        if not isinstance(c, dict):
            raise BadReport("invalid commits")
        notes = c.get("notes") if isinstance(c.get("notes"), list) else []
        out.append({"hash": _sha(c.get("hash")), "subject": _line(c.get("subject"), 200),
                    "notes": [_line(n, 200) for n in notes[:50]]})
    return out


def report(body: Any) -> Optional[Dict[str, Any]]:
    """Record a report. Returns the new state when a check or update finished, else None."""
    if not isinstance(body, dict):
        raise BadReport("invalid report")
    phase = body.get("phase")
    with _lock:
        state = _raw()  # not load(): a late report from a slow update still counts
        status = state.get("status")
        if phase == "checked" and status == "checking":
            state = {"status": "checked", "by": state.get("by", ""), "head": _sha(body.get("head")),
                     "remote": _sha(body.get("remote")), "commits": _commits(body.get("commits"))}
            _save(state)
            return None
        if phase not in ("progress", "done", "failed") or status not in ("checking", "updating") \
                or (status == "checking" and phase != "failed"):
            raise BadReport("nothing matching is in progress")
        state["log"] = str(body.get("log") or "").replace("\x00", "")[-MAX_LOG:]
        if phase == "done":
            state.update(status="done", head=_sha(body.get("head")), error="", commits=[])
        elif phase == "failed":
            state.update(status="failed", error=_line(body.get("error"), 500) or "Unknown error.",
                         restored=body.get("restored") is True, was=status)
        _save(state)
        return None if phase == "progress" else state


class _PollFilter(logging.Filter):
    """Keep the updater's poll every few seconds out of the access log."""

    def filter(self, record: logging.LogRecord) -> bool:
        return "POST /updater/poll" not in record.getMessage()


def quiet_poll_log() -> None:
    log = logging.getLogger("gunicorn.access")
    if not any(isinstance(f, _PollFilter) for f in log.filters):
        log.addFilter(_PollFilter())
