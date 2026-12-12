"""Audit log helper. Never pass secrets (tokens, passphrases, passwords, codes) in details."""
from __future__ import annotations

import json
from typing import Any, Dict, Optional

from flask import g, has_request_context

from .extensions import db
from .models import AuditLog

FORBIDDEN_KEYS = {"token", "api_token", "passphrase", "password", "secret", "code", "totp"}


def current_actor() -> str:
    if has_request_context() and getattr(g, "admin", None) is not None:
        return g.admin.username
    return "system"


def audit(action: str, target: str = "", details: Optional[Dict[str, Any]] = None,
          actor: Optional[str] = None, commit: bool = True) -> None:
    details = details or {}
    bad = FORBIDDEN_KEYS.intersection(k.lower() for k in details)
    if bad:  # a programming error: refuse rather than leak
        raise ValueError("audit details must not contain secret fields: %s" % ", ".join(sorted(bad)))
    db.session.add(AuditLog(
        actor=actor or current_actor(), action=action, target=target[:255],
        details_json=json.dumps(details, default=str, sort_keys=True),
    ))
    if commit:
        db.session.commit()
