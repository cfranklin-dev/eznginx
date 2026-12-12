"""Key/value settings stored in the database, with typed defaults."""
from __future__ import annotations

from typing import Dict

from .extensions import db
from .models import Setting

DEFAULTS: Dict[str, str] = {
    "acme_email": "",
    "acme_environment": "staging",     # "staging" or "production"
    "renewal_window_days": "30",
    "auth_domain": "",                 # e.g. auth.example.com, served by nginx -> admin:9000
    "auth_cookie_domain": "",          # e.g. example.com: protected hosts must be under it
    "portal_session_hours": "12",      # absolute lifetime of a portal sign-in
    "portal_idle_minutes": "120",      # idle timeout
}


def get(key: str) -> str:
    row = db.session.get(Setting, key)
    if row is not None:
        return row.value
    return DEFAULTS.get(key, "")


def get_int(key: str) -> int:
    try:
        return int(get(key))
    except ValueError:
        return int(DEFAULTS[key])


def set_(key: str, value: str, commit: bool = True) -> None:
    row = db.session.get(Setting, key)
    if row is None:
        db.session.add(Setting(key=key, value=value))
    else:
        row.value = value
    if commit:
        db.session.commit()


def delete(key: str, commit: bool = True) -> None:
    row = db.session.get(Setting, key)
    if row is not None:
        db.session.delete(row)
        if commit:
            db.session.commit()
