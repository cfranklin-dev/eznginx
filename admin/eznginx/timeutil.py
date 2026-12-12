"""All timestamps in the database are naive UTC datetimes (SQLite has no time zones)."""
from __future__ import annotations

from datetime import datetime, timezone


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)
