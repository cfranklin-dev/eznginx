"""Renewal window tracking and urgency.

Certificates are never renewed automatically: the scheduler only marks them, and the next
admin to log in is asked for each zone's passphrase (or a one-time API token).
"""
from __future__ import annotations

from collections import OrderedDict
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from sqlalchemy import select

from ..extensions import db
from ..models import Certificate, DnsZone
from ..timeutil import utcnow

# Ordered from most to least urgent.
URGENCY = ("expired", "critical", "high", "elevated", "due")
THRESHOLDS = ((3, "critical"), (7, "high"), (14, "elevated"))
DUE_STATUSES = ("renewal_due", "expired")


def refresh_statuses(now: Optional[datetime] = None) -> Dict[str, int]:
    """Move issued certificates between valid / renewal_due / expired. Returns counts."""
    now = now or utcnow()
    changed = {"renewal_due": 0, "expired": 0, "valid": 0}
    for cert in db.session.scalars(select(Certificate).where(Certificate.not_after.is_not(None))):
        if cert.status in ("renewing", "pending") or not cert.issued:
            continue
        if cert.not_after <= now:
            new = "expired"
        elif cert.renewal_due_at is not None and cert.renewal_due_at <= now:
            new = "renewal_due"
        else:
            new = "valid"
        if cert.status != new and (cert.status in ("valid", "renewal_due", "expired", "failed")):
            cert.status = new
            changed[new] += 1
    db.session.commit()
    return changed


def urgency(cert: Certificate, now: Optional[datetime] = None) -> str:
    now = now or utcnow()
    if cert.not_after is None or cert.not_after <= now:
        return "expired"
    days = (cert.not_after - now).total_seconds() / 86400
    for limit, level in THRESHOLDS:
        if days <= limit:
            return level
    return "due"


def worst(levels) -> Optional[str]:
    levels = list(levels)
    for level in URGENCY:
        if level in levels:
            return level
    return None


def due_certificates() -> List[Certificate]:
    return list(db.session.scalars(
        select(Certificate).where(Certificate.status.in_(DUE_STATUSES)).order_by(Certificate.not_after)))


def due_by_zone(now: Optional[datetime] = None) -> List[Tuple[DnsZone, List[Certificate], str]]:
    """[(zone, certs, worst urgency)] sorted most urgent first."""
    now = now or utcnow()
    groups: "OrderedDict[int, Tuple[DnsZone, List[Certificate]]]" = OrderedDict()
    for cert in due_certificates():
        if cert.zone is None:
            continue
        groups.setdefault(cert.zone.id, (cert.zone, []))[1].append(cert)
    out = [(zone, certs, worst(urgency(c, now) for c in certs)) for zone, certs in groups.values()]
    out.sort(key=lambda t: URGENCY.index(t[2]))
    return out


def must_confirm_snooze(level: Optional[str]) -> bool:
    return level in ("expired", "critical")
