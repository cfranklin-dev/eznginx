"""Apply and roll back NGINX config: render -> write release -> agent apply -> record.

Used by the Releases UI and by certificate jobs (which apply automatically once a new
certificate makes a waiting host servable).
"""
from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import List, Optional, Tuple

from flask import current_app
from sqlalchemy import select

from ..agent_client import AgentClient, AgentError
from ..audit import audit
from ..extensions import db
from ..models import Certificate, ProxyHost, Release
from . import renderer

APPLY_LOCK = threading.Lock()


class ApplyBusy(Exception):
    pass


@dataclass
class Preview:
    result: renderer.RenderResult
    current_id: Optional[str]
    diff: str
    changed: int


def agent() -> AgentClient:
    return AgentClient(current_app.config["EZ_AGENT_SOCKET"], current_app.config["EZ_AGENT_TOKEN"])


def preview(release_id: Optional[str] = None) -> Preview:
    cfg = current_app.config
    hosts = db.session.scalars(select(ProxyHost)).all()
    certs = db.session.scalars(select(Certificate)).all()
    from .. import settings

    auth = renderer.AuthSettings(settings.get("auth_domain"), settings.get("auth_cookie_domain"))
    result = renderer.render(hosts, certs, cfg["EZ_RELEASES_DIR"], cfg["EZ_CERTS_DIR"], release_id, auth=auth)
    current_id = renderer.current_release_id(cfg["EZ_RELEASES_DIR"])
    old = renderer.read_release(cfg["EZ_RELEASES_DIR"], current_id)
    diff, changed = renderer.diff_releases(cfg["EZ_RELEASES_DIR"], current_id, old, result.release_id, result.files)
    return Preview(result=result, current_id=current_id, diff=diff, changed=changed)


def apply_changes(actor: str, wait: float = 60.0) -> Tuple[Optional[Release], str]:
    """Render and apply. Returns (release, message); release is None if nothing changed."""
    if not APPLY_LOCK.acquire(timeout=wait):
        raise ApplyBusy("another apply is in progress")
    try:
        cfg = current_app.config
        p = preview()
        if p.changed == 0:
            return None, "nginx is already up to date."
        renderer.write_release(cfg["EZ_RELEASES_DIR"], p.result)
        rel = Release(id=p.result.release_id, created_by=actor, host_count=len(p.result.included),
                      diff=p.diff, result="pending")
        db.session.add(rel)
        db.session.commit()
        try:
            data = agent().apply(rel.id)
            rel.result, rel.output, rel.error = "applied", data.get("output", ""), None
            message = "Applied release %s." % rel.id
        except AgentError as exc:
            rel.result, rel.output, rel.error = "failed", exc.output or "", str(exc)
            message = "Apply failed: %s" % exc
        db.session.commit()
        audit("release.apply", rel.id, {"result": rel.result, "hosts": rel.host_count,
                                        "error": rel.error}, actor=actor)
        renderer.prune_releases(cfg["EZ_RELEASES_DIR"], cfg["EZ_KEEP_RELEASES"])
        return rel, message
    finally:
        APPLY_LOCK.release()


def rollback(actor: str) -> str:
    if not APPLY_LOCK.acquire(timeout=60):
        raise ApplyBusy("another apply is in progress")
    try:
        data = agent().rollback()
        audit("release.rollback", data.get("release", ""), {"previous": data.get("previous")}, actor=actor)
        return "Rolled back to %s." % data.get("release")
    finally:
        APPLY_LOCK.release()


def reload_after_cert_change(actor: str) -> str:
    """After a certificate renews in place: apply if config changed, else just reload."""
    rel, message = apply_changes(actor)
    if rel is not None:
        return message
    agent().reload()
    audit("release.reload", "", {"reason": "certificate updated"}, actor=actor)
    return "nginx reloaded with the new certificate."


def awaiting_hosts() -> List[ProxyHost]:
    return preview().result.awaiting
