"""Stored Cloudflare tokens, one per zone: change passphrase, replace token, forget, add."""
from __future__ import annotations

from flask import abort, flash, g, redirect, render_template, request, url_for
from flask.typing import ResponseReturnValue
from sqlalchemy import select

from .. import vault
from ..audit import audit
from ..certs import cloudflare as cf
from ..extensions import db, limiter
from ..logfilter import redact_while
from ..models import DnsZone
from ..timeutil import utcnow
from . import bp
from .certs import _store_or_replace, pepper


def _zone(zone_id: int) -> DnsZone:
    zone = db.session.get(DnsZone, zone_id)
    if zone is None:
        abort(404)
    return zone


def _page(errors=None, open_zone=None, status=200):
    zones = db.session.scalars(select(DnsZone).order_by(DnsZone.name)).all()
    return render_template("credentials/list.html", zones=zones, errors=errors or {}, open_zone=open_zone,
                           now=utcnow()), status


@bp.get("/credentials")
def credentials() -> ResponseReturnValue:
    return _page()


@bp.post("/credentials/<int:zone_id>/passphrase")
@limiter.limit("20/minute")
def credential_change_passphrase(zone_id: int) -> ResponseReturnValue:
    zone = _zone(zone_id)
    cred = zone.credential
    if cred is None:
        abort(404)
    f = request.form
    current, new, confirm = f.get("passphrase", ""), f.get("new_passphrase", ""), f.get("new_confirm", "")
    with redact_while(current, new):
        try:
            vault.require_strong(new, confirm, [zone.name, g.admin.username])
            token = vault.unlock(cred, current, pepper(), utcnow())
        except vault.WeakPassphrase as exc:
            return _page({(zone.id, "new_passphrase"): str(exc)}, zone.id)
        except vault.LockedOut as exc:
            return _page({(zone.id, "passphrase"): str(exc)}, zone.id)
        except vault.WrongPassphrase as exc:
            db.session.commit()
            audit("credential.unlock_failed", zone.name)
            return _page({(zone.id, "passphrase"): str(exc)}, zone.id)
        with redact_while(token):
            vault.store(cred, token, new, pepper())
            db.session.commit()
        token = ""
    audit("credential.passphrase_changed", zone.name)
    flash("Passphrase for %s changed." % zone.name)
    return redirect(url_for("admin_ui.credentials"))


@bp.post("/credentials/<int:zone_id>/replace")
@limiter.limit("20/minute")
def credential_replace(zone_id: int) -> ResponseReturnValue:
    zone = _zone(zone_id)
    f = request.form
    token, new, confirm = f.get("token", ""), f.get("new_passphrase", ""), f.get("new_confirm", "")
    with redact_while(token, new):
        try:
            cfzone = cf.validate_token(token, expected_zone=zone.name)
            vault.require_strong(new, confirm, [zone.name, g.admin.username])
        except (cf.TokenRejected, cf.CloudflareError) as exc:
            return _page({(zone.id, "token"): str(exc)}, zone.id)
        except vault.WeakPassphrase as exc:
            return _page({(zone.id, "new_passphrase"): str(exc)}, zone.id)
        zone.cf_zone_id = cfzone.id
        _store_or_replace(zone, token, new)
    flash("Stored token for %s saved." % zone.name)
    return redirect(url_for("admin_ui.credentials"))


@bp.post("/credentials/new")
@limiter.limit("20/minute")
def credential_new() -> ResponseReturnValue:
    f = request.form
    token, new, confirm = f.get("token", ""), f.get("new_passphrase", ""), f.get("new_confirm", "")
    with redact_while(token, new):
        try:
            cfzone = cf.validate_token(token)
        except (cf.TokenRejected, cf.CloudflareError) as exc:
            return _page({("new", "token"): str(exc)}, "new")
        try:
            vault.require_strong(new, confirm, [cfzone.name, g.admin.username])
        except vault.WeakPassphrase as exc:
            return _page({("new", "new_passphrase"): str(exc)}, "new")
        zone = db.session.scalar(select(DnsZone).where(DnsZone.name == cfzone.name))
        if zone is None:
            zone = DnsZone(name=cfzone.name, cf_zone_id=cfzone.id)
            db.session.add(zone)
            db.session.commit()
        zone.cf_zone_id = cfzone.id
        _store_or_replace(zone, token, new)
    flash("Stored token for %s saved." % zone.name)
    return redirect(url_for("admin_ui.credentials"))


@bp.post("/credentials/<int:zone_id>/forget")
def credential_forget(zone_id: int) -> ResponseReturnValue:
    zone = _zone(zone_id)
    if zone.credential is not None:
        db.session.delete(zone.credential)
        db.session.commit()
        audit("credential.forgotten", zone.name)
        flash("Stored token for %s deleted. Renewals for this zone will need an API token." % zone.name)
    return redirect(url_for("admin_ui.credentials"))
