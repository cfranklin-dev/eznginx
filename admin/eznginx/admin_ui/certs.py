"""Certificates: request, unlock (passphrase or one-time API token), job progress, renew, delete.

Secrets handling in this module:
- passphrases and tokens are read from request.form, used, and never put back into a
  template, a flash message, the audit log or the database in plaintext
- responses containing these forms are no-store (set for all HTML in __init__)
"""
from __future__ import annotations

from datetime import timedelta
from typing import List, Optional

from flask import abort, current_app, flash, g, redirect, render_template, request, url_for
from flask.typing import ResponseReturnValue
from sqlalchemy import select

from .. import settings, validators as v, vault
from ..audit import audit
from ..certs import cloudflare as cf
from ..certs import jobs, storage
from ..extensions import db, limiter
from ..logfilter import redact_while
from ..models import Certificate, CertJob, DnsCredential, DnsZone
from ..nginx import renderer
from ..timeutil import utcnow
from . import bp


# ---- helpers ------------------------------------------------------------------------
def match_zone(domains: List[str]) -> Optional[DnsZone]:
    """The most specific known zone that contains every domain."""
    best = None
    for zone in db.session.scalars(select(DnsZone)):
        if all(v.in_zone(d, zone.name) for d in domains):
            if best is None or len(zone.name) > len(best.name):
                best = zone
    return best


def pepper() -> bytes:
    return current_app.config["EZ_CREDENTIAL_PEPPER"].encode("utf-8")


def _get_cert(cert_id: int) -> Certificate:
    cert = db.session.get(Certificate, cert_id)
    if cert is None:
        abort(404)
    return cert


def _unlock_page(domains: List[str], key_type: str, cert: Optional[Certificate] = None,
                 errors: Optional[dict] = None, open_token: bool = False) -> ResponseReturnValue:
    zone = cert.zone if cert is not None and cert.zone is not None else match_zone(domains)
    cred = zone.credential if zone is not None else None
    return render_template("certs/unlock.html", domains=domains, key_type=key_type, cert=cert, zone=zone,
                           cred=cred, errors=errors or {}, open_token=open_token or cred is None)


def _store_or_replace(zone: DnsZone, token: str, passphrase: str) -> DnsCredential:
    cred = zone.credential
    action = "credential.replaced" if cred is not None else "credential.stored"
    if cred is None:
        cred = DnsCredential(zone_id=zone.id, provider="cloudflare", created_by=g.admin.username)
        db.session.add(cred)
        db.session.flush()
    else:
        cred.created_by, cred.created_at = g.admin.username, utcnow()
    vault.store(cred, token, passphrase, pepper())
    db.session.commit()
    audit(action, zone.name)
    return cred



class AuthFormError(Exception):
    """The passphrase/token form has errors; re-render it with these messages."""

    def __init__(self, errors: dict, open_token: bool = False) -> None:
        super().__init__("form errors")
        self.errors, self.open_token = errors, open_token


def obtain_token(f, zone: Optional[DnsZone], domains: List[str]):
    """Get a usable Cloudflare token from the unlock form. Returns (token, zone, method).

    method "passphrase": decrypt the zone's stored token (failure counters, lockout, audit).
    method "token": validate a pasted token (exactly one zone, the right one) and, if asked,
    store it (store=yes) or replace the stored one (store=replace) under a new passphrase.
    Raises AuthFormError with messages for the form; never echoes secrets.
    """
    method = f.get("method")
    if method == "passphrase":
        if zone is None or zone.credential is None:
            raise AuthFormError({"passphrase": "No token is stored for this zone."})
        cred = zone.credential
        try:
            token = vault.unlock(cred, f.get("passphrase", ""), pepper(), utcnow())
            db.session.commit()
        except vault.LockedOut as exc:
            raise AuthFormError({"passphrase": str(exc)}, open_token=True) from None
        except vault.WrongPassphrase as exc:
            db.session.commit()  # persist the failure counter
            audit("credential.unlock_failed", zone.name)
            raise AuthFormError({"passphrase": str(exc)}) from None
        audit("credential.unlocked", zone.name)
        return token, zone, method
    if method != "token":
        abort(400)
    store = f.get("store")
    if store not in ("yes", "no", "replace"):
        raise AuthFormError({"store": "Choose whether to store this token."}, open_token=True)
    token = f.get("token", "")
    try:
        cfzone = cf.validate_token(token, expected_zone=zone.name if zone else None)
    except (cf.TokenRejected, cf.CloudflareError) as exc:
        raise AuthFormError({"token": str(exc)}, open_token=True) from None
    outside = [d for d in domains if not v.in_zone(d, cfzone.name)]
    if outside:
        raise AuthFormError({"token": "These names are not in %s: %s. Each certificate must stay within "
                             "one zone." % (cfzone.name, ", ".join(outside))}, open_token=True)
    if zone is None:
        zone = db.session.scalar(select(DnsZone).where(DnsZone.name == cfzone.name))
        if zone is None:
            zone = DnsZone(name=cfzone.name, cf_zone_id=cfzone.id)
            db.session.add(zone)
    zone.cf_zone_id = cfzone.id
    db.session.commit()
    if store in ("yes", "replace"):
        try:
            vault.require_strong(f.get("new_passphrase", ""), f.get("new_confirm", ""),
                                 [zone.name, g.admin.username])
        except vault.WeakPassphrase as exc:
            raise AuthFormError({"new_passphrase": str(exc)}, open_token=True) from None
        _store_or_replace(zone, token, f.get("new_passphrase", ""))
    return token, zone, method


# ---- list ---------------------------------------------------------------------------
@bp.get("/certs")
def certs() -> ResponseReturnValue:
    rows = db.session.scalars(select(Certificate).order_by(Certificate.created_at.desc())).all()
    return render_template("certs/list.html", certs=rows, now=utcnow())


# ---- request ------------------------------------------------------------------------
@bp.route("/certs/new", methods=["GET", "POST"])
def cert_new() -> ResponseReturnValue:
    if not settings.get("acme_email"):
        flash("Set the ACME contact email in Settings before requesting certificates.", "warning")
        return redirect(url_for("admin_ui.settings_page"))
    if request.method == "GET":
        return render_template("certs/new.html", domains_text=request.args.get("domains", ""),
                               key_type="ecdsa-p256", errors={})
    text, key_type = request.form.get("domains", ""), request.form.get("key_type", "ecdsa-p256")
    errors = {}
    try:
        domains = v.parse_domain_list(text, max_items=v.MAX_NAMES_PER_CERT, allow_empty=False)
    except v.Invalid as exc:
        errors["domains"] = str(exc)
    try:
        v.key_type(key_type)
    except v.Invalid as exc:
        errors["key_type"] = str(exc)
    if errors:
        return render_template("certs/new.html", domains_text=text, key_type=key_type, errors=errors)
    return _unlock_page(domains, key_type)


@bp.get("/certs/<int:cert_id>/renew")
def cert_renew(cert_id: int) -> ResponseReturnValue:
    cert = _get_cert(cert_id)
    return _unlock_page(cert.domains, cert.key_type, cert=cert)


@bp.post("/certs/issue")
@limiter.limit("20/minute")
def cert_issue() -> ResponseReturnValue:
    f = request.form
    cert_id = f.get("cert_id", type=int)
    cert = _get_cert(cert_id) if cert_id else None
    try:
        domains = cert.domains if cert else v.parse_domain_list(f.get("domains", ""), max_items=v.MAX_NAMES_PER_CERT,
                                                                 allow_empty=False)
        key_type = cert.key_type if cert else v.key_type(f.get("key_type", ""))
    except v.Invalid as exc:
        flash(str(exc), "error")
        return redirect(url_for("admin_ui.cert_new"))
    if not settings.get("acme_email"):
        return redirect(url_for("admin_ui.settings_page"))

    secrets_in_form = [f.get(k, "") for k in ("passphrase", "token", "new_passphrase")]
    with redact_while(*secrets_in_form):
        zone = cert.zone if cert is not None and cert.zone is not None else match_zone(domains)
        try:
            token, zone, method = obtain_token(f, zone, domains)
        except AuthFormError as exc:
            return _unlock_page(domains, key_type, cert, exc.errors, open_token=exc.open_token)

        if cert is None:
            same = [c for c in db.session.scalars(select(Certificate).where(Certificate.zone_id == zone.id))
                    if sorted(c.domains) == sorted(domains)]
            cert = same[0] if same else None
        if cert is None:
            cert = Certificate(zone_id=zone.id, key_type=key_type, status="pending")
            cert.domains = domains
            db.session.add(cert)
            db.session.commit()
        cert.zone_id = zone.id
        db.session.commit()
        try:
            job_id = jobs.start_job(cert, token, "renew" if cert.issued else "issue", method, g.admin.username)
        except jobs.JobBusy as exc:
            flash(str(exc), "error")
            return redirect(url_for("admin_ui.certs"))
    token = ""  # drop the reference in this frame
    return redirect(url_for("admin_ui.cert_job", job_id=job_id))


# ---- jobs ---------------------------------------------------------------------------
@bp.get("/certs/jobs/<int:job_id>")
def cert_job(job_id: int) -> ResponseReturnValue:
    job = db.session.get(CertJob, job_id)
    if job is None:
        abort(404)
    return render_template("certs/job.html", job=job)


@bp.get("/certs/jobs/<int:job_id>/status")
def cert_job_status(job_id: int) -> ResponseReturnValue:
    job = db.session.get(CertJob, job_id)
    if job is None:
        abort(404)
    headers = {"HX-Trigger": "ez-changed"} if job.done else {}
    return render_template("certs/_job_status.html", job=job), 200, headers


# ---- delete -------------------------------------------------------------------------
@bp.post("/certs/<int:cert_id>/delete")
def cert_delete(cert_id: int) -> ResponseReturnValue:
    cert = _get_cert(cert_id)
    cfg = current_app.config
    active = renderer.read_release(cfg["EZ_RELEASES_DIR"], renderer.current_release_id(cfg["EZ_RELEASES_DIR"]))
    marker = "%s/%d/" % (cfg["EZ_CERTS_DIR"].rstrip("/"), cert.id)
    if any(marker in body for body in active.values()):
        flash("This certificate is used by the active nginx release. Remove or change those hosts and apply "
              "first.", "error")
        return redirect(url_for("admin_ui.certs"))
    if any(not j.done for j in cert.jobs):
        flash("A job for this certificate is still running.", "error")
        return redirect(url_for("admin_ui.certs"))
    names = ", ".join(cert.domains)
    db.session.delete(cert)
    db.session.commit()
    storage.delete_certificate(cfg["EZ_CERTS_DIR"], cert_id)
    audit("cert.deleted", names)
    flash("Certificate for %s deleted." % names)
    return redirect(url_for("admin_ui.certs"))


# ---- passphrase strength meter --------------------------------------------------------
@bp.post("/passphrase-strength")
@limiter.limit("120/minute")
def passphrase_strength() -> ResponseReturnValue:
    pw = request.form.get("new_passphrase", "")
    with redact_while(pw):
        result = vault.check_strength(pw, [request.form.get("zone", ""), g.admin.username]) if pw else None
    return render_template("certs/_strength.html", s=result)


def renewal_window() -> timedelta:
    return timedelta(days=settings.get_int("renewal_window_days"))
