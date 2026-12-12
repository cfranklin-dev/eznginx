"""Renewal prompt: shown after login when certificates are due; one unlock per zone.

The scheduler only marks certificates; renewing needs an admin to unlock the zone's
stored token with its passphrase, or to paste a one-time API token.
"""
from __future__ import annotations

from flask import abort, flash, g, redirect, render_template, request, url_for
from flask.typing import ResponseReturnValue

from ..audit import audit
from ..certs import jobs, renewal
from ..extensions import db, limiter
from ..logfilter import redact_while
from ..models import CertJob, DnsZone
from ..timeutil import utcnow
from . import bp
from .certs import AuthFormError, obtain_token


@bp.app_context_processor
def renewal_banner_context():
    if g.get("admin") is None:
        return {}
    due = renewal.due_certificates()
    if not due:
        return {"renewal_banner": None}
    now = utcnow()
    return {"renewal_banner": {"count": len(due), "level": renewal.worst(renewal.urgency(c, now) for c in due)}}


def _page(errors=None, open_zone=None, snooze_error=None, status=200):
    now = utcnow()
    groups = renewal.due_by_zone(now)
    level = renewal.worst(lvl for _z, _c, lvl in groups)
    return render_template("renewals/index.html", groups=groups, worst=level, now=now, errors=errors or {},
                           open_zone=open_zone, confirm_required=renewal.must_confirm_snooze(level),
                           snooze_error=snooze_error), status


@bp.get("/renewals")
def renewals() -> ResponseReturnValue:
    renewal.refresh_statuses()
    return _page()


@bp.post("/renewals/<int:zone_id>")
@limiter.limit("20/minute")
def renewals_unlock(zone_id: int) -> ResponseReturnValue:
    zone = db.session.get(DnsZone, zone_id)
    if zone is None:
        abort(404)
    certs = [c for c in renewal.due_certificates() if c.zone_id == zone.id]
    if not certs:
        flash("Nothing in %s needs renewal any more." % zone.name)
        return redirect(url_for("admin_ui.renewals"))
    domains = sorted({d for c in certs for d in c.domains})
    f = request.form
    with redact_while(*(f.get(k, "") for k in ("passphrase", "token", "new_passphrase"))):
        try:
            token, zone, method = obtain_token(f, zone, domains)
        except AuthFormError as exc:
            return _page({zone.id: exc.errors}, zone.id if exc.open_token else None)
        try:
            job_ids = jobs.start_batch(certs, token, method, g.admin.username, kind="renew")
        except jobs.JobBusy as exc:
            flash(str(exc), "error")
            return redirect(url_for("admin_ui.renewals"))
    token = ""
    return redirect(url_for("admin_ui.cert_jobs_batch", ids=",".join(map(str, job_ids))))


@bp.post("/renewals/snooze")
def renewals_snooze() -> ResponseReturnValue:
    groups = renewal.due_by_zone()
    level = renewal.worst(lvl for _z, _c, lvl in groups)
    if renewal.must_confirm_snooze(level) and not request.form.get("confirm"):
        return _page(snooze_error="Tick the box to confirm, or renew now.")
    audit("renewal.snoozed", "", {"due": sum(len(c) for _z, c, _l in groups), "urgency": level})
    return redirect(url_for("admin_ui.dashboard"))


@bp.get("/certs/jobs/batch")
def cert_jobs_batch() -> ResponseReturnValue:
    try:
        ids = [int(x) for x in request.args.get("ids", "").split(",") if x][:50]
    except ValueError:
        abort(400)
    found = [db.session.get(CertJob, i) for i in ids]
    found = [j for j in found if j is not None]
    if not found:
        abort(404)
    return render_template("certs/batch.html", jobs=found)
