"""Proxy host CRUD. Changes are saved to the database only; they reach nginx when the
admin applies a new release (see releases.py)."""
from __future__ import annotations

from typing import Optional

from flask import abort, current_app, flash, redirect, render_template, request, url_for
from flask.typing import ResponseReturnValue
from sqlalchemy import select

from ..audit import audit
from ..extensions import db
from ..models import Certificate, PortalGroup, PortalUser, ProxyHost
from ..nginx import renderer
from ..timeutil import utcnow
from . import bp
from .host_forms import HostForm


def _taken_names(exclude_id=None) -> set:
    names = set()
    for h in db.session.scalars(select(ProxyHost)):
        if h.id != exclude_id:
            names.update(h.names)
    return names


def _with_choices(form: HostForm) -> HostForm:
    form.allowed_users.choices = [(u.id, u.username) for u in
                                  db.session.scalars(select(PortalUser).order_by(PortalUser.username))]
    form.allowed_groups.choices = [(g.id, g.name) for g in
                                   db.session.scalars(select(PortalGroup).order_by(PortalGroup.name))]
    return form


def status_map(hosts) -> dict:
    """host id -> reason it isn't live because of the login portal (or None)."""
    from ..nginx import service

    try:
        blocked = service.preview().result.blocked
    except renderer.RenderError:
        return {}
    return {h.id: reason for h, reason in blocked}


def cert_map(hosts) -> dict:
    """host id -> the usable certificate covering it (or None)."""
    certs = db.session.scalars(select(Certificate)).all()
    now, cdir = utcnow(), current_app.config["EZ_CERTS_DIR"]
    return {h.id: renderer.find_certificate(h.names, certs, cdir, now) for h in hosts}


def _has_certificate(names: list) -> bool:
    certs = db.session.scalars(select(Certificate)).all()
    return renderer.find_certificate(names, certs, current_app.config["EZ_CERTS_DIR"], utcnow()) is not None


def _get(host_id: int) -> ProxyHost:
    host = db.session.get(ProxyHost, host_id)
    if host is None:
        abort(404)
    return host


@bp.get("/hosts")
def hosts() -> ResponseReturnValue:
    rows = db.session.scalars(select(ProxyHost).order_by(ProxyHost.domain)).all()
    return render_template("hosts/list.html", hosts=rows, certs=cert_map(rows), blocked=status_map(rows))


def _save(form: HostForm, host: ProxyHost) -> None:
    c = form.clean
    host.domain = c["domain"]
    host.aliases = c["aliases"]
    for key in ("upstream_type", "upstream_scheme", "upstream_host", "upstream_port", "websockets",
                "max_body_mb", "https_mode", "hsts", "hsts_preload", "enabled", "auth_required"):
        setattr(host, key, c[key])
    host.allowed_users = list(db.session.scalars(select(PortalUser).where(PortalUser.id.in_(c["allowed_users"])))) \
        if c["allowed_users"] else []
    host.allowed_groups = list(db.session.scalars(select(PortalGroup).where(PortalGroup.id.in_(c["allowed_groups"])))) \
        if c["allowed_groups"] else []


def _cert_ready(form: HostForm, host: Optional[ProxyHost] = None) -> bool:
    """Show the HTTPS choice once a certificate covers the host (or HTTPS is already on)."""
    if form.https_mode.data != "off" or (host is not None and host.https_mode != "off"):
        return True
    from .. import validators as v

    try:
        names = [v.normalize_domain(form.domain.data or "")] + v.parse_domain_list(form.aliases.data or "")
    except v.Invalid:
        return False
    return _has_certificate(names)


@bp.route("/hosts/new", methods=["GET", "POST"])
def host_new() -> ResponseReturnValue:
    form = _with_choices(HostForm(taken_names=_taken_names(), has_certificate=_has_certificate))
    if form.validate_on_submit():
        host = ProxyHost()
        _save(form, host)
        db.session.add(host)
        db.session.flush()
        audit("host.created", host.domain, details=form.clean)
        flash("Host %s saved. Apply the changes to update nginx." % host.domain)
        return redirect(url_for("admin_ui.hosts"))
    return render_template("hosts/form.html", form=form, host=None, https_ready=_cert_ready(form))


@bp.route("/hosts/<int:host_id>/edit", methods=["GET", "POST"])
def host_edit(host_id: int) -> ResponseReturnValue:
    host = _get(host_id)
    form = _with_choices(HostForm(obj=host if request.method == "GET" else None, taken_names=_taken_names(host.id),
                                  has_certificate=_has_certificate))
    if request.method == "GET":
        form.aliases.data = "\n".join(host.aliases)
        form.allowed_users.data = [u.id for u in host.allowed_users]
        form.allowed_groups.data = [g.id for g in host.allowed_groups]
    if form.validate_on_submit():
        _save(form, host)
        audit("host.updated", host.domain, details=form.clean)
        flash("Host %s saved. Apply the changes to update nginx." % host.domain)
        return redirect(url_for("admin_ui.hosts"))
    return render_template("hosts/form.html", form=form, host=host, https_ready=_cert_ready(form, host))


@bp.get("/hosts/upstream-fields")
def host_upstream_fields() -> ResponseReturnValue:
    """HTMX: swap the upstream fields when the upstream type changes."""
    form = HostForm(formdata=request.args, meta={"csrf": False})
    return render_template("hosts/_upstream_fields.html", form=form)


@bp.post("/hosts/validate-domain")
def host_validate_domain() -> ResponseReturnValue:
    """HTMX: inline validation of the domain field."""
    exclude = request.args.get("host_id", type=int)
    form = HostForm(taken_names=_taken_names(exclude), meta={"csrf": False})
    from .. import validators as v

    try:
        name = v.normalize_domain(form.domain.data or "")
        if name in form.taken_names:
            form.domain.errors = ["Already used by another host: %s" % name]
    except v.Invalid as exc:
        form.domain.errors = [str(exc)]
    return render_template("hosts/_domain_field.html", form=form, host_id=exclude)


@bp.post("/hosts/<int:host_id>/toggle")
def host_toggle(host_id: int) -> ResponseReturnValue:
    host = _get(host_id)
    host.enabled = not host.enabled
    audit("host.enabled" if host.enabled else "host.disabled", host.domain)
    if request.headers.get("HX-Request"):
        return render_template("hosts/_row.html", h=host, certs=cert_map([host]), blocked=status_map([host])), 200, {
            "HX-Trigger": "ez-changed"}
    return redirect(url_for("admin_ui.hosts"))


@bp.post("/hosts/<int:host_id>/delete")
def host_delete(host_id: int) -> ResponseReturnValue:
    host = _get(host_id)
    domain = host.domain
    db.session.delete(host)
    audit("host.deleted", domain)
    if request.headers.get("HX-Request"):
        return "", 200, {"HX-Trigger": "ez-changed"}
    flash("Host %s deleted. Apply the changes to update nginx." % domain)
    return redirect(url_for("admin_ui.hosts"))
