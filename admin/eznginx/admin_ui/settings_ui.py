"""Settings: ACME contact email, staging/production, renewal window."""
from __future__ import annotations

import re
from datetime import timedelta

from flask import flash, redirect, render_template, request, url_for
from flask.typing import ResponseReturnValue
from sqlalchemy import select

from .. import settings, validators as v
from ..audit import audit
from ..extensions import db
from ..models import Certificate
from . import bp
from .updates_ui import card_context

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}$")


@bp.route("/settings", methods=["GET", "POST"])
def settings_page() -> ResponseReturnValue:
    errors = {}
    keys = ("acme_email", "acme_environment", "renewal_window_days", "auth_domain", "auth_cookie_domain",
            "portal_session_hours", "portal_idle_minutes")
    values = {k: settings.get(k) for k in keys}
    if request.method == "POST":
        f = request.form
        email = f.get("acme_email", "").strip()
        env = f.get("acme_environment", "")
        window = f.get("renewal_window_days", "")
        if not EMAIL_RE.match(email):
            errors["acme_email"] = "Enter a valid email address."
        if env not in ("staging", "production"):
            errors["acme_environment"] = "Choose staging or production."
        if not window.isdigit() or not 1 <= int(window) <= 60:
            errors["renewal_window_days"] = "Use a number of days from 1 to 60."
        auth_domain = f.get("auth_domain", "").strip()
        cookie_domain = f.get("auth_cookie_domain", "").strip()
        hours = f.get("portal_session_hours", "").strip() or settings.DEFAULTS["portal_session_hours"]
        idle = f.get("portal_idle_minutes", "").strip() or settings.DEFAULTS["portal_idle_minutes"]
        if auth_domain or cookie_domain:
            try:
                auth_domain = v.normalize_domain(auth_domain, allow_wildcard=False)
            except v.Invalid as exc:
                errors["auth_domain"] = str(exc)
            try:
                cookie_domain = v.normalize_domain(cookie_domain, allow_wildcard=False)
            except v.Invalid as exc:
                errors["auth_cookie_domain"] = str(exc)
            if not errors.get("auth_domain") and not errors.get("auth_cookie_domain") \
                    and not v.in_zone(auth_domain, cookie_domain):
                errors["auth_cookie_domain"] = "The portal domain must be this domain or a subdomain of it."
        if not hours.isdigit() or not 1 <= int(hours) <= 720:
            errors["portal_session_hours"] = "Use 1 to 720 hours."
        if not idle.isdigit() or not 5 <= int(idle) <= 43200:
            errors["portal_idle_minutes"] = "Use 5 to 43200 minutes."
        values = {"acme_email": email, "acme_environment": env, "renewal_window_days": window,
                  "auth_domain": auth_domain, "auth_cookie_domain": cookie_domain,
                  "portal_session_hours": hours, "portal_idle_minutes": idle}
        if not errors:
            old_window = settings.get_int("renewal_window_days")
            for k, val in values.items():
                settings.set_(k, val, commit=False)
            if int(window) != old_window:
                for cert in db.session.scalars(select(Certificate)):
                    if cert.not_after is not None:
                        cert.renewal_due_at = cert.not_after - timedelta(days=int(window))
            db.session.commit()
            from ..certs import renewal

            renewal.refresh_statuses()
            audit("settings.updated", "", values)
            flash("Settings saved.")
            return redirect(url_for("admin_ui.settings_page"))
    return render_template("settings.html", values=values, errors=errors, **card_context())
