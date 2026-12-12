"""Admin authentication: first-run setup, password + TOTP login, server-side sessions.

Flow:
  no admin yet  -> /setup (one-time token printed in the container logs)
                -> /totp/enroll (TOTP is mandatory) -> dashboard
  later logins  -> /login (password) -> /login/totp -> dashboard

The admin session is a random token in the `ez_admin` cookie; only its SHA-256 is
stored (AdminSession). The Flask cookie session (`ez_flow`) holds only CSRF state and
the pending-login step.
"""
from __future__ import annotations

import base64
import io
import time
from datetime import timedelta
from typing import Optional

import segno
from flask import (current_app, flash, g, redirect, render_template, request,
                   session, url_for)
from flask.typing import ResponseReturnValue
from sqlalchemy import func, select

from .. import secretbox, security, settings
from ..audit import audit
from ..extensions import db, limiter
from ..models import AdminSession, AdminUser
from ..timeutil import utcnow
from . import bp
from .forms import LoginForm, SetupForm, TotpForm

COOKIE = "ez_admin"
PENDING_MAX_AGE = 300  # seconds to finish the TOTP step
MAX_FAILED_LOGINS = 5
LOCKOUT = timedelta(minutes=15)
PUBLIC_ENDPOINTS = {
    "admin_ui.setup", "admin_ui.login", "admin_ui.login_totp", "admin_ui.totp_enroll",
    "admin_ui.healthz",
    "admin_ui.updater_poll", "admin_ui.updater_report",  # the host updater's token, checked in updates_ui.py
}
SETUP_TOKEN_KEY = "setup_token_hash"


# ---- helpers ------------------------------------------------------------------
def admin_exists() -> bool:
    return (db.session.scalar(select(func.count()).select_from(AdminUser)) or 0) > 0


def totp_secret(admin: AdminUser) -> str:
    return secretbox.open_("totp", str(admin.id), admin.totp_secret_sealed).decode("ascii")


def _set_pending(admin: AdminUser, stage: str) -> None:
    session.clear()
    session["pending"] = {"admin_id": admin.id, "stage": stage, "at": int(time.time())}


def _get_pending(stage: str) -> Optional[AdminUser]:
    p = session.get("pending")
    if not p or p.get("stage") != stage or time.time() - p.get("at", 0) > PENDING_MAX_AGE:
        return None
    return db.session.get(AdminUser, p["admin_id"])


def _start_session(admin: AdminUser) -> ResponseReturnValue:
    token = security.new_token()
    now = utcnow()
    db.session.add(AdminSession(
        token_hash=security.token_hash(token), admin_id=admin.id, created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=current_app.config["EZ_ADMIN_SESSION_MAX_HOURS"]),
        ip=(request.remote_addr or "")[:64], user_agent=(request.user_agent.string or "")[:255],
    ))
    admin.last_login_at = now
    admin.failed_logins = 0
    admin.locked_until = None
    db.session.commit()
    audit("admin.login", admin.username, actor=admin.username)
    session.clear()  # new CSRF token for the authenticated session
    from ..certs import renewal

    renewal.refresh_statuses()
    target = url_for("admin_ui.renewals") if renewal.due_certificates() else url_for("admin_ui.dashboard")
    resp = redirect(target)
    resp.set_cookie(COOKIE, token, httponly=True, samesite="Strict", secure=request.is_secure,
                    max_age=current_app.config["EZ_ADMIN_SESSION_MAX_HOURS"] * 3600)
    return resp


def _load_session() -> Optional[AdminSession]:
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    sess = db.session.scalar(select(AdminSession).where(AdminSession.token_hash == security.token_hash(token)))
    if sess is None:
        return None
    now = utcnow()
    idle = timedelta(minutes=current_app.config["EZ_ADMIN_SESSION_IDLE_MINUTES"])
    if now >= sess.expires_at or now - sess.last_seen_at > idle or not sess.admin.totp_enabled:
        db.session.delete(sess)
        db.session.commit()
        return None
    if (now - sess.last_seen_at).total_seconds() > 60:  # limit writes
        sess.last_seen_at = now
        db.session.commit()
    return sess


def _deny() -> ResponseReturnValue:
    target = url_for("admin_ui.login") if admin_exists() else url_for("admin_ui.setup")
    if request.headers.get("HX-Request"):
        return "", 401, {"HX-Redirect": target}
    return redirect(target)


@bp.before_app_request
def _require_admin() -> Optional[ResponseReturnValue]:
    g.admin = None
    if request.endpoint in PUBLIC_ENDPOINTS or request.endpoint == "static" or request.endpoint is None:
        return None
    sess = _load_session()
    if sess is None:
        return _deny()
    g.admin = sess.admin
    g.admin_session = sess
    return None


# ---- first run ----------------------------------------------------------------
@bp.route("/setup", methods=["GET", "POST"])
@limiter.limit("10/minute", methods=["POST"])
def setup() -> ResponseReturnValue:
    if admin_exists():
        return redirect(url_for("admin_ui.login"))
    form = SetupForm()
    if form.validate_on_submit():
        expected = settings.get(SETUP_TOKEN_KEY)
        given = security.token_hash(form.setup_token.data.strip())
        if not expected or not security.tokens_equal(expected, given):
            audit("admin.setup_failed", form.username.data or "", actor="anonymous")
            form.setup_token.errors.append("That setup token is not valid. Check the admin container logs.")
        else:
            admin = AdminUser(username=form.username.data.strip(),
                              password_hash=security.hash_password(form.password.data))
            db.session.add(admin)
            settings.delete(SETUP_TOKEN_KEY, commit=False)
            db.session.commit()
            audit("admin.created", admin.username, actor=admin.username)
            _set_pending(admin, "enroll")
            return redirect(url_for("admin_ui.totp_enroll"))
    return render_template("auth/setup.html", form=form)


# ---- login --------------------------------------------------------------------
@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10/minute", methods=["POST"])
def login() -> ResponseReturnValue:
    if not admin_exists():
        return redirect(url_for("admin_ui.setup"))
    form = LoginForm()
    error = None
    if form.validate_on_submit():
        username = form.username.data.strip()
        admin = db.session.scalar(select(AdminUser).where(AdminUser.username == username))
        now = utcnow()
        if admin is not None and admin.locked_until and admin.locked_until > now:
            security.verify_password(None, form.password.data)  # same timing
            error = "Invalid username or password."
            audit("admin.login_locked", username, actor="anonymous")
        elif not security.verify_password(admin.password_hash if admin else None, form.password.data):
            error = "Invalid username or password."
            if admin is not None:
                admin.failed_logins += 1
                if admin.failed_logins >= MAX_FAILED_LOGINS:
                    admin.locked_until = now + LOCKOUT
                    admin.failed_logins = 0
                db.session.commit()
            audit("admin.login_failed", username, actor="anonymous")
        else:
            assert admin is not None
            if security.needs_rehash(admin.password_hash):
                admin.password_hash = security.hash_password(form.password.data)
                db.session.commit()
            if admin.totp_enabled:
                _set_pending(admin, "totp")
                return redirect(url_for("admin_ui.login_totp"))
            _set_pending(admin, "enroll")
            return redirect(url_for("admin_ui.totp_enroll"))
    return render_template("auth/login.html", form=form, error=error)


@bp.route("/login/totp", methods=["GET", "POST"])
@limiter.limit("10/minute", methods=["POST"])
def login_totp() -> ResponseReturnValue:
    admin = _get_pending("totp")
    if admin is None:
        return redirect(url_for("admin_ui.login"))
    form = TotpForm()
    error = None
    if form.validate_on_submit():
        ok, step = security.verify_totp(totp_secret(admin), form.code.data, admin.totp_last_step)
        if ok:
            admin.totp_last_step = step
            return _start_session(admin)
        admin.failed_logins += 1
        if admin.failed_logins >= MAX_FAILED_LOGINS:
            admin.locked_until = utcnow() + LOCKOUT
            admin.failed_logins = 0
            db.session.commit()
            session.clear()
            audit("admin.totp_failed", admin.username, actor="anonymous")
            return redirect(url_for("admin_ui.login"))
        db.session.commit()
        audit("admin.totp_failed", admin.username, actor="anonymous")
        error = "That code is not valid."
    return render_template("auth/login_totp.html", form=form, error=error)


@bp.route("/totp/enroll", methods=["GET", "POST"])
@limiter.limit("10/minute", methods=["POST"])
def totp_enroll() -> ResponseReturnValue:
    admin = _get_pending("enroll")
    if admin is None:
        return redirect(url_for("admin_ui.login"))
    if not admin.totp_secret_sealed:
        admin.totp_secret_sealed = secretbox.seal("totp", str(admin.id), security.new_totp_secret().encode())
        db.session.commit()
    secret = totp_secret(admin)
    form = TotpForm()
    error = None
    if form.validate_on_submit():
        ok, step = security.verify_totp(secret, form.code.data, admin.totp_last_step)
        if ok:
            admin.totp_enabled = True
            admin.totp_last_step = step
            db.session.commit()
            audit("admin.totp_enrolled", admin.username, actor=admin.username)
            return _start_session(admin)
        error = "That code is not valid. Check your authenticator app's clock and try again."
    uri = security.totp_uri(secret, admin.username)
    buf = io.BytesIO()
    segno.make(uri, error="m").save(buf, kind="svg", scale=5, border=2, light="white")
    qr = "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    return render_template("auth/totp_enroll.html", form=form, error=error, qr=qr,
                           secret=secret, username=admin.username)


@bp.post("/logout")
def logout() -> ResponseReturnValue:
    sess = g.get("admin_session")
    if sess is not None:
        audit("admin.logout", sess.admin.username, commit=False)
        db.session.delete(sess)
        db.session.commit()
    session.clear()
    resp = redirect(url_for("admin_ui.login"))
    resp.delete_cookie(COOKIE, samesite="Strict")
    flash("You have been logged out.")
    return resp
