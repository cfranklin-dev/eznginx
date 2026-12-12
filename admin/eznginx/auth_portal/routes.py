"""Auth portal (port 9000, reachable only through nginx).

/verify   nginx auth_request target: 200 + X-Auth-User, 401 (sign in), 403 (not allowed)
/login    password (+ TOTP) sign-in, then redirect to the validated `rd` URL
/logout   end the session everywhere on the parent domain
/         who am I + apps I can open

Sessions: random token in the `ez_portal` cookie on the parent domain (Secure, HttpOnly,
SameSite=Lax); only its SHA-256 is stored (PortalSession). Fail closed on any error.
"""
from __future__ import annotations

import base64
import io
import threading
import time
from datetime import timedelta
from typing import Dict, Optional, Tuple
from urllib.parse import unquote, urlsplit

import segno
from flask import (current_app, flash, make_response, redirect, render_template, request, session, url_for)
from flask.typing import ResponseReturnValue
from sqlalchemy import select

from .. import secretbox, security, settings, validators as v
from ..admin_ui.forms import LoginForm, TotpForm
from ..audit import audit
from ..extensions import db, portal_limiter
from ..models import PortalSession, PortalUser, ProxyHost
from ..timeutil import utcnow
from . import bp

COOKIE = "ez_portal"
PENDING_MAX_AGE = 300
MAX_FAILED_LOGINS = 5
LOCKOUT = timedelta(minutes=15)
CACHE_TTL = 5.0

_cache: Dict[Tuple[str, str], Tuple[float, int, Dict[str, str]]] = {}
_cache_lock = threading.Lock()


def clear_cache() -> None:
    with _cache_lock:
        _cache.clear()


# ---- host matching and redirects ----------------------------------------------------
def _match(names, host: str) -> bool:
    if host in names:
        return True
    parent = host.split(".", 1)[1] if "." in host else ""
    return bool(parent) and ("*." + parent) in names


def find_host(host: str, protected_only: bool) -> Optional[ProxyHost]:
    q = select(ProxyHost).where(ProxyHost.enabled.is_(True))
    if protected_only:
        q = q.where(ProxyHost.auth_required.is_(True))
    for h in db.session.scalars(q):
        if _match(h.names, host):
            return h
    return None


def safe_redirect(rd: Optional[str]) -> Optional[str]:
    """Return a normalised https URL on a known host, or None."""
    if not rd or len(rd) > 4096 or any(c in rd for c in "\\ \t\r\n") or any(ord(c) < 32 for c in rd):
        return None
    try:
        u = urlsplit(rd)
        port = u.port
    except ValueError:
        return None
    if u.scheme != "https" or u.username is not None or u.password is not None or not u.hostname:
        return None
    if port not in (None, 443):
        return None
    host = u.hostname
    try:
        if v.normalize_domain(host, allow_wildcard=False) != host:
            return None
    except v.Invalid:
        return None
    if host != settings.get("auth_domain") and find_host(host, protected_only=False) is None:
        return None
    path = u.path if u.path.startswith("/") else "/" + u.path
    return "https://%s%s%s" % (host, path, ("?" + u.query) if u.query else "")


def raw_rd() -> Optional[str]:
    """`rd` from the query string. nginx sends it unencoded, so take everything after rd=."""
    qs = request.query_string.decode("latin-1")
    for prefix in ("rd=", "&rd="):
        idx = qs.find(prefix)
        if idx == 0 or (idx > 0 and prefix.startswith("&")):
            raw = qs[idx + len(prefix):]
            return unquote(raw) if raw.lower().startswith("https%3a") else raw
    return None


# ---- sessions -----------------------------------------------------------------------
def _cookie_domain() -> Optional[str]:
    return settings.get("auth_cookie_domain") or None


def load_session(token: Optional[str]) -> Optional[PortalSession]:
    if not token:
        return None
    sess = db.session.scalar(select(PortalSession).where(PortalSession.token_hash == security.token_hash(token)))
    if sess is None:
        return None
    now = utcnow()
    idle = timedelta(minutes=settings.get_int("portal_idle_minutes"))
    user = sess.user
    if (now >= sess.expires_at or now - sess.last_seen_at > idle or user.disabled
            or (user.totp_required and not user.totp_enabled)):
        db.session.delete(sess)
        db.session.commit()
        return None
    if (now - sess.last_seen_at).total_seconds() > 60:
        sess.last_seen_at = now
        db.session.commit()
    return sess


def allowed(user: PortalUser, host: ProxyHost) -> bool:
    if not host.allowed_users and not host.allowed_groups:
        return True
    if any(u.id == user.id for u in host.allowed_users):
        return True
    group_ids = {g.id for g in user.groups}
    return any(g.id in group_ids for g in host.allowed_groups)


# ---- /verify ------------------------------------------------------------------------
@bp.get("/verify")
@portal_limiter.exempt
def verify() -> ResponseReturnValue:
    host = (request.headers.get("X-Original-Host") or "").split(":")[0].strip().lower().rstrip(".")
    token = request.cookies.get(COOKIE)
    if not host:
        return "", 403
    if not token:
        return "", 401
    key = (security.token_hash(token), host)
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and hit[0] > now:
            return "", hit[1], hit[2]
    try:
        h = find_host(host, protected_only=True)
        if h is None:
            status, headers = 403, {}
        else:
            sess = load_session(token)
            if sess is None:
                status, headers = 401, {}
            elif not allowed(sess.user, h):
                status, headers = 403, {}
            else:
                status = 200
                headers = {"X-Auth-User": sess.user.username,
                           "X-Auth-Groups": ",".join(g.name for g in sess.user.groups)}
    except Exception:
        current_app.logger.exception("verify failed")
        return "", 500
    if status != 401:
        with _cache_lock:
            if len(_cache) > 10000:
                _cache.clear()
            _cache[key] = (now + CACHE_TTL, status, headers)
    return "", status, headers


# ---- login --------------------------------------------------------------------------
def _username_key() -> str:
    return "user:" + (request.form.get("username") or "").strip().lower()[:64]


def _set_pending(user: PortalUser, stage: str, rd: Optional[str]) -> None:
    session.clear()
    session["pending"] = {"user_id": user.id, "stage": stage, "at": int(time.time()), "rd": rd}


def _get_pending(stage: str) -> Tuple[Optional[PortalUser], Optional[str]]:
    p = session.get("pending")
    if not p or p.get("stage") != stage or time.time() - p.get("at", 0) > PENDING_MAX_AGE:
        return None, None
    return db.session.get(PortalUser, p["user_id"]), p.get("rd")


def _start_session(user: PortalUser, rd: Optional[str]) -> ResponseReturnValue:
    token = security.new_token()
    now = utcnow()
    hours = settings.get_int("portal_session_hours")
    db.session.add(PortalSession(
        token_hash=security.token_hash(token), user_id=user.id, created_at=now, last_seen_at=now,
        expires_at=now + timedelta(hours=hours), ip=(request.remote_addr or "")[:64],
        user_agent=(request.user_agent.string or "")[:255]))
    user.last_login_at, user.failed_logins, user.locked_until = now, 0, None
    db.session.commit()
    audit("portal.login", user.username, actor=user.username)
    session.clear()
    target = safe_redirect(rd)
    if target:
        # Not a redirect: Chromium applies the CSP's form-action 'self' to redirects after a form
        # POST, so it would block the one to the app. This page moves on by itself.
        resp = make_response(render_template("authp/continue.html", target=target))
    else:
        resp = redirect(url_for("auth_portal.index"))
    resp.set_cookie(COOKIE, token, max_age=hours * 3600, domain=_cookie_domain(), secure=True,
                    httponly=True, samesite="Lax")
    return resp


def _fail_login(user: Optional[PortalUser], username: str) -> None:
    if user is not None:
        user.failed_logins += 1
        if user.failed_logins >= MAX_FAILED_LOGINS:
            user.locked_until = utcnow() + LOCKOUT
            user.failed_logins = 0
        db.session.commit()
    audit("portal.login_failed", username, actor="anonymous")


@bp.route("/login", methods=["GET", "POST"])
@portal_limiter.limit("10/minute", methods=["POST"])
@portal_limiter.limit("10/minute", methods=["POST"], key_func=_username_key)
def login() -> ResponseReturnValue:
    rd = safe_redirect(request.form.get("rd") if request.method == "POST" else raw_rd())
    if request.method == "GET" and load_session(request.cookies.get(COOKIE)) is not None:
        return redirect(rd or url_for("auth_portal.index"))
    form = LoginForm()
    error = None
    if form.validate_on_submit():
        username = form.username.data.strip()
        user = db.session.scalar(select(PortalUser).where(PortalUser.username == username))
        now = utcnow()
        if user is not None and user.locked_until and user.locked_until > now:
            security.verify_password(None, form.password.data)
            error = "Invalid username or password."
            audit("portal.login_locked", username, actor="anonymous")
        elif not security.verify_password(user.password_hash if user else None, form.password.data) \
                or user is None or user.disabled:
            error = "Invalid username or password."
            _fail_login(user, username)
        else:
            if security.needs_rehash(user.password_hash):
                user.password_hash = security.hash_password(form.password.data)
                db.session.commit()
            if user.totp_enabled:
                _set_pending(user, "totp", rd)
                return redirect(url_for("auth_portal.login_totp"))
            if user.totp_required:
                _set_pending(user, "enroll", rd)
                return redirect(url_for("auth_portal.totp_enroll"))
            return _start_session(user, rd)
    return render_template("authp/login.html", form=form, error=error, rd=rd,
                           logged_out=request.args.get("logged_out") == "1")


def _totp_secret(user: PortalUser) -> str:
    return secretbox.open_("portal-totp", str(user.id), user.totp_secret_sealed).decode("ascii")


@bp.route("/login/totp", methods=["GET", "POST"])
@portal_limiter.limit("10/minute", methods=["POST"])
def login_totp() -> ResponseReturnValue:
    user, rd = _get_pending("totp")
    if user is None:
        return redirect(url_for("auth_portal.login"))
    form = TotpForm()
    error = None
    if form.validate_on_submit():
        ok, step = security.verify_totp(_totp_secret(user), form.code.data, user.totp_last_step)
        if ok and not user.disabled:
            user.totp_last_step = step
            return _start_session(user, rd)
        _fail_login(user, user.username)
        if user.locked_until:
            session.clear()
            return redirect(url_for("auth_portal.login"))
        error = "That code is not valid."
    return render_template("authp/login_totp.html", form=form, error=error)


@bp.route("/totp/enroll", methods=["GET", "POST"])
@portal_limiter.limit("10/minute", methods=["POST"])
def totp_enroll() -> ResponseReturnValue:
    user, rd = _get_pending("enroll")
    if user is None:
        return redirect(url_for("auth_portal.login"))
    if not user.totp_secret_sealed:
        user.totp_secret_sealed = secretbox.seal("portal-totp", str(user.id), security.new_totp_secret().encode())
        db.session.commit()
    secret = _totp_secret(user)
    form = TotpForm()
    error = None
    if form.validate_on_submit():
        ok, step = security.verify_totp(secret, form.code.data, user.totp_last_step)
        if ok:
            user.totp_enabled, user.totp_last_step = True, step
            db.session.commit()
            audit("portal.totp_enrolled", user.username, actor=user.username)
            return _start_session(user, rd)
        error = "That code is not valid. Check your authenticator app's clock and try again."
    buf = io.BytesIO()
    segno.make(security.totp_uri(secret, user.username, issuer="eznginx portal"), error="m").save(
        buf, kind="svg", scale=5, border=2, light="white")
    qr = "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    return render_template("authp/totp_enroll.html", form=form, error=error, qr=qr, secret=secret,
                           username=user.username)


# ---- logout and home ----------------------------------------------------------------
@bp.route("/logout", methods=["GET", "POST"])
def logout() -> ResponseReturnValue:
    if request.method == "GET":
        return render_template("authp/logout.html")
    token = request.cookies.get(COOKIE)
    if token:
        sess = db.session.scalar(select(PortalSession).where(PortalSession.token_hash == security.token_hash(token)))
        if sess is not None:
            audit("portal.logout", sess.user.username, actor=sess.user.username, commit=False)
            db.session.delete(sess)
            db.session.commit()
    clear_cache()
    session.clear()
    resp = redirect(url_for("auth_portal.login", logged_out=1))
    resp.delete_cookie(COOKIE, domain=_cookie_domain(), secure=True, httponly=True, samesite="Lax")
    return resp


@bp.get("/")
def index() -> ResponseReturnValue:
    sess = load_session(request.cookies.get(COOKIE))
    if sess is None:
        return redirect(url_for("auth_portal.login"))
    hosts = [h for h in db.session.scalars(select(ProxyHost).where(ProxyHost.enabled.is_(True),
                                                                  ProxyHost.auth_required.is_(True))
                                          .order_by(ProxyHost.domain))
             if allowed(sess.user, h) and not h.domain.startswith("*.")]
    return render_template("authp/index.html", user=sess.user, hosts=hosts)


@bp.get("/healthz")
@portal_limiter.exempt
def healthz():
    return "ok\n", 200, {"Content-Type": "text/plain"}
