"""Operations pages: audit log, nginx access log viewer, backup, admin accounts, own password."""
from __future__ import annotations

import os
import tempfile

from flask import (abort, after_this_request, current_app, flash, g, redirect, render_template, request,
                   send_file, url_for)
from flask.typing import ResponseReturnValue
from sqlalchemy import delete, func, select

from .. import backup, security
from ..audit import audit
from ..extensions import db, limiter
from ..models import AdminSession, AdminUser, AuditLog
from . import bp
from .forms import USERNAME_RE

PAGE_SIZE = 50
LOG_TAIL_BYTES = 512 * 1024
MAX_LOG_LINES = 1000


# ---- audit log ------------------------------------------------------------------------
@bp.get("/audit")
def audit_log() -> ResponseReturnValue:
    page = max(request.args.get("page", 1, type=int), 1)
    action = request.args.get("action", "").strip()[:64]
    q = select(AuditLog)
    count_q = select(func.count()).select_from(AuditLog)
    if action:
        q = q.where(AuditLog.action.startswith(action))
        count_q = count_q.where(AuditLog.action.startswith(action))
    total = db.session.scalar(count_q) or 0
    rows = db.session.scalars(q.order_by(AuditLog.id.desc()).offset((page - 1) * PAGE_SIZE).limit(PAGE_SIZE)).all()
    prefixes = sorted({a.split(".")[0] for a in db.session.scalars(select(AuditLog.action).distinct())})
    return render_template("ops/audit.html", rows=rows, page=page, action=action, prefixes=prefixes,
                           has_next=page * PAGE_SIZE < total, total=total)


# ---- nginx access log ------------------------------------------------------------------
def tail_lines(path: str, n: int, needle: str = "") -> list:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(size - LOG_TAIL_BYTES, 0))
            data = fh.read().decode("utf-8", "replace")
    except OSError:
        return []
    lines = data.splitlines()
    if size > LOG_TAIL_BYTES and lines:
        lines = lines[1:]  # first line is probably partial
    if needle:
        low = needle.lower()
        lines = [ln for ln in lines if low in ln.lower()]
    return lines[-n:]


def _log_args():
    n = min(max(request.args.get("lines", 200, type=int), 10), MAX_LOG_LINES)
    return n, request.args.get("q", "").strip()[:200], bool(request.args.get("live"))


@bp.get("/logs")
def logs() -> ResponseReturnValue:
    n, q, live = _log_args()
    path = os.path.join(current_app.config["EZ_NGINX_LOG_DIR"], "access.log")
    return render_template("ops/logs.html", lines=tail_lines(path, n, q), n=n, q=q, live=live,
                           exists=os.path.exists(path))


@bp.get("/logs/tail")
def logs_tail() -> ResponseReturnValue:
    n, q, live = _log_args()
    path = os.path.join(current_app.config["EZ_NGINX_LOG_DIR"], "access.log")
    return render_template("ops/_log_lines.html", lines=tail_lines(path, n, q), n=n, q=q, live=live,
                           exists=os.path.exists(path))


# ---- backup ---------------------------------------------------------------------------
@bp.route("/backup", methods=["GET", "POST"])
@limiter.limit("10/minute", methods=["POST"])
def backup_page() -> ResponseReturnValue:
    error = None
    if request.method == "POST":
        if not security.verify_password(g.admin.password_hash, request.form.get("password", "")):
            error = "That password is not correct."
            audit("backup.denied", "")
        else:
            fd, path = tempfile.mkstemp(prefix="eznginx-backup-", suffix=".tar.gz")
            os.close(fd)
            backup.create(current_app, path)
            audit("backup.downloaded", "")

            @after_this_request
            def _cleanup(resp):
                try:
                    os.remove(path)
                except OSError:
                    pass
                return resp

            from ..timeutil import utcnow

            name = "eznginx-backup-%s.tar.gz" % utcnow().strftime("%Y%m%d-%H%M%S")
            return send_file(path, mimetype="application/gzip", as_attachment=True, download_name=name,
                             max_age=0)
    return render_template("ops/backup.html", error=error)


# ---- admins ---------------------------------------------------------------------------
def _admin(admin_id: int) -> AdminUser:
    a = db.session.get(AdminUser, admin_id)
    if a is None:
        abort(404)
    return a


@bp.get("/admins")
def admins() -> ResponseReturnValue:
    return _admins_page()


def _admins_page(errors=None, form=None):
    rows = db.session.scalars(select(AdminUser).order_by(AdminUser.username)).all()
    return render_template("ops/admins.html", admins=rows, errors=errors or {}, form=form or {})


@bp.post("/admins")
def admin_create() -> ResponseReturnValue:
    import re

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    errors = {}
    if not re.match(USERNAME_RE, username):
        errors["username"] = "3–64 letters, digits, dot, dash or underscore."
    elif db.session.scalar(select(AdminUser).where(AdminUser.username == username)):
        errors["username"] = "That username is taken."
    if len(password) < security.MIN_PASSWORD_LENGTH or password.lower() == username.lower():
        errors["password"] = "Use at least %d characters, not the username." % security.MIN_PASSWORD_LENGTH
    if errors:
        return _admins_page(errors, {"username": username})
    db.session.add(AdminUser(username=username, password_hash=security.hash_password(password)))
    db.session.commit()
    audit("admin.created", username)
    flash("Admin %s added. They set up two-factor at their first login." % username)
    return redirect(url_for("admin_ui.admins"))


@bp.post("/admins/<int:admin_id>/reset-totp")
def admin_reset_totp(admin_id: int) -> ResponseReturnValue:
    a = _admin(admin_id)
    if a.id == g.admin.id:
        flash("You can't reset your own two-factor here.", "error")
        return redirect(url_for("admin_ui.admins"))
    a.totp_secret_sealed, a.totp_enabled, a.totp_last_step = None, False, 0
    db.session.execute(delete(AdminSession).where(AdminSession.admin_id == a.id))
    db.session.commit()
    audit("admin.totp_reset", a.username)
    flash("Two-factor reset for %s. They set it up again at their next login." % a.username)
    return redirect(url_for("admin_ui.admins"))


@bp.post("/admins/<int:admin_id>/delete")
def admin_delete(admin_id: int) -> ResponseReturnValue:
    a = _admin(admin_id)
    if a.id == g.admin.id:
        flash("You can't delete your own account.", "error")
        return redirect(url_for("admin_ui.admins"))
    name = a.username
    db.session.delete(a)
    db.session.commit()
    audit("admin.deleted", name)
    flash("Admin %s deleted." % name)
    return redirect(url_for("admin_ui.admins"))


@bp.route("/account", methods=["GET", "POST"])
@limiter.limit("10/minute", methods=["POST"])
def account() -> ResponseReturnValue:
    errors = {}
    if request.method == "POST":
        f = request.form
        new = f.get("new_password", "")
        if not security.verify_password(g.admin.password_hash, f.get("current_password", "")):
            errors["current_password"] = "That password is not correct."
        elif len(new) < security.MIN_PASSWORD_LENGTH or new.lower() == g.admin.username.lower():
            errors["new_password"] = "Use at least %d characters, not the username." % security.MIN_PASSWORD_LENGTH
        elif new != f.get("confirm", ""):
            errors["confirm"] = "The passwords don't match."
        else:
            g.admin.password_hash = security.hash_password(new)
            db.session.execute(delete(AdminSession).where(AdminSession.admin_id == g.admin.id,
                                                          AdminSession.id != g.admin_session.id))
            db.session.commit()
            audit("admin.password_changed", g.admin.username)
            flash("Password changed. Your other sessions were signed out.")
            return redirect(url_for("admin_ui.account"))
    sessions = db.session.scalars(select(AdminSession).where(AdminSession.admin_id == g.admin.id)
                                  .order_by(AdminSession.last_seen_at.desc())).all()
    return render_template("ops/account.html", errors=errors, sessions=sessions)
