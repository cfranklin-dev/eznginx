"""Admin pages for the per-app login portal: users, groups and active sessions."""
from __future__ import annotations

import re

from flask import abort, flash, redirect, render_template, request, url_for
from flask.typing import ResponseReturnValue
from sqlalchemy import delete, select

from .. import security
from ..audit import audit
from ..extensions import db
from ..models import PortalGroup, PortalSession, PortalUser
from ..timeutil import utcnow
from . import bp

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
GROUP_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def _user(user_id: int) -> PortalUser:
    u = db.session.get(PortalUser, user_id)
    if u is None:
        abort(404)
    return u


def _group(group_id: int) -> PortalGroup:
    grp = db.session.get(PortalGroup, group_id)
    if grp is None:
        abort(404)
    return grp


def _password_error(password: str, username: str) -> str | None:
    if len(password) < security.MIN_PASSWORD_LENGTH:
        return "Use at least %d characters." % security.MIN_PASSWORD_LENGTH
    if len(password) > 1024:
        return "That password is too long."
    if password.lower() == username.lower():
        return "The password must not be the username."
    return None


def _groups_from_form() -> list:
    ids = [int(x) for x in request.form.getlist("groups") if x.isdigit()]
    return list(db.session.scalars(select(PortalGroup).where(PortalGroup.id.in_(ids)))) if ids else []


def revoke_sessions(user: PortalUser) -> int:
    n = db.session.execute(delete(PortalSession).where(PortalSession.user_id == user.id)).rowcount
    db.session.commit()
    return n


# ---- users --------------------------------------------------------------------------
@bp.get("/users")
def portal_users() -> ResponseReturnValue:
    return _users_page()


def _users_page(errors=None, form=None, status=200):
    users = db.session.scalars(select(PortalUser).order_by(PortalUser.username)).all()
    groups = db.session.scalars(select(PortalGroup).order_by(PortalGroup.name)).all()
    return render_template("portal/users.html", users=users, groups=groups, errors=errors or {},
                           form=form or {}, now=utcnow()), status


@bp.post("/users")
def portal_user_create() -> ResponseReturnValue:
    f = request.form
    username = f.get("username", "").strip()
    password = f.get("password", "")
    errors = {}
    if not NAME_RE.match(username):
        errors["username"] = "3–64 letters, digits, dot, dash or underscore."
    elif db.session.scalar(select(PortalUser).where(PortalUser.username == username)):
        errors["username"] = "That username is taken."
    err = _password_error(password, username)
    if err:
        errors["password"] = err
    if errors:
        return _users_page(errors, {"username": username, "totp_required": f.get("totp_required")})
    user = PortalUser(username=username, password_hash=security.hash_password(password),
                      totp_required=bool(f.get("totp_required")))
    user.groups = _groups_from_form()
    db.session.add(user)
    db.session.commit()
    audit("portal_user.created", username, {"groups": [g.name for g in user.groups],
                                            "totp_required": user.totp_required})
    flash("User %s created." % username)
    return redirect(url_for("admin_ui.portal_users"))


@bp.route("/users/<int:user_id>", methods=["GET", "POST"])
def portal_user_edit(user_id: int) -> ResponseReturnValue:
    user = _user(user_id)
    groups = db.session.scalars(select(PortalGroup).order_by(PortalGroup.name)).all()
    errors = {}
    if request.method == "POST":
        f = request.form
        password = f.get("password", "")
        if password:
            err = _password_error(password, user.username)
            if err:
                errors["password"] = err
        if not errors:
            was_disabled = user.disabled
            user.groups = _groups_from_form()
            user.totp_required = bool(f.get("totp_required"))
            user.disabled = bool(f.get("disabled"))
            if password:
                user.password_hash = security.hash_password(password)
            db.session.commit()
            if password or (user.disabled and not was_disabled):
                revoke_sessions(user)
            audit("portal_user.updated", user.username, {
                "groups": [g.name for g in user.groups], "totp_required": user.totp_required,
                "disabled": user.disabled, "password_changed": bool(password)})
            flash("User %s saved." % user.username)
            return redirect(url_for("admin_ui.portal_users"))
    return render_template("portal/user_edit.html", user=user, groups=groups, errors=errors, now=utcnow())


@bp.post("/users/<int:user_id>/reset-totp")
def portal_user_reset_totp(user_id: int) -> ResponseReturnValue:
    user = _user(user_id)
    user.totp_secret_sealed, user.totp_enabled, user.totp_last_step = None, False, 0
    db.session.commit()
    revoke_sessions(user)
    audit("portal_user.totp_reset", user.username)
    flash("Two-factor reset for %s. They set it up again at their next sign-in if it's required." % user.username)
    return redirect(url_for("admin_ui.portal_user_edit", user_id=user.id))


@bp.post("/users/<int:user_id>/unlock")
def portal_user_unlock(user_id: int) -> ResponseReturnValue:
    user = _user(user_id)
    user.locked_until, user.failed_logins = None, 0
    db.session.commit()
    audit("portal_user.unlocked", user.username)
    flash("%s can sign in again." % user.username)
    return redirect(url_for("admin_ui.portal_user_edit", user_id=user.id))


@bp.post("/users/<int:user_id>/revoke")
def portal_user_revoke(user_id: int) -> ResponseReturnValue:
    user = _user(user_id)
    n = revoke_sessions(user)
    audit("portal_user.sessions_revoked", user.username, {"count": n})
    flash("Signed %s out of %d session%s." % (user.username, n, "" if n == 1 else "s"))
    return redirect(request.referrer if request.referrer and "/sessions" in request.referrer
                    else url_for("admin_ui.portal_user_edit", user_id=user.id))


@bp.post("/users/<int:user_id>/delete")
def portal_user_delete(user_id: int) -> ResponseReturnValue:
    user = _user(user_id)
    name = user.username
    db.session.delete(user)
    db.session.commit()
    audit("portal_user.deleted", name)
    flash("User %s deleted." % name)
    return redirect(url_for("admin_ui.portal_users"))


# ---- groups -------------------------------------------------------------------------
@bp.get("/groups")
def portal_groups() -> ResponseReturnValue:
    return _groups_page()


def _groups_page(errors=None, status=200):
    groups = db.session.scalars(select(PortalGroup).order_by(PortalGroup.name)).all()
    return render_template("portal/groups.html", groups=groups, errors=errors or {}), status


@bp.post("/groups")
def portal_group_create() -> ResponseReturnValue:
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()[:255]
    if not GROUP_RE.match(name):
        return _groups_page({"name": "1–64 letters, digits, dot, dash or underscore."})
    if db.session.scalar(select(PortalGroup).where(PortalGroup.name == name)):
        return _groups_page({"name": "That group already exists."})
    db.session.add(PortalGroup(name=name, description=description))
    db.session.commit()
    audit("portal_group.created", name)
    flash("Group %s created." % name)
    return redirect(url_for("admin_ui.portal_groups"))


@bp.route("/groups/<int:group_id>", methods=["GET", "POST"])
def portal_group_edit(group_id: int) -> ResponseReturnValue:
    grp = _group(group_id)
    users = db.session.scalars(select(PortalUser).order_by(PortalUser.username)).all()
    if request.method == "POST":
        ids = [int(x) for x in request.form.getlist("members") if x.isdigit()]
        grp.users = [u for u in users if u.id in ids]
        grp.description = request.form.get("description", "").strip()[:255]
        db.session.commit()
        audit("portal_group.updated", grp.name, {"members": [u.username for u in grp.users]})
        flash("Group %s saved." % grp.name)
        return redirect(url_for("admin_ui.portal_groups"))
    return render_template("portal/group_edit.html", group=grp, users=users)


@bp.post("/groups/<int:group_id>/delete")
def portal_group_delete(group_id: int) -> ResponseReturnValue:
    grp = _group(group_id)
    name = grp.name
    db.session.delete(grp)
    db.session.commit()
    audit("portal_group.deleted", name)
    flash("Group %s deleted." % name)
    return redirect(url_for("admin_ui.portal_groups"))


# ---- sessions -----------------------------------------------------------------------
@bp.get("/sessions")
def portal_sessions() -> ResponseReturnValue:
    rows = db.session.scalars(select(PortalSession).where(PortalSession.expires_at > utcnow())
                              .order_by(PortalSession.last_seen_at.desc())).all()
    return render_template("portal/sessions.html", sessions=rows)


@bp.post("/sessions/<int:session_id>/revoke")
def portal_session_revoke(session_id: int) -> ResponseReturnValue:
    sess = db.session.get(PortalSession, session_id)
    if sess is not None:
        name = sess.user.username
        db.session.delete(sess)
        db.session.commit()
        audit("portal_session.revoked", name)
        flash("Session for %s ended." % name)
    return redirect(url_for("admin_ui.portal_sessions"))
