"""Releases: pending-change bar, diff, apply, rollback and history."""
from __future__ import annotations

from flask import abort, current_app, flash, g, redirect, render_template, request, url_for
from flask.typing import ResponseReturnValue
from sqlalchemy import select

from ..agent_client import AgentError
from ..extensions import db
from ..models import Release
from ..nginx import renderer, service
from . import bp


def _is_htmx() -> bool:
    return bool(request.headers.get("HX-Request"))


@bp.get("/releases/pending")
def releases_pending() -> ResponseReturnValue:
    try:
        p = service.preview()
    except renderer.RenderError as exc:
        return render_template("releases/_applybar.html", error=str(exc), p=None)
    return render_template("releases/_applybar.html", p=p, error=None)


@bp.get("/releases/diff")
def releases_diff() -> ResponseReturnValue:
    p = service.preview()
    return render_template("releases/diff.html", p=p)


@bp.post("/releases/apply")
def releases_apply() -> ResponseReturnValue:
    try:
        rel, message = service.apply_changes(g.admin.username, wait=5)
    except service.ApplyBusy:
        rel, message = None, "Another apply is in progress. Try again in a moment."
    except renderer.RenderError as exc:
        rel, message = None, "Could not render the config: %s" % exc
    if _is_htmx():
        return render_template("releases/_apply_result.html", rel=rel, message=message), 200, {
            "HX-Trigger": "ez-applied"}
    flash(message, "error" if rel is not None and rel.result == "failed" else "message")
    return redirect(url_for("admin_ui.releases"))


@bp.post("/releases/rollback")
def releases_rollback() -> ResponseReturnValue:
    try:
        flash(service.rollback(g.admin.username))
    except service.ApplyBusy:
        flash("Another apply is in progress. Try again in a moment.", "error")
    except AgentError as exc:
        flash("Rollback failed: %s" % exc, "error")
    return redirect(url_for("admin_ui.releases"))


@bp.get("/releases")
def releases() -> ResponseReturnValue:
    rows = db.session.scalars(select(Release).order_by(Release.created_at.desc()).limit(50)).all()
    rdir = current_app.config["EZ_RELEASES_DIR"]
    return render_template("releases/list.html", releases=rows,
                           current=renderer.current_release_id(rdir),
                           previous=renderer.previous_release_id(rdir))


@bp.get("/releases/<release_id>")
def release_detail(release_id: str) -> ResponseReturnValue:
    rel = db.session.get(Release, release_id)
    if rel is None:
        abort(404)
    return render_template("releases/detail.html", rel=rel)
