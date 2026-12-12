"""Settings -> Updates: check for and confirm an update; the host updater's two endpoints."""
from __future__ import annotations

from typing import Optional

from flask import abort, current_app, g, jsonify, render_template, request
from flask.typing import ResponseReturnValue

from .. import __version__, security, updates
from ..audit import audit
from ..extensions import csrf, limiter
from . import bp


def card_context(message: Optional[str] = None) -> dict:
    return {"u": updates.load(), "version": __version__, "message": message,
            "configured": bool(current_app.config["EZ_UPDATER_TOKEN"]), "running": updates.running()}


def _card(message: Optional[str] = None) -> ResponseReturnValue:
    return render_template("updates/_card.html", **card_context(message))


@bp.get("/settings/updates")
def updates_card() -> ResponseReturnValue:
    return _card()


@bp.post("/settings/updates/check")
@limiter.limit("20/minute")
def updates_check() -> ResponseReturnValue:
    try:
        updates.request_check(g.admin.username)
    except updates.UpdateRefused as exc:
        return _card(str(exc))
    return _card()


@bp.post("/settings/updates/apply")
@limiter.limit("10/minute")
def updates_apply() -> ResponseReturnValue:
    target = request.form.get("target", "")
    if not security.verify_password(g.admin.password_hash, request.form.get("password", "")):
        audit("update.denied", "")
        return _card("That password is not correct.")
    try:
        updates.request_update(target, g.admin.username)
    except updates.UpdateRefused as exc:
        return _card(str(exc))
    audit("update.requested", target[:12])
    return _card()


# ---- scripts/updater.py on the host: authenticated by the token header, not by a cookie ----
def _require_updater() -> None:
    expected = current_app.config["EZ_UPDATER_TOKEN"]
    if not expected or not security.tokens_equal(request.headers.get("X-Updater-Token", ""), expected):
        abort(401)
    updates.mark_seen()


@bp.post("/updater/poll")  # hands out a job, so not a GET
@csrf.exempt
def updater_poll() -> ResponseReturnValue:
    _require_updater()
    return jsonify(updates.next_job())


@bp.post("/updater/report")
@csrf.exempt
def updater_report() -> ResponseReturnValue:
    _require_updater()
    try:
        finished = updates.report(request.get_json(silent=True))
    except updates.BadReport as exc:
        return jsonify(error=str(exc)), 409
    if finished is not None:
        if finished["status"] == "done":
            audit("update.installed", finished["head"][:12], actor="updater")
        else:
            audit("update.failed", finished.get("target", "")[:12],
                  {"error": finished["error"], "restored": finished["restored"]}, actor="updater")
    return "", 204
