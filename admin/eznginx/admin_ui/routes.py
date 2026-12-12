"""Admin UI routes.

Every page has a full-page template and an HTMX partial (templates/_*.html).
Routes return the partial when the HX-Request header is present.

Dashboard: nginx/agent status, links to the hosts and certificate expiry.
"""
from __future__ import annotations

from typing import Any, Dict, Tuple

from flask import current_app, render_template
from sqlalchemy import select

from ..agent_client import AgentClient, AgentError
from ..extensions import db
from ..models import Certificate, ProxyHost
from ..timeutil import utcnow
from . import bp
from .hosts import cert_map, status_map


def agent_client() -> AgentClient:
    return AgentClient(current_app.config["EZ_AGENT_SOCKET"], current_app.config["EZ_AGENT_TOKEN"])


def fetch_status() -> Tuple[Dict[str, Any], str]:
    try:
        return agent_client().status(), ""
    except AgentError as exc:
        current_app.logger.warning("agent status failed: %s", exc)
        return {}, str(exc)


@bp.get("/")
def dashboard():
    status, error = fetch_status()
    certs = db.session.scalars(select(Certificate).where(Certificate.not_after.is_not(None))
                               .order_by(Certificate.not_after)).all()
    hosts = db.session.scalars(select(ProxyHost).order_by(ProxyHost.domain)).all()
    return render_template("dashboard.html", status=status, error=error, certs=certs, hosts=hosts,
                           host_certs=cert_map(hosts), blocked=status_map(hosts), now=utcnow())


@bp.get("/partials/agent-status")
def agent_status_partial():
    status, error = fetch_status()
    return render_template("_agent_status.html", status=status, error=error)


@bp.get("/healthz")
def healthz():
    return "ok\n", 200, {"Content-Type": "text/plain"}
