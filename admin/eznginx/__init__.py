"""eznginx: secure NGINX reverse-proxy management with an optional login portal.

Two Flask apps share this package:
  create_admin_app()  admin UI on :8000 (published on 127.0.0.1 only)
  create_auth_app()   auth portal on :9000 (reachable only by nginx)
"""
from __future__ import annotations

import logging
import os
from typing import Any, Dict, Optional

from flask import Flask, Response

from .config import load_config
from .extensions import csrf, db, limiter, migrate, portal_limiter

__version__ = "0.3.0"

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; "
    "object-src 'none'"
)
MIGRATIONS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "migrations")


def _security_headers(resp: Response) -> Response:
    resp.headers.setdefault("Content-Security-Policy", CSP)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    # Not "no-referrer": over HTTPS, Flask-WTF refuses POSTs that have no same-origin Referer.
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if resp.mimetype == "text/html":
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


def _base_app(overrides: Optional[Dict[str, Any]]) -> Flask:
    app = Flask(__name__)
    app.config.update(load_config(overrides))
    app.after_request(_security_headers)
    db.init_app(app)
    migrate.init_app(app, db, directory=MIGRATIONS_DIR, render_as_batch=True)
    from .logfilter import install_secret_filter

    install_secret_filter()
    # httpx logs every request URL at INFO; keep it quiet (it never logs headers anyway).
    logging.getLogger("httpx").setLevel(logging.WARNING)
    from . import models  # noqa: F401  (register models with SQLAlchemy)

    return app


def create_admin_app(overrides: Optional[Dict[str, Any]] = None) -> Flask:
    app = _base_app(overrides)
    csrf.init_app(app)
    limiter.init_app(app)
    from .admin_ui import bp as admin_bp

    app.register_blueprint(admin_bp)
    from .updates import quiet_poll_log

    quiet_poll_log()
    return app


def create_auth_app(overrides: Optional[Dict[str, Any]] = None) -> Flask:
    """The login portal. Only nginx can reach it, so X-Forwarded-* from nginx is trusted."""
    from werkzeug.middleware.proxy_fix import ProxyFix

    overrides = dict(overrides or {})
    overrides.setdefault("SESSION_COOKIE_NAME", "ez_portal_flow")
    overrides.setdefault("SESSION_COOKIE_SAMESITE", "Lax")
    overrides.setdefault("SESSION_COOKIE_SECURE", True)
    app = _base_app(overrides)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # type: ignore[method-assign]
    csrf.init_app(app)
    portal_limiter.init_app(app)
    from .auth_portal import bp as auth_bp

    app.register_blueprint(auth_bp)
    return app
