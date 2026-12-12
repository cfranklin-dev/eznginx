"""Container start-up tasks, run once before supervisord starts the web processes.

    python -m eznginx.startup

1. Apply database migrations.
2. Mark jobs that were running when the container stopped as failed.
3. If no admin exists, create a fresh one-time setup token and print it to the logs.
"""
from __future__ import annotations

import os
import sys

from flask_migrate import upgrade
from sqlalchemy import select

from . import create_admin_app, security, settings
from .admin_ui.auth import SETUP_TOKEN_KEY, admin_exists
from .extensions import db


def run(app=None) -> str | None:
    app = app or create_admin_app()
    os.makedirs(app.config["EZ_DATA_DIR"], exist_ok=True)
    with app.app_context():
        upgrade()
        _fail_interrupted_jobs()
        if admin_exists():
            settings.delete(SETUP_TOKEN_KEY)
            return None
        token = security.new_token()
        settings.set_(SETUP_TOKEN_KEY, security.token_hash(token))
        print(
            "\n=============================================================\n"
            " eznginx first-run setup\n"
            " Open the admin UI and go to /setup, then enter this setup token:\n\n"
            "   %s\n\n"
            " The token changes every time the container restarts until an\n"
            " admin account has been created.\n"
            "=============================================================\n" % token,
            flush=True,
        )
        return token


def _fail_interrupted_jobs() -> None:
    try:
        from .models import CertJob  # added with certificates; absent in early migrations
    except ImportError:
        return
    from .certs.jobs import mark_interrupted

    mark_interrupted()


if __name__ == "__main__":
    run()
    sys.exit(0)
