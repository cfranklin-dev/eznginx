"""Background housekeeping, run by supervisord in the admin container.

    python -m eznginx.scheduler

Every EZ_SCHEDULER_INTERVAL seconds (default 3600) it:
- marks certificates that entered the renewal window (or expired)
- deletes expired admin and portal sessions

It never holds a Cloudflare token and never renews anything itself.
"""
from __future__ import annotations

import logging
import os
import signal
import sys
import threading
from datetime import timedelta

from sqlalchemy import delete

from . import create_admin_app
from .certs import renewal
from .extensions import db
from .timeutil import utcnow

log = logging.getLogger("eznginx.scheduler")


def cleanup_sessions(now=None) -> int:
    from . import models

    now = now or utcnow()
    removed = 0
    removed += db.session.execute(delete(models.AdminSession).where(models.AdminSession.expires_at <= now)).rowcount
    portal = getattr(models, "PortalSession", None)
    if portal is not None:
        removed += db.session.execute(delete(portal).where(portal.expires_at <= now)).rowcount
    db.session.commit()
    return removed


def run_once(app) -> dict:
    with app.app_context():
        changed = renewal.refresh_statuses()
        removed = cleanup_sessions()
        due = len(renewal.due_certificates())
    result = {"changed": changed, "sessions_removed": removed, "due": due}
    log.info("scheduler run: %s", result)
    return result


def main() -> int:
    logging.basicConfig(level=os.environ.get("EZ_LOG_LEVEL", "INFO"),
                        format="%(asctime)s eznginx-scheduler %(levelname)s %(message)s", stream=sys.stderr)
    interval = int(os.environ.get("EZ_SCHEDULER_INTERVAL", "3600"))
    app = create_admin_app()
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    while not stop.is_set():
        try:
            run_once(app)
        except Exception:
            log.exception("scheduler run failed")
        stop.wait(interval)
    return 0


if __name__ == "__main__":
    sys.exit(main())
