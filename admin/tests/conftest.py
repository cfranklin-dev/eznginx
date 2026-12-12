"""Shared fixtures.

- stub_agent: the real agent socket server (nginx/agent/agent.py) backed by a stub supervisor
- app: an admin app on a fresh, migrated SQLite database in a temp dir
- admin / client: a TOTP-enrolled admin and a test client already logged in as them
"""
import importlib.util
import shutil
import tempfile
import threading
from datetime import timedelta
from pathlib import Path

import pytest

AGENT_PY = Path(__file__).resolve().parents[2] / "nginx" / "agent" / "agent.py"
BOOTSTRAP = Path(__file__).resolve().parents[2] / "nginx" / "bootstrap"
TOKEN = "k" * 64
PEPPER = "p" * 64
TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
PASSWORD = "correct horse battery staple"

_spec = importlib.util.spec_from_file_location("ez_agent_for_admin_tests", AGENT_PY)
agent_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agent_mod)


class StubSupervisor:
    """Stands in for agent.Supervisor; records calls and returns canned data."""

    def __init__(self):
        self.calls = []
        self.fail_with = None
        self.current = "bootstrap"
        self.previous = None
        self.releases_dir = None  # when set, apply/rollback move real symlinks like the agent

    def _link(self, name, target):
        if self.releases_dir and target:
            import os
            tmp = os.path.join(self.releases_dir, "." + name + ".tmp")
            if os.path.lexists(tmp):
                os.unlink(tmp)
            os.symlink(target, tmp)
            os.replace(tmp, os.path.join(self.releases_dir, name))

    def _maybe_fail(self):
        if self.fail_with:
            raise agent_mod.AgentError(*self.fail_with)

    def status(self):
        self.calls.append(("status",))
        self._maybe_fail()
        return {
            "nginx_running": True,
            "nginx_pid": 42,
            "nginx_version": "1.28.0",
            "nginx_started_at": "2026-11-30T12:00:00+00:00",
            "agent_started_at": "2026-11-30T12:00:00+00:00",
            "current_release": self.current,
            "previous_release": self.previous,
            "restarts": 0,
            "last_error": None,
        }

    def test(self, release):
        self.calls.append(("test", release))
        self._maybe_fail()
        return {"release": release, "output": "ok"}

    def apply(self, release):
        self.calls.append(("apply", release))
        self._maybe_fail()
        self.previous, self.current = self.current, release
        self._link("current", self.current)
        self._link("previous", self.previous)
        return {"release": release, "previous": self.previous, "output": "syntax is ok"}

    def rollback(self):
        self.calls.append(("rollback",))
        self._maybe_fail()
        if not self.previous:
            raise agent_mod.AgentError("there is no previous release to roll back to")
        self.previous, self.current = self.current, self.previous
        self._link("current", self.current)
        self._link("previous", self.previous)
        return {"release": self.current, "previous": self.previous, "output": "ok"}

    def reload(self):
        self.calls.append(("reload",))
        self._maybe_fail()
        return {"release": self.current}


@pytest.fixture
def stub_agent():
    base = Path(tempfile.mkdtemp(prefix="eza", dir="/tmp"))  # short path for AF_UNIX
    sock = str(base / "agent.sock")
    sup = StubSupervisor()
    server = agent_mod.AgentServer(sock, agent_mod.Agent(sup, TOKEN.encode()))
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield {"socket": sock, "supervisor": sup}
    server.shutdown()
    server.server_close()
    shutil.rmtree(base, ignore_errors=True)


def make_app(tmp_path, stub_agent=None, **extra):
    from eznginx import create_admin_app

    releases = tmp_path / "releases"
    certs = tmp_path / "certs"
    data = tmp_path / "data"
    for d in (releases, certs, data):
        d.mkdir(exist_ok=True)
    # Emulate the agent's start-up: a bootstrap release that "current" points at.
    boot = releases / "bootstrap"
    if not boot.exists():
        shutil.copytree(BOOTSTRAP, boot)
        (releases / "current").symlink_to("bootstrap")
    if stub_agent:
        stub_agent["supervisor"].releases_dir = str(releases)
    overrides = {
        "SECRET_KEY": "s" * 64,
        "EZ_AGENT_TOKEN": TOKEN,
        "EZ_CREDENTIAL_PEPPER": PEPPER,
        "EZ_AGENT_SOCKET": stub_agent["socket"] if stub_agent else str(tmp_path / "none.sock"),
        "EZ_DATA_DIR": str(data),
        "EZ_RELEASES_DIR": str(releases),
        "EZ_CERTS_DIR": str(certs),
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,
        "RATELIMIT_ENABLED": False,
    }
    overrides.update(extra)
    app = create_admin_app(overrides)
    from flask_migrate import upgrade

    with app.app_context():
        upgrade()
    return app


@pytest.fixture
def app(tmp_path, stub_agent):
    return make_app(tmp_path, stub_agent)


def create_admin(app, username="alice", enrolled=True):
    from eznginx import secretbox, security
    from eznginx.extensions import db
    from eznginx.models import AdminUser

    with app.app_context():
        admin = AdminUser(username=username, password_hash=security.hash_password(PASSWORD))
        db.session.add(admin)
        db.session.flush()
        if enrolled:
            admin.totp_secret_sealed = secretbox.seal("totp", str(admin.id), TOTP_SECRET.encode())
            admin.totp_enabled = True
        db.session.commit()
        return admin.id


def login_client(app, admin_id):
    """Create a server-side admin session directly and attach its cookie."""
    from eznginx import security
    from eznginx.extensions import db
    from eznginx.models import AdminSession
    from eznginx.timeutil import utcnow

    token = security.new_token()
    with app.app_context():
        db.session.add(AdminSession(token_hash=security.token_hash(token), admin_id=admin_id,
                                    expires_at=utcnow() + timedelta(hours=1)))
        db.session.commit()
    client = app.test_client()
    client.set_cookie("ez_admin", token)
    return client


@pytest.fixture
def admin(app):
    return create_admin(app)


@pytest.fixture
def client(app, admin):
    return login_client(app, admin)


# Backwards-compatible name used by the Phase 0 tests.
@pytest.fixture
def admin_app(app, admin):
    return app


def make_cert(app, domains, days=60, cert_id=None, write_files=True):
    """Create an issued Certificate row and dummy PEM files for it."""
    from eznginx.extensions import db
    from eznginx.models import Certificate
    from eznginx.timeutil import utcnow

    with app.app_context():
        cert = Certificate(domains_json="[]", key_type="ecdsa-p256", status="valid",
                           serial="%032x" % (cert_id or 1), not_before=utcnow() - timedelta(days=1),
                           not_after=utcnow() + timedelta(days=days))
        cert.domains = domains
        if cert_id:
            cert.id = cert_id
        db.session.add(cert)
        db.session.commit()
        cid = cert.id
    if write_files:
        d = Path(app.config["EZ_CERTS_DIR"]) / str(cid) / "current"
        d.mkdir(parents=True, exist_ok=True)
        (d / "fullchain.pem").write_text("dummy chain")
        (d / "privkey.pem").write_text("dummy key")
    return cid


def set_https(app, domain, mode="redirect"):
    """Switch a saved host's HTTPS mode directly (the form needs a certificate first)."""
    from eznginx.extensions import db
    from eznginx.models import ProxyHost

    with app.app_context():
        db.session.query(ProxyHost).filter_by(domain=domain).one().https_mode = mode
        db.session.commit()
