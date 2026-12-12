"""Admin authentication: first-run setup, login, TOTP, sessions, CSRF and rate limits."""
import re
from datetime import timedelta

import pyotp
import time_machine

from eznginx import startup
from eznginx.extensions import db
from eznginx.models import AdminSession, AdminUser, AuditLog
from eznginx.timeutil import utcnow

from .conftest import PASSWORD, TOTP_SECRET, create_admin, login_client, make_app

T0 = 1_800_000_000  # a fixed instant, so TOTP steps are predictable


def code_at(ts, secret=TOTP_SECRET):
    return pyotp.TOTP(secret).at(ts)


def do_login(client, username="alice", password=PASSWORD):
    return client.post("/login", data={"username": username, "password": password})


# ---- first run ----------------------------------------------------------------
def test_first_run_setup_enrollment_and_login(app, capsys):
    client = app.test_client()
    assert client.get("/").headers["Location"].endswith("/setup")

    token = startup.run(app)
    assert token and token in capsys.readouterr().out

    resp = client.post("/setup", data={"setup_token": "wrong", "username": "root-admin",
                                       "password": PASSWORD, "confirm": PASSWORD})
    assert b"not valid" in resp.data

    resp = client.post("/setup", data={"setup_token": token, "username": "root-admin",
                                       "password": PASSWORD, "confirm": PASSWORD})
    assert resp.headers["Location"].endswith("/totp/enroll")

    page = client.get("/totp/enroll").get_data(as_text=True)
    assert "data:image/svg+xml;base64," in page
    secret = re.search(r'<code id="totp-secret">([A-Z2-7]+)</code>', page).group(1)

    resp = client.post("/totp/enroll", data={"code": pyotp.TOTP(secret).now()})
    assert resp.status_code == 302 and "ez_admin=" in resp.headers["Set-Cookie"]
    assert client.get("/").status_code == 200

    # The setup token is single-use and setup is closed once an admin exists.
    assert client.get("/setup").headers["Location"].endswith("/login")
    assert startup.run(app) is None


def test_setup_rejects_weak_passwords(app):
    token = startup.run(app)
    resp = app.test_client().post("/setup", data={"setup_token": token, "username": "bob",
                                                  "password": "short", "confirm": "short"})
    assert b"at least 12" in resp.data
    with app.app_context():
        assert db.session.query(AdminUser).count() == 0


def test_unenrolled_admin_must_enroll_before_access(app):
    create_admin(app, enrolled=False)
    client = app.test_client()
    assert do_login(client).headers["Location"].endswith("/totp/enroll")
    assert client.get("/").status_code == 302


# ---- password + TOTP login ----------------------------------------------------
def test_login_with_password_and_totp(app, admin):
    client = app.test_client()
    with time_machine.travel(T0, tick=False):
        assert do_login(client).headers["Location"].endswith("/login/totp")
        assert b"not valid" in client.post("/login/totp", data={"code": "000000"}).data
        resp = client.post("/login/totp", data={"code": code_at(T0)})
        assert resp.headers["Location"].endswith("/")
    assert client.get("/").status_code == 200
    with app.app_context():
        assert db.session.query(AdminSession).count() == 1
        assert db.session.get(AdminUser, admin).last_login_at is not None


def test_totp_code_cannot_be_replayed(app, admin):
    with time_machine.travel(T0, tick=False):
        c1 = app.test_client()
        do_login(c1)
        assert c1.post("/login/totp", data={"code": code_at(T0)}).status_code == 302
        c2 = app.test_client()
        do_login(c2)
        assert b"not valid" in c2.post("/login/totp", data={"code": code_at(T0)}).data


def test_wrong_password_and_unknown_user_look_the_same(app, admin):
    a = do_login(app.test_client(), password="nope nope nope").get_data(as_text=True)
    b = do_login(app.test_client(), username="mallory").get_data(as_text=True)
    assert "Invalid username or password." in a and "Invalid username or password." in b


def test_lockout_after_five_failures(app, admin):
    client = app.test_client()
    for _ in range(5):
        do_login(client, password="wrong password!")
    resp = do_login(client)  # correct password, but locked
    assert b"Invalid username or password." in resp.data
    with app.app_context():
        assert db.session.get(AdminUser, admin).locked_until > utcnow()
    with time_machine.travel(utcnow() + timedelta(minutes=16)):
        assert do_login(app.test_client()).status_code == 302


def test_pending_totp_step_expires(app, admin):
    client = app.test_client()
    with time_machine.travel(T0, tick=False):
        do_login(client)
    with time_machine.travel(T0 + 600, tick=False):
        resp = client.post("/login/totp", data={"code": code_at(T0 + 600)})
        assert resp.headers["Location"].endswith("/login")


# ---- sessions -----------------------------------------------------------------
def test_unauthenticated_htmx_request_gets_hx_redirect(app, admin):
    resp = app.test_client().get("/partials/agent-status", headers={"HX-Request": "true"})
    assert resp.status_code == 401
    assert resp.headers["HX-Redirect"].endswith("/login")


def test_logout_invalidates_the_server_side_session(app, client):
    cookie = client.get_cookie("ez_admin").value
    client.post("/logout")
    replay = app.test_client()
    replay.set_cookie("ez_admin", cookie)
    assert replay.get("/").status_code == 302


def test_idle_and_absolute_expiry(app, admin):
    client = login_client(app, admin)
    assert client.get("/").status_code == 200
    with time_machine.travel(utcnow() + timedelta(minutes=61)):
        assert client.get("/").status_code == 302
    client = login_client(app, admin)
    with app.app_context():
        s = db.session.query(AdminSession).one()
        s.expires_at = utcnow() - timedelta(seconds=1)
        db.session.commit()
    assert client.get("/").status_code == 302


def test_forged_cookie_is_rejected(app, admin):
    c = app.test_client()
    c.set_cookie("ez_admin", "forged-token")
    assert c.get("/").status_code == 302


# ---- secrets at rest and in the audit log --------------------------------------
def test_totp_secret_and_password_are_not_stored_in_plaintext(app, admin):
    db_file = app.config["SQLALCHEMY_DATABASE_URI"].replace("sqlite:///", "")
    with app.app_context():
        db.session.remove()
        db.engine.dispose()  # flush WAL into the main file
    raw = open(db_file, "rb").read()
    assert TOTP_SECRET.encode() not in raw
    assert PASSWORD.encode() not in raw


def test_audit_log_records_logins_without_secrets(app, admin):
    client = app.test_client()
    with time_machine.travel(T0, tick=False):
        do_login(client, password="bad password 1")
        do_login(client)
        client.post("/login/totp", data={"code": code_at(T0)})
    with app.app_context():
        rows = db.session.query(AuditLog).all()
        actions = [r.action for r in rows]
        assert "admin.login_failed" in actions and "admin.login" in actions
        dump = " ".join(r.details_json + r.target for r in rows)
        assert PASSWORD not in dump and "bad password 1" not in dump


# ---- CSRF and rate limiting ---------------------------------------------------
def test_csrf_is_enforced(tmp_path, stub_agent):
    app = make_app(tmp_path, stub_agent, WTF_CSRF_ENABLED=True)
    admin_id = create_admin(app)
    resp = do_login(app.test_client())
    assert resp.status_code == 400  # no CSRF token
    client = login_client(app, admin_id)
    assert client.post("/logout").status_code == 400
    page = client.get("/").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    assert client.post("/logout", data={"csrf_token": token}).status_code == 302
    # HTMX requests send the token in a header, set on <body hx-headers>.
    assert '"X-CSRFToken": "' in page


def test_login_is_rate_limited(tmp_path, stub_agent):
    app = make_app(tmp_path, stub_agent, RATELIMIT_ENABLED=True)
    create_admin(app)
    client = app.test_client()
    codes = [do_login(client, password="wrong password!").status_code for _ in range(11)]
    assert codes[-1] == 429
