"""Auth portal (per-app login): /verify policy, login, rd validation, TOTP, logout, admin pages."""
import re
from datetime import timedelta

import pyotp
import pytest
import time_machine

from eznginx import create_auth_app, secretbox, security, settings
from eznginx.auth_portal import routes as portal
from eznginx.extensions import db
from eznginx.models import AuditLog, PortalGroup, PortalSession, PortalUser, ProxyHost
from eznginx.timeutil import utcnow

from .conftest import make_cert, PEPPER, TOKEN
from .test_hosts import host_data

PW = "purple monkey dishwasher 9"
SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXQ"
BASE = "https://auth.example.com"
T0 = 1_800_000_000


@pytest.fixture
def portal_app(app, tmp_path):
    papp = create_auth_app({"SECRET_KEY": "s" * 64, "EZ_AGENT_TOKEN": TOKEN, "EZ_CREDENTIAL_PEPPER": PEPPER,
                            "EZ_DATA_DIR": app.config["EZ_DATA_DIR"], "TESTING": True,
                            "WTF_CSRF_ENABLED": False, "RATELIMIT_ENABLED": False})
    with app.app_context():
        settings.set_("auth_domain", "auth.example.com")
        settings.set_("auth_cookie_domain", "example.com")
        alice = PortalUser(username="pat", password_hash=security.hash_password(PW))
        bob = PortalUser(username="bob", password_hash=security.hash_password(PW))
        ops = PortalGroup(name="ops")
        bob.groups = [ops]
        db.session.add_all([alice, bob, ops])
        db.session.add_all([
            ProxyHost(domain="private.example.com", upstream_type="docker", upstream_host="app", upstream_port=80,
                      auth_required=True, https_mode="redirect"),
            ProxyHost(domain="ops.example.com", upstream_type="docker", upstream_host="ops", upstream_port=80,
                      auth_required=True, https_mode="redirect"),
            ProxyHost(domain="*.wild.example.com", upstream_type="docker", upstream_host="w", upstream_port=80,
                      auth_required=True, https_mode="redirect"),
            ProxyHost(domain="public.example.com", upstream_type="docker", upstream_host="p", upstream_port=80),
        ])
        db.session.flush()
        ops_host = db.session.query(ProxyHost).filter_by(domain="ops.example.com").one()
        ops_host.allowed_groups = [ops]
        db.session.commit()
    portal.clear_cache()
    return papp


def new_session(app, username, **kw):
    token = security.new_token()
    with app.app_context():
        user = db.session.query(PortalUser).filter_by(username=username).one()
        db.session.add(PortalSession(token_hash=security.token_hash(token), user_id=user.id,
                                     expires_at=kw.get("expires", utcnow() + timedelta(hours=1)),
                                     last_seen_at=kw.get("last_seen", utcnow())))
        db.session.commit()
    return token


def verify(papp, host, token=None):
    c = papp.test_client()
    if token:
        c.set_cookie("other", "1")
        c.set_cookie("ez_portal", token)
    return c.get("/verify", headers={"X-Original-Host": host, "X-Original-URI": "/x"})


# ---- /verify ------------------------------------------------------------------------
def test_verify_policy(app, portal_app):
    pat, bob = new_session(app, "pat"), new_session(app, "bob")
    assert verify(portal_app, "private.example.com").status_code == 401
    assert verify(portal_app, "public.example.com", pat).status_code == 403   # not a protected host
    assert verify(portal_app, "unknown.example.com", pat).status_code == 403
    r = verify(portal_app, "private.example.com", pat)
    assert r.status_code == 200 and r.headers["X-Auth-User"] == "pat"
    assert verify(portal_app, "ops.example.com", pat).status_code == 403      # pat isn't in ops
    r = verify(portal_app, "ops.example.com", bob)
    assert r.status_code == 200 and r.headers["X-Auth-Groups"] == "ops"
    assert verify(portal_app, "a.wild.example.com", pat).status_code == 200   # wildcard host
    assert verify(portal_app, "PRIVATE.example.com:443", pat).status_code == 200
    assert verify(portal_app, "private.example.com", "forged").status_code == 401


def test_verify_rejects_expired_idle_and_disabled(app, portal_app):
    expired = new_session(app, "pat", expires=utcnow() - timedelta(seconds=1))
    idle = new_session(app, "pat", last_seen=utcnow() - timedelta(hours=3))
    assert verify(portal_app, "private.example.com", expired).status_code == 401
    assert verify(portal_app, "private.example.com", idle).status_code == 401
    tok = new_session(app, "pat")
    with app.app_context():
        db.session.query(PortalUser).filter_by(username="pat").update({"disabled": True})
        db.session.commit()
    assert verify(portal_app, "private.example.com", tok).status_code == 401


def test_verify_cache_is_short_lived(app, portal_app):
    tok = new_session(app, "pat")
    assert verify(portal_app, "private.example.com", tok).status_code == 200
    with app.app_context():
        db.session.query(PortalSession).delete()
        db.session.commit()
    assert verify(portal_app, "private.example.com", tok).status_code == 200  # cached for up to 5 s
    portal.clear_cache()
    assert verify(portal_app, "private.example.com", tok).status_code == 401


# ---- login and redirects ---------------------------------------------------------------
def login(client, username="pat", password=PW, rd=None):
    data = {"username": username, "password": password}
    if rd:
        data["rd"] = rd
    return client.post("/login", data=data, base_url=BASE)


def assert_continues_to(resp, escaped_url):
    """After a form POST the portal may not redirect to another host (CSP form-action 'self')."""
    assert resp.status_code == 200 and "Location" not in resp.headers
    page = resp.get_data(as_text=True)
    assert '<meta http-equiv="refresh" content="0;url=%s">' % escaped_url in page
    assert '<a href="%s">' % escaped_url in page


def test_login_sets_a_parent_domain_cookie_and_returns_to_rd(app, portal_app):
    c = portal_app.test_client()
    page = c.get("/login?rd=https://private.example.com/a/b?x=1&y=2", base_url=BASE).get_data(as_text=True)
    assert 'name="rd" value="https://private.example.com/a/b?x=1&amp;y=2"' in page
    resp = login(c, rd="https://private.example.com/a/b?x=1&y=2")
    assert_continues_to(resp, "https://private.example.com/a/b?x=1&amp;y=2")
    cookie = [h for h in resp.headers.getlist("Set-Cookie") if h.startswith("ez_portal=")][0]
    for attr in ("Domain=example.com", "Secure", "HttpOnly", "SameSite=Lax"):
        assert attr in cookie
    token = cookie.split(";")[0].split("=", 1)[1]
    assert verify(portal_app, "private.example.com", token).status_code == 200
    with app.app_context():
        assert db.session.query(PortalSession).one().token_hash == security.token_hash(token)
        assert "portal.login" in [a.action for a in db.session.query(AuditLog)]


@pytest.mark.parametrize("rd", [
    "http://private.example.com/", "https://evil.com/", "//evil.com/", "https:evil.com",
    "https://private.example.com.evil.com/", "https://user@private.example.com/",
    "https://private.example.com:8443/", "https://private.example.com\\@evil.com/",
    "javascript:alert(1)", "https://pri vate.example.com/", "https://xn--evil-.example.com/",
    "https://disabled.example.com/",
])
def test_open_redirects_are_refused(app, portal_app, rd):
    with app.app_context():
        db.session.add(ProxyHost(domain="disabled.example.com", upstream_type="docker", upstream_host="d",
                                 upstream_port=80, enabled=False))
        db.session.commit()
    resp = login(portal_app.test_client(), rd=rd)
    assert resp.headers["Location"] in ("/", "https://auth.example.com/")


def test_public_hosts_and_the_portal_itself_are_valid_targets(app, portal_app):
    with app.app_context():
        assert portal.safe_redirect("https://public.example.com/x") == "https://public.example.com/x"
        assert portal.safe_redirect("https://auth.example.com/") == "https://auth.example.com/"
        assert portal.safe_redirect("https://PUBLIC.example.com") == "https://public.example.com/"


def test_wrong_password_unknown_user_disabled_user_and_lockout(app, portal_app):
    c = portal_app.test_client()
    for args in ({"password": "wrong wrong wrong"}, {"username": "nobody"}):
        assert b"Invalid username or password." in login(c, **args).data
    with app.app_context():
        db.session.query(PortalUser).filter_by(username="bob").update({"disabled": True})
        db.session.commit()
    assert b"Invalid username or password." in login(c, username="bob").data
    for _ in range(5):
        login(c, password="wrong wrong wrong")
    assert b"Invalid username or password." in login(c).data  # locked, even with the right password
    with time_machine.travel(utcnow() + timedelta(minutes=16)):
        assert login(portal_app.test_client()).status_code == 302


def test_totp_required_enrollment_then_code_and_replay(app, portal_app):
    with app.app_context():
        db.session.query(PortalUser).filter_by(username="pat").update({"totp_required": True})
        db.session.commit()
    c = portal_app.test_client()
    with time_machine.travel(T0, tick=False):
        assert login(c, rd="https://private.example.com/").headers["Location"].endswith("/totp/enroll")
        page = c.get("/totp/enroll", base_url=BASE).get_data(as_text=True)
        secret = re.search(r'<code id="totp-secret">([A-Z2-7]+)</code>', page).group(1)
        resp = c.post("/totp/enroll", data={"code": pyotp.TOTP(secret).at(T0)}, base_url=BASE)
        assert_continues_to(resp, "https://private.example.com/")
        c2 = portal_app.test_client()
        assert login(c2).headers["Location"].endswith("/login/totp")
        assert b"not valid" in c2.post("/login/totp", data={"code": pyotp.TOTP(secret).at(T0)}, base_url=BASE).data
    with time_machine.travel(T0 + 30, tick=False):
        assert c2.post("/login/totp", data={"code": pyotp.TOTP(secret).at(T0 + 30)}, base_url=BASE).status_code == 302


def test_session_without_required_totp_is_refused(app, portal_app):
    tok = new_session(app, "pat")
    with app.app_context():
        db.session.query(PortalUser).filter_by(username="pat").update({"totp_required": True})
        db.session.commit()
    assert verify(portal_app, "private.example.com", tok).status_code == 401


def test_logout_and_index(app, portal_app):
    c = portal_app.test_client()
    login(c)
    page = c.get("/", base_url=BASE).get_data(as_text=True)
    assert "Hello, pat" in page and "private.example.com" in page and "ops.example.com" not in page
    assert b"Sign out" in c.get("/logout", base_url=BASE).data
    resp = c.post("/logout", base_url=BASE)
    assert "logged_out=1" in resp.headers["Location"]
    assert any(h.startswith("ez_portal=;") for h in resp.headers.getlist("Set-Cookie"))
    with app.app_context():
        assert db.session.query(PortalSession).count() == 0
    assert c.get("/", base_url=BASE).headers["Location"].endswith("/login")


def _papp(app, **cfg):
    base = {"SECRET_KEY": "s" * 64, "EZ_AGENT_TOKEN": TOKEN, "EZ_CREDENTIAL_PEPPER": PEPPER,
            "EZ_DATA_DIR": app.config["EZ_DATA_DIR"], "TESTING": True}
    base.update(cfg)
    return create_auth_app(base)


def test_portal_csrf_and_rate_limit(app):
    c = _papp(app, WTF_CSRF_ENABLED=True, RATELIMIT_ENABLED=False).test_client()
    assert c.post("/login", data={"username": "x", "password": "y"}, base_url=BASE).status_code == 400
    c = _papp(app, WTF_CSRF_ENABLED=False, RATELIMIT_ENABLED=True).test_client()
    codes = [c.post("/login", data={"username": "x", "password": "wrong password"}, base_url=BASE).status_code
             for _ in range(11)]
    assert codes[-1] == 429


def test_portal_login_passes_the_https_referrer_check(app, portal_app):
    """Over HTTPS the CSRF check needs a same-origin Referer, so our pages must let browsers send it."""
    c = _papp(app, WTF_CSRF_ENABLED=True, RATELIMIT_ENABLED=False).test_client()
    page = c.get("/login", base_url=BASE)
    assert page.headers["Referrer-Policy"] == "same-origin"
    token = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page.get_data(as_text=True)).group(1)
    data = {"username": "pat", "password": PW, "csrf_token": token, "rd": "https://private.example.com/"}

    def post(**headers):
        return c.post("/login", data=data, base_url=BASE, headers=headers)

    assert post().status_code == 400
    assert post(Referer="https://private.example.com/").status_code == 400
    resp = post(Referer=BASE + "/login?rd=https://private.example.com/")
    assert_continues_to(resp, "https://private.example.com/")
    assert any(h.startswith("ez_portal=") for h in resp.headers.getlist("Set-Cookie"))


def test_portal_security_headers(portal_app):
    resp = portal_app.test_client().get("/login", base_url=BASE)
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["Cache-Control"] == "no-store"


# ---- admin pages -------------------------------------------------------------------------
def test_admin_manages_users_groups_and_sessions(app, client, portal_app):
    assert client.post("/users", data={"username": "x", "password": "short"}).status_code == 200
    resp = client.post("/users", data={"username": "carol", "password": PW, "totp_required": "1"})
    assert resp.status_code == 302
    body = client.post("/users", data={"username": "carol", "password": PW}).get_data(as_text=True)
    assert "That username is taken." in body
    client.post("/groups", data={"name": "devs", "description": "Developers"})
    with app.app_context():
        carol = db.session.query(PortalUser).filter_by(username="carol").one()
        devs = db.session.query(PortalGroup).filter_by(name="devs").one()
        cid, gid = carol.id, devs.id
        assert carol.totp_required and security.verify_password(carol.password_hash, PW)
    client.post("/groups/%d" % gid, data={"members": [str(cid)], "description": "Devs"})
    with app.app_context():
        assert [u.username for u in db.session.get(PortalGroup, gid).users] == ["carol"]

    tok = new_session(app, "carol")
    assert "carol" in client.get("/sessions").get_data(as_text=True)
    client.post("/users/%d" % cid, data={"groups": [str(gid)], "disabled": "1"})
    with app.app_context():
        assert db.session.get(PortalUser, cid).disabled
        assert db.session.query(PortalSession).filter_by(user_id=cid).count() == 0  # disabling signs out
    for url in ("/users", "/groups", "/sessions", "/users/%d" % cid, "/groups/%d" % gid):
        assert client.get(url).status_code == 200, url
    client.post("/users/%d/reset-totp" % cid)
    client.post("/users/%d/unlock" % cid)
    client.post("/users/%d/delete" % cid)
    client.post("/groups/%d/delete" % gid)
    with app.app_context():
        assert db.session.get(PortalUser, cid) is None and db.session.get(PortalGroup, gid) is None
    assert tok


def test_session_revoke_from_admin(app, client, portal_app):
    new_session(app, "pat")
    with app.app_context():
        sid = db.session.query(PortalSession).one().id
    client.post("/sessions/%d/revoke" % sid)
    with app.app_context():
        assert db.session.query(PortalSession).count() == 0


def test_host_form_access_fields(app, client, portal_app):
    with app.app_context():
        pat_id = db.session.query(PortalUser).filter_by(username="pat").one().id
        ops_id = db.session.query(PortalGroup).filter_by(name="ops").one().id
    body = client.post("/hosts/new", data=host_data(domain="new.example.com", auth_required="y")).get_data(as_text=True)
    assert "Sign-in needs HTTPS with the redirect" in body
    make_cert(app, ["new.example.com"])
    data = host_data(domain="new.example.com", auth_required="y", https_mode="redirect")
    data["allowed_users"] = [str(pat_id)]
    data["allowed_groups"] = [str(ops_id)]
    assert client.post("/hosts/new", data=data).status_code == 302
    with app.app_context():
        h = db.session.query(ProxyHost).filter_by(domain="new.example.com").one()
        assert h.auth_required and [u.username for u in h.allowed_users] == ["pat"]
        assert [g.name for g in h.allowed_groups] == ["ops"]
        hid = h.id
    page = client.get("/hosts/%d/edit" % hid).get_data(as_text=True)
    assert re.search(r'<option selected value="%d">pat</option>|<option value="%d" selected>pat</option>' % (pat_id, pat_id), page)
    assert "login required" in client.get("/hosts").get_data(as_text=True)


def test_settings_validate_portal_domains(app, client):
    body = client.post("/settings", data={"acme_email": "ops@example.com", "acme_environment": "staging",
                                          "renewal_window_days": "30", "auth_domain": "auth.example.com",
                                          "auth_cookie_domain": "other.org"}).get_data(as_text=True)
    assert "must be this domain or a subdomain" in body
    client.post("/settings", data={"acme_email": "ops@example.com", "acme_environment": "staging",
                                   "renewal_window_days": "30", "auth_domain": "Auth.Example.com",
                                   "auth_cookie_domain": "example.com", "portal_session_hours": "8",
                                   "portal_idle_minutes": "30"})
    with app.app_context():
        assert settings.get("auth_domain") == "auth.example.com"
        assert settings.get_int("portal_session_hours") == 8


def test_portal_totp_secret_is_sealed(app, portal_app):
    with app.app_context():
        u = db.session.query(PortalUser).filter_by(username="pat").one()
        u.totp_secret_sealed = secretbox.seal("portal-totp", str(u.id), SECRET.encode())
        db.session.commit()
        db.session.remove()
        db.engine.dispose()
    raw = open(app.config["SQLALCHEMY_DATABASE_URI"].replace("sqlite:///", ""), "rb").read()
    assert SECRET.encode() not in raw
