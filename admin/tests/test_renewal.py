"""Renewal: window detection, urgency, login interstitial, zone unlock, snooze, scheduler."""
from datetime import timedelta

import pyotp
import time_machine

from eznginx import scheduler, settings
from eznginx.certs import renewal
from eznginx.extensions import db
from eznginx.models import AdminSession, AuditLog, Certificate, CertJob
from eznginx.timeutil import utcnow

from .conftest import PASSWORD, TOTP_SECRET
from .test_certs_flow import PASS, TOKEN2, FakeProvider, fakes, issue_with_token, job_id_of, wait_job  # noqa: F401


def issue(app, client, domains):
    wait_job(app, job_id_of(issue_with_token(client, domains=domains)))


def make_due(app, days_left, which=None):
    with app.app_context():
        for cert in db.session.query(Certificate):
            if which is None or which in cert.domains:
                cert.not_after = utcnow() + timedelta(days=days_left)
                cert.renewal_due_at = cert.not_after - timedelta(days=30)
        db.session.commit()
        renewal.refresh_statuses()


def statuses(app):
    with app.app_context():
        return {c.domains[0]: c.status for c in db.session.query(Certificate)}


def test_refresh_statuses_moves_between_states(app, client):
    issue(app, client, "app.example.com")
    assert statuses(app) == {"app.example.com": "valid"}
    make_due(app, 20)
    assert statuses(app) == {"app.example.com": "renewal_due"}
    make_due(app, -1)
    assert statuses(app) == {"app.example.com": "expired"}
    make_due(app, 80)
    assert statuses(app) == {"app.example.com": "valid"}


def test_urgency_levels():
    now = utcnow()
    c = Certificate(not_after=now + timedelta(days=20))
    assert renewal.urgency(c, now) == "due"
    for days, level in ((13, "elevated"), (6, "high"), (2, "critical"), (-1, "expired")):
        c.not_after = now + timedelta(days=days)
        assert renewal.urgency(c, now) == level
    assert renewal.worst(["due", "critical", "high"]) == "critical"


def test_window_setting_change_marks_certificates(app, client):
    issue(app, client, "app.example.com")
    make_due(app, 50)
    assert statuses(app) == {"app.example.com": "valid"}
    client.post("/settings", data={"acme_email": "ops@example.com", "acme_environment": "staging",
                                   "renewal_window_days": "55"})
    assert statuses(app) == {"app.example.com": "renewal_due"}


def login(app):
    c = app.test_client()
    with app.app_context():
        from eznginx.models import AdminUser
        db.session.query(AdminUser).update({"totp_last_step": 0})
        db.session.commit()
    c.post("/login", data={"username": "alice", "password": PASSWORD})
    return c, c.post("/login/totp", data={"code": pyotp.TOTP(TOTP_SECRET).now()})


def test_login_goes_to_dashboard_when_nothing_is_due(app, client):
    issue(app, client, "app.example.com")
    _c, resp = login(app)
    assert resp.headers["Location"].endswith("/")


def test_login_interstitial_and_banner(app, client):
    issue(app, client, "app.example.com")
    make_due(app, 20)
    c, resp = login(app)
    assert resp.headers["Location"].endswith("/renewals")
    page = c.get("/renewals").get_data(as_text=True)
    assert "Certificates need renewal" in page and "example.com" in page
    assert "Passphrase for example.com" in page and "Use an API token instead" in page
    assert "I understand" not in page  # not urgent yet: no confirmation needed
    assert "Renew now" in c.get("/hosts").get_data(as_text=True)  # banner on every page


def test_one_unlock_renews_every_due_certificate_in_the_zone(app, client):
    issue(app, client, "app.example.com")
    issue(app, client, "api.example.com")
    make_due(app, 10)
    FakeProvider.log = []
    resp = client.post("/renewals/1", data={"method": "passphrase", "passphrase": PASS})
    assert "/certs/jobs/batch?ids=" in resp.headers["Location"]
    ids = [int(x) for x in resp.headers["Location"].split("ids=")[1].split("%2C" if "%2C" in resp.headers["Location"] else ",")]
    for jid in ids:
        assert wait_job(app, jid)[0] == "succeeded"
    assert len(ids) == 2
    assert statuses(app) == {"app.example.com": "valid", "api.example.com": "valid"}
    with app.app_context():
        assert all(j.kind == "renew" and j.method == "passphrase" for j in db.session.query(CertJob).filter(CertJob.id.in_(ids)))
    assert "Renewing 2 certificates" in client.get(resp.headers["Location"]).get_data(as_text=True)
    assert "Renew now" not in client.get("/hosts").get_data(as_text=True)


def test_renewal_with_a_one_time_token(app, client):
    issue(app, client, "app.example.com")
    make_due(app, 10)
    FakeProvider.log = []
    resp = client.post("/renewals/1", data={"method": "token", "token": TOKEN2, "store": "no"})
    jid = int(resp.headers["Location"].split("ids=")[1])
    assert wait_job(app, jid)[0] == "succeeded"
    assert ("token", TOKEN2, "example.com") in FakeProvider.log


def test_wrong_passphrase_on_the_prompt(app, client):
    issue(app, client, "app.example.com")
    make_due(app, 10)
    body = client.post("/renewals/1", data={"method": "passphrase", "passphrase": "nope nope nope"}).get_data(as_text=True)
    assert "That passphrase is not correct" in body
    assert statuses(app) == {"app.example.com": "renewal_due"}


def test_snooze_and_urgent_confirmation(app, client):
    issue(app, client, "app.example.com")
    make_due(app, 10)
    assert client.post("/renewals/snooze").headers["Location"].endswith("/")
    make_due(app, 2)
    page = client.get("/renewals").get_data(as_text=True)
    assert "I understand" in page and "3 days or less" in page
    body = client.post("/renewals/snooze").get_data(as_text=True)
    assert "Tick the box" in body
    assert client.post("/renewals/snooze", data={"confirm": "1"}).status_code == 302
    with app.app_context():
        assert [a.action for a in db.session.query(AuditLog)].count("renewal.snoozed") == 2


def test_expired_certificate_takes_its_host_offline_and_is_flagged(app, client):
    from .test_hosts import host_data

    from .conftest import set_https

    client.post("/hosts/new", data=host_data())
    issue(app, client, "app.example.com")
    set_https(app, "app.example.com", "redirect")
    make_due(app, -1)
    page = client.get("/renewals").get_data(as_text=True)
    assert "expired" in page
    assert "Awaiting certificate" in client.get("/hosts").get_data(as_text=True)


def test_scheduler_run_once(app, client, admin):
    issue(app, client, "app.example.com")
    with app.app_context():
        cert = db.session.query(Certificate).one()
        cert.renewal_due_at = utcnow() + timedelta(days=1)
        db.session.add(AdminSession(token_hash="x" * 64, admin_id=admin, expires_at=utcnow() - timedelta(hours=1)))
        db.session.commit()
    assert scheduler.run_once(app)["due"] == 0
    with time_machine.travel(utcnow() + timedelta(days=2)):
        result = scheduler.run_once(app)
    assert result["due"] == 1 and result["changed"]["renewal_due"] == 1 and result["sessions_removed"] >= 1
