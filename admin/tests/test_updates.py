"""Settings -> Updates and the endpoints scripts/updater.py uses."""
import logging
from datetime import timedelta

import pytest

from eznginx import updates
from eznginx.extensions import db
from eznginx.models import AuditLog, CertJob

from .conftest import PASSWORD, create_admin, login_client, make_app, make_cert

UPDATER = {"X-Updater-Token": "u" * 64}
OLD, NEW = "a" * 40, "b" * 40


@pytest.fixture
def app(tmp_path, stub_agent, monkeypatch):
    monkeypatch.setattr(updates, "_last_seen", 0.0)
    return make_app(tmp_path, stub_agent, EZ_UPDATER_TOKEN="u" * 64)


def poll(app):
    return app.test_client().post("/updater/poll", headers=UPDATER).get_json()


def report(app, **body):
    return app.test_client().post("/updater/report", headers=UPDATER, json=body).status_code


def actions(app):
    with app.app_context():
        return [a.action for a in db.session.query(AuditLog)]


def checked(app, client, commits=({"hash": NEW, "subject": "Add <b>things</b>.", "notes": ["One."]},)):
    poll(app)
    client.post("/settings/updates/check")
    assert poll(app) == {"action": "check"}
    assert report(app, phase="checked", head=OLD, remote=NEW if commits else OLD, commits=list(commits)) == 204


def apply(client, target=NEW, password=PASSWORD):
    return client.post("/settings/updates/apply", data={"target": target, "password": password}).get_data(as_text=True)


def test_updater_endpoints_need_the_token(app, client):
    for c in (app.test_client(), client):  # an admin session is not enough either
        assert c.post("/updater/poll").status_code == 401
        assert c.post("/updater/poll", headers={"X-Updater-Token": "x" * 64}).status_code == 401
        assert c.post("/updater/report", json={"phase": "done"}).status_code == 401
    app.config["EZ_UPDATER_TOKEN"] = ""
    assert app.test_client().post("/updater/poll", headers={"X-Updater-Token": ""}).status_code == 401


def test_the_token_is_optional_and_settings_explain_the_setup(app, client):
    app.config["EZ_UPDATER_TOKEN"] = ""
    page = client.get("/settings").get_data(as_text=True)
    assert "./scripts/setup.sh" in page and "./scripts/updater.py --install" in page
    assert "not running" in client.post("/settings/updates/check").get_data(as_text=True)


def test_admin_pages_need_a_login(app):
    create_admin(app)
    c = app.test_client()
    assert c.get("/settings/updates").status_code == 302
    assert c.post("/settings/updates/apply", data={"target": NEW, "password": PASSWORD}).status_code == 302


def test_report_works_with_csrf_protection_on(tmp_path, stub_agent):
    (tmp_path / "csrf").mkdir()
    app = make_app(tmp_path / "csrf", stub_agent, EZ_UPDATER_TOKEN="u" * 64, WTF_CSRF_ENABLED=True)
    assert report(app, phase="done") == 409  # reached the handler
    client = login_client(app, create_admin(app))
    assert client.post("/settings/updates/check").status_code == 400


def test_check_confirm_and_install(app, client):
    checked(app, client)
    page = client.get("/settings").get_data(as_text=True)
    assert "1 new change" in page and "Add &lt;b&gt;things&lt;/b&gt;." in page and "One." in page
    assert "password is not correct" in apply(client, password="nope")
    assert "no longer the latest" in apply(client, target=OLD)
    assert poll(app) == {"action": "none"}
    assert 'hx-trigger="every 2s"' in apply(client)
    assert poll(app) == {"action": "update", "target": NEW}
    assert poll(app) == {"action": "none"}  # handed out once
    assert report(app, phase="progress", log="building <x>") == 204
    assert "building &lt;x&gt;" in client.get("/settings/updates").get_data(as_text=True)
    assert report(app, phase="done", head=NEW, log="all") == 204
    card = client.get("/settings/updates").get_data(as_text=True)
    assert "Updated to" in card and "every 2s" not in card
    assert {"update.denied", "update.requested", "update.installed"} <= set(actions(app))


def test_failed_update_says_whether_it_was_restored(app, client):
    checked(app, client)
    apply(client)
    poll(app)
    assert report(app, phase="failed", error="build failed", restored=True, log="x") == 204
    card = client.get("/settings/updates").get_data(as_text=True)
    assert "The update failed: build failed" in card and "were restored" in card
    assert "update.failed" in actions(app)


def test_up_to_date(app, client):
    checked(app, client, commits=())
    assert "up to date" in client.get("/settings/updates").get_data(as_text=True)
    assert "no longer the latest" in apply(client, target=OLD)


def test_no_update_while_a_certificate_job_runs(app, client):
    cid = make_cert(app, ["app.example.com"])
    checked(app, client)
    with app.app_context():
        db.session.add(CertJob(certificate_id=cid, kind="renew", method="token", started_by="alice", status="running"))
        db.session.commit()
    assert "certificate job is running" in apply(client)


@pytest.mark.parametrize("body", [
    {"phase": "done", "head": NEW}, {"phase": "checked", "head": "x", "remote": NEW, "commits": []},
    {"phase": "checked", "head": OLD, "remote": NEW, "commits": "x"}, {"phase": "nope"}, {},
])
def test_bad_reports_are_refused(app, client, body):
    poll(app)
    client.post("/settings/updates/check")
    poll(app)
    assert report(app, **body) == 409


def test_silent_updater_does_not_block_forever(app, client, monkeypatch):
    checked(app, client)
    apply(client)
    real = updates.utcnow
    monkeypatch.setattr(updates, "utcnow", lambda: real() + timedelta(minutes=3))
    assert "did not pick up" in client.get("/settings/updates").get_data(as_text=True)
    assert poll(app) == {"action": "none"}  # an expired request is never run


def test_late_report_still_counts(app, client, monkeypatch):
    checked(app, client)
    apply(client)
    poll(app)
    real = updates.utcnow
    monkeypatch.setattr(updates, "utcnow", lambda: real() + timedelta(hours=1))
    assert "stopped reporting" in client.get("/settings/updates").get_data(as_text=True)
    assert report(app, phase="done", head=NEW) == 204
    assert "Updated to" in client.get("/settings/updates").get_data(as_text=True)


def test_polls_stay_out_of_the_access_log(app, caplog):
    log = logging.getLogger("gunicorn.access")
    with caplog.at_level(logging.INFO, logger="gunicorn.access"):
        log.info("%s", '127.0.0.1 "POST /updater/poll HTTP/1.1" 200')
        log.info("%s", '127.0.0.1 "GET /hosts HTTP/1.1" 200')
    assert [r.getMessage() for r in caplog.records] == ['127.0.0.1 "GET /hosts HTTP/1.1" 200']
