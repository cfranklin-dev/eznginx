"""Releases through the UI: pending bar, diff, apply (success/failure), rollback, history."""
import os

from eznginx.extensions import db
from eznginx.models import AuditLog, Release
from eznginx.nginx import renderer

from .conftest import make_cert
from .test_hosts import host_data


def current(app):
    return renderer.current_release_id(app.config["EZ_RELEASES_DIR"])


def test_first_apply_replaces_bootstrap(app, client, stub_agent):
    bar = client.get("/releases/pending").get_data(as_text=True)
    assert "1 config file changed" in bar
    resp = client.post("/releases/apply", headers={"HX-Request": "true"})
    assert b"Applied release" in resp.data
    rid = current(app)
    assert renderer.RELEASE_ID_RE.match(rid)
    assert ("apply", rid) in stub_agent["supervisor"].calls
    assert os.path.isfile(os.path.join(app.config["EZ_RELEASES_DIR"], rid, "nginx.conf"))
    with app.app_context():
        rel = db.session.get(Release, rid)
        assert rel.result == "applied" and rel.created_by == "alice"
    # Nothing left to apply.
    assert b"changed" not in client.get("/releases/pending").data
    assert b"already up to date" in client.post("/releases/apply", headers={"HX-Request": "true"}).data


def test_host_goes_live_over_http_then_switches_to_https(app, client):
    client.post("/hosts/new", data=host_data())
    client.post("/releases/apply")
    conf = os.path.join(app.config["EZ_RELEASES_DIR"], current(app), "conf.d", "host-1.conf")
    body = open(conf).read()
    assert "listen 80;" in body and "listen 443" not in body and "return 301" not in body

    make_cert(app, ["app.example.com"])
    assert "changed" not in client.get("/releases/pending").get_data(as_text=True)  # still HTTP until asked
    assert client.post("/hosts/1/edit", data=host_data(https_mode="redirect")).status_code == 302
    assert "1 config file changed" in client.get("/releases/pending").get_data(as_text=True)
    diff = client.get("/releases/diff").get_data(as_text=True)
    assert "+    return 301 https://$host$request_uri;" in diff and "+    listen 443 ssl;" in diff
    client.post("/releases/apply")
    conf = os.path.join(app.config["EZ_RELEASES_DIR"], current(app), "conf.d", "host-1.conf")
    assert "ssl_certificate" in open(conf).read()


def test_https_host_waits_for_its_certificate(app, client):
    client.post("/hosts/new", data=host_data())
    from .conftest import set_https
    set_https(app, "app.example.com", "redirect")  # e.g. its certificate was deleted later
    client.post("/releases/apply")
    assert "waiting for a certificate" in client.get("/releases/pending").get_data(as_text=True)
    assert "Awaiting certificate" in client.get("/hosts").get_data(as_text=True)
    assert "until" in client.get("/hosts").get_data(as_text=True)


def test_failed_apply_is_recorded_and_current_is_unchanged(app, client, stub_agent):
    stub_agent["supervisor"].fail_with = ("nginx -t failed for release x", "nginx: [emerg] unknown directive")
    resp = client.post("/releases/apply", headers={"HX-Request": "true"})
    body = resp.get_data(as_text=True)
    assert "Apply failed" in body and "unknown directive" in body
    assert current(app) == "bootstrap"
    with app.app_context():
        rel = db.session.query(Release).one()
        assert rel.result == "failed" and "unknown directive" in rel.output
    detail = client.get("/releases/%s" % rel.id).get_data(as_text=True)
    assert "unknown directive" in detail


def test_rollback(app, client, stub_agent):
    client.post("/releases/apply")
    first = current(app)
    client.post("/hosts/new", data=host_data())
    make_cert(app, ["app.example.com"])
    client.post("/releases/apply")
    second = current(app)
    assert first != second
    page = client.get("/releases").get_data(as_text=True)
    assert "Roll back to %s" % first in page
    client.post("/releases/rollback")
    assert current(app) == first
    with app.app_context():
        actions = [a.action for a in db.session.query(AuditLog)]
    assert actions.count("release.apply") == 2 and "release.rollback" in actions


def test_rollback_without_previous_shows_error(app, client):
    resp = client.post("/releases/rollback", follow_redirects=True)
    assert b"no previous release" in resp.data


def test_apply_bar_is_loaded_on_every_page(client):
    page = client.get("/hosts").get_data(as_text=True)
    assert 'hx-get="/releases/pending"' in page and "ez-changed from:body" in page
