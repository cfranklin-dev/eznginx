"""Certificate issuance end to end through the UI, with fake ACME and fake DNS.

Covers: first issuance with a token (store / don't store), passphrase unlock, wrong
passphrase and lockout, "use an API token instead" with replace, failures cleaning up
TXT records, zone mismatches, and that the token never lands in the database or logs.
"""
import datetime
import logging
import os
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from eznginx import settings, vault
from eznginx.certs import acme_client, jobs
from eznginx.certs import cloudflare as cf
from eznginx.extensions import db
from eznginx.models import AuditLog, Certificate, CertJob, DnsCredential, DnsZone, Release
from eznginx.nginx import renderer
from eznginx.timeutil import utcnow

from .test_hosts import host_data

TOKEN = "cf-flow-token-" + "z" * 26  # pragma: allowlist secret
TOKEN2 = "cf-flow-token2-" + "w" * 25  # pragma: allowlist secret
PASS = "tangerine orbit lantern 47"
PASS2 = "violet harbor compass 1999"
ZONE_ID = "a" * 32


def leaf_for(domains, key_pem, days=90):
    key = serialization.load_pem_private_key(key_pem, None)
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domains[0])])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(d) for d in domains]), critical=False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class FakeAcme:
    fail = None

    def __init__(self, directory, account_key, account_url, ca_bundle):
        self.directory = directory

    def ensure_account(self, email):
        return "https://acme.test/acct/1"

    def new_order(self, domains, key_pem):
        self.domains, self.key_pem = domains, key_pem
        todos = [acme_client.ChallengeTodo(d, "_acme-challenge." + d.lstrip("*."), "v-" + d, None) for d in domains]
        return acme_client.PendingOrder(order=None, challenges=todos)

    def complete(self, pending, timeout):
        if FakeAcme.fail:
            raise RuntimeError(FakeAcme.fail)
        return leaf_for(self.domains, self.key_pem)


class FakeProvider:
    log = []

    def __init__(self, token, zone):
        FakeProvider.log.append(("token", token, zone.name))
        self.n = 0

    def create(self, name, value):
        self.n += 1
        FakeProvider.log.append(("create", name, value))
        return "rec%d" % self.n

    def delete(self, handle):
        FakeProvider.log.append(("delete", handle))

    def nameservers(self):
        return [("192.0.2.1", 53)]

    def close(self):
        pass


@pytest.fixture(autouse=True)
def fakes(monkeypatch, app):
    FakeAcme.fail = None
    FakeProvider.log = []
    monkeypatch.setattr(jobs, "DEPS", jobs.Deps(acme_factory=FakeAcme, provider_factory=FakeProvider,
                                                wait_for_txt=lambda *a, **k: None))

    def fake_validate(token, expected_zone=None, client=None):
        cf.check_token_format(token)
        zone = cf.Zone(id=ZONE_ID, name="example.com", name_servers=["ada.ns.cloudflare.com"])
        if expected_zone and expected_zone != zone.name:
            raise cf.TokenRejected("This token is for example.com, but these domains are in %s." % expected_zone)
        return zone

    monkeypatch.setattr(cf, "validate_token", fake_validate)
    with app.app_context():
        settings.set_("acme_email", "ops@example.com")


def wait_job(app, job_id, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with app.app_context():
            job = db.session.get(CertJob, job_id)
            if job.done:
                return job.status, job.step_log, job.error, job.warning
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def job_id_of(resp):
    assert resp.status_code == 302, resp.get_data(as_text=True)[:2000]
    return int(resp.headers["Location"].rsplit("/", 1)[1])


def issue_with_token(client, domains="app.example.com", store="yes", token=TOKEN, passphrase=PASS, confirm=None):
    return client.post("/certs/issue", data={
        "domains": domains, "key_type": "ecdsa-p256", "method": "token", "token": token, "store": store,
        "new_passphrase": passphrase, "new_confirm": confirm if confirm is not None else passphrase})


def test_requires_acme_email(app, client):
    with app.app_context():
        settings.set_("acme_email", "")
    assert client.get("/certs/new").headers["Location"].endswith("/settings")


def test_new_zone_asks_for_a_token(client):
    page = client.post("/certs/new", data={"domains": "app.example.com", "key_type": "ecdsa-p256"}).get_data(as_text=True)
    assert "Enter a Cloudflare API token" in page and "Store this token for future renewals?" in page
    assert 'name="passphrase"' not in page


def test_first_issuance_stores_token_and_puts_host_live(app, client, caplog):
    client.post("/hosts/new", data=host_data())
    with caplog.at_level(logging.DEBUG):
        status, log, error, warning = wait_job(app, job_id_of(issue_with_token(client)))
    assert (status, error, warning) == ("succeeded", None, None)
    assert "Creating TXT record _acme-challenge.app.example.com." in log
    assert "Deleted TXT record _acme-challenge.app.example.com." in log
    assert ("token", TOKEN, "example.com") in FakeProvider.log
    assert ("delete", "rec1") in FakeProvider.log

    with app.app_context():
        cert = db.session.query(Certificate).one()
        assert cert.status == "valid" and cert.zone.name == "example.com"
        assert cert.renewal_due_at == cert.not_after - datetime.timedelta(days=30)
        cred = db.session.query(DnsCredential).one()
        assert vault.unlock(cred, PASS, app.config["EZ_CREDENTIAL_PEPPER"].encode(),
                            utcnow()) == TOKEN
        rel = db.session.query(Release).one()
        assert rel.result == "applied" and rel.host_count == 1
        cid = cert.id
    key = os.path.join(app.config["EZ_CERTS_DIR"], str(cid), "current", "privkey.pem")
    assert oct(os.stat(key).st_mode & 0o777) == "0o640"
    live = os.path.join(app.config["EZ_RELEASES_DIR"], renderer.current_release_id(app.config["EZ_RELEASES_DIR"]),
                        "conf.d", "host-1.conf")
    assert os.path.isfile(live)

    # The token is nowhere at rest or in logs.
    with app.app_context():
        dump = " ".join(r.details_json + r.target for r in db.session.query(AuditLog))
        db.session.remove()
        db.engine.dispose()
    raw = open(app.config["SQLALCHEMY_DATABASE_URI"].replace("sqlite:///", ""), "rb").read()
    assert TOKEN.encode() not in raw and PASS.encode() not in raw
    assert TOKEN not in dump and TOKEN not in log and TOKEN not in caplog.text


def test_token_used_once_is_not_stored(app, client):
    status, *_ = wait_job(app, job_id_of(issue_with_token(client, store="no", passphrase="")))
    assert status == "succeeded"
    with app.app_context():
        assert db.session.query(DnsCredential).count() == 0
        assert db.session.query(DnsZone).one().name == "example.com"


def test_store_choice_is_required(client):
    body = issue_with_token(client, store=None).get_data(as_text=True)
    assert "Choose whether to store this token." in body


def test_weak_passphrase_blocks_storing(app, client):
    body = issue_with_token(client, passphrase="password1").get_data(as_text=True)
    assert "Use at least 12 characters." in body
    with app.app_context():
        assert db.session.query(DnsCredential).count() == 0 and db.session.query(CertJob).count() == 0
    assert TOKEN not in body  # never echoed back


def test_mismatched_confirmation(client):
    assert b"don&#39;t match" in issue_with_token(client, confirm=PASS + "x").data


def test_domains_outside_the_tokens_zone_are_refused(client):
    body = issue_with_token(client, domains="app.example.com other.org").get_data(as_text=True)
    assert "These names are not in example.com: other.org" in body


def test_global_key_is_refused_in_the_ui(client):
    body = issue_with_token(client, token="0123456789abcdef0123456789abcdef01234").get_data(as_text=True)  # pragma: allowlist secret
    assert "Global API Key" in body


def test_passphrase_unlock_wrong_passphrase_and_lockout(app, client):
    wait_job(app, job_id_of(issue_with_token(client)))
    page = client.post("/certs/new", data={"domains": "api.example.com", "key_type": "ecdsa-p256"}).get_data(as_text=True)
    assert "Passphrase for example.com" in page and "Use an API token instead" in page

    data = {"domains": "api.example.com", "key_type": "ecdsa-p256", "method": "passphrase"}
    body = client.post("/certs/issue", data=dict(data, passphrase="not the passphrase")).get_data(as_text=True)
    assert "That passphrase is not correct" in body
    with app.app_context():
        assert db.session.query(DnsCredential).one().failed_unlocks == 1
        assert "credential.unlock_failed" in [a.action for a in db.session.query(AuditLog)]

    FakeProvider.log = []
    status, *_ = wait_job(app, job_id_of(client.post("/certs/issue", data=dict(data, passphrase=PASS))))
    assert status == "succeeded" and ("token", TOKEN, "example.com") in FakeProvider.log

    for _ in range(5):
        client.post("/certs/issue", data=dict(data, passphrase="wrong wrong wrong"))
    body = client.post("/certs/issue", data=dict(data, passphrase=PASS)).get_data(as_text=True)
    assert "Too many wrong passphrases" in body and "use an API token instead" in body


def test_use_token_instead_and_replace_the_stored_credential(app, client):
    wait_job(app, job_id_of(issue_with_token(client)))
    with app.app_context():
        cid = db.session.query(Certificate).one().id
    page = client.get("/certs/%d/renew" % cid).get_data(as_text=True)
    assert "Replace the stored token with this one" in page

    resp = client.post("/certs/issue", data={"cert_id": cid, "method": "token", "token": TOKEN2, "store": "replace",
                                             "new_passphrase": PASS2, "new_confirm": PASS2})
    status, log, *_ = wait_job(app, job_id_of(resp))
    assert status == "succeeded"
    with app.app_context():
        job = db.session.query(CertJob).order_by(CertJob.id.desc()).first()
        assert job.kind == "renew" and job.method == "token"
        cred = db.session.query(DnsCredential).one()
        pep = app.config["EZ_CREDENTIAL_PEPPER"].encode()
        assert vault.unlock(cred, PASS2, pep, utcnow()) == TOKEN2
        with pytest.raises(vault.WrongPassphrase):
            vault.unlock(cred, PASS, pep, utcnow())
        assert "credential.replaced" in [a.action for a in db.session.query(AuditLog)]


def test_use_token_once_keeps_the_stored_credential(app, client):
    wait_job(app, job_id_of(issue_with_token(client)))
    with app.app_context():
        cid = db.session.query(Certificate).one().id
    resp = client.post("/certs/issue", data={"cert_id": cid, "method": "token", "token": TOKEN2, "store": "no"})
    wait_job(app, job_id_of(resp))
    with app.app_context():
        cred = db.session.query(DnsCredential).one()
        assert vault.unlock(cred, PASS, app.config["EZ_CREDENTIAL_PEPPER"].encode(),
                            utcnow()) == TOKEN


def test_acme_failure_cleans_up_txt_and_marks_failed(app, client):
    FakeAcme.fail = "Incorrect TXT record found"
    status, log, error, _ = wait_job(app, job_id_of(issue_with_token(client, store="no", passphrase="")))
    assert status == "failed" and "Incorrect TXT record" in error
    assert ("delete", "rec1") in FakeProvider.log
    with app.app_context():
        cert = db.session.query(Certificate).one()
        assert cert.status == "failed" and "Incorrect TXT record" in cert.last_error
    # Retrying reuses the same certificate row.
    FakeAcme.fail = None
    wait_job(app, job_id_of(issue_with_token(client, store="no", passphrase="")))
    with app.app_context():
        assert db.session.query(Certificate).one().status == "valid"


def test_job_page_polls_until_done(app, client):
    jid = job_id_of(issue_with_token(client, store="no", passphrase=""))
    wait_job(app, jid)
    page = client.get("/certs/jobs/%d" % jid).get_data(as_text=True)
    assert "succeeded" in page and 'hx-trigger="every 2s"' not in page
    partial = client.get("/certs/jobs/%d/status" % jid)
    assert partial.headers.get("HX-Trigger") == "ez-changed"


def test_job_busy_and_interrupted_jobs(app, client):
    wait_job(app, job_id_of(issue_with_token(client, store="no", passphrase="")))
    with app.app_context():
        cert = db.session.query(Certificate).one()
        db.session.add(CertJob(certificate_id=cert.id, kind="renew", method="token", started_by="x", status="running"))
        db.session.commit()
        with pytest.raises(jobs.JobBusy):
            jobs.start_job(cert, TOKEN, "renew", "token", "alice")
        jobs.mark_interrupted()
        job = db.session.query(CertJob).order_by(CertJob.id.desc()).first()
        assert job.status == "failed" and "Interrupted" in job.error
        assert db.session.query(Certificate).one().status == "valid"


def test_delete_certificate_in_use_is_refused(app, client):
    client.post("/hosts/new", data=host_data())
    wait_job(app, job_id_of(issue_with_token(client, store="no", passphrase="")))
    client.post("/hosts/1/edit", data=host_data(https_mode="redirect"))
    client.post("/releases/apply")
    with app.app_context():
        cid = db.session.query(Certificate).one().id
    resp = client.post("/certs/%d/delete" % cid, follow_redirects=True)
    assert b"used by the active nginx release" in resp.data
    client.post("/hosts/1/delete")
    client.post("/releases/apply")
    client.post("/certs/%d/delete" % cid)
    with app.app_context():
        assert db.session.query(Certificate).count() == 0
    assert not os.path.exists(os.path.join(app.config["EZ_CERTS_DIR"], str(cid)))


# ---- credentials page -----------------------------------------------------------------
def test_credentials_change_passphrase_replace_and_forget(app, client):
    wait_job(app, job_id_of(issue_with_token(client)))
    with app.app_context():
        zid = db.session.query(DnsZone).one().id
    assert b"example.com" in client.get("/credentials").data

    body = client.post("/credentials/%d/passphrase" % zid, data={
        "passphrase": "wrong one here", "new_passphrase": PASS2, "new_confirm": PASS2}).get_data(as_text=True)
    assert "That passphrase is not correct" in body
    client.post("/credentials/%d/passphrase" % zid, data={"passphrase": PASS, "new_passphrase": PASS2, "new_confirm": PASS2})
    pep = app.config["EZ_CREDENTIAL_PEPPER"].encode()
    with app.app_context():
        assert vault.unlock(db.session.query(DnsCredential).one(), PASS2, pep, utcnow()) == TOKEN

    client.post("/credentials/%d/replace" % zid, data={"token": TOKEN2, "new_passphrase": PASS, "new_confirm": PASS})
    with app.app_context():
        assert vault.unlock(db.session.query(DnsCredential).one(), PASS, pep, utcnow()) == TOKEN2

    client.post("/credentials/%d/forget" % zid)
    with app.app_context():
        assert db.session.query(DnsCredential).count() == 0
        actions = [a.action for a in db.session.query(AuditLog)]
    assert {"credential.passphrase_changed", "credential.replaced", "credential.forgotten"} <= set(actions)


def test_store_token_for_new_zone(app, client):
    client.post("/credentials/new", data={"token": TOKEN, "new_passphrase": PASS, "new_confirm": PASS})
    with app.app_context():
        assert db.session.query(DnsCredential).one().zone.name == "example.com"


def test_strength_meter(client):
    assert b"Use at least 12" in client.post("/passphrase-strength", data={"new_passphrase": "abc"}).data
    assert b"Strong" in client.post("/passphrase-strength", data={"new_passphrase": PASS}).data


# ---- settings ---------------------------------------------------------------------------
def test_settings_validation_and_window_recalculation(app, client):
    wait_job(app, job_id_of(issue_with_token(client, store="no", passphrase="")))
    body = client.post("/settings", data={"acme_email": "nope", "acme_environment": "x",
                                          "renewal_window_days": "90"}).get_data(as_text=True)
    assert "valid email" in body and "staging or production" in body and "1 to 60" in body
    client.post("/settings", data={"acme_email": "ops@example.com", "acme_environment": "production",
                                   "renewal_window_days": "20"})
    with app.app_context():
        assert settings.get("acme_environment") == "production"
        cert = db.session.query(Certificate).one()
        assert cert.renewal_due_at == cert.not_after - datetime.timedelta(days=20)


def test_every_page_renders_with_data(app, client):
    client.post("/hosts/new", data=host_data())
    jid = job_id_of(issue_with_token(client))
    wait_job(app, jid)
    with app.app_context():
        cid = db.session.query(Certificate).one().id
        rid = db.session.query(Release).one().id
    for url in ("/", "/hosts", "/hosts/new", "/hosts/1/edit", "/certs", "/certs/new?domains=x.example.com",
                "/certs/%d/renew" % cid, "/certs/jobs/%d" % jid, "/credentials", "/settings", "/releases",
                "/releases/diff", "/releases/%s" % rid, "/releases/pending", "/partials/agent-status"):
        resp = client.get(url)
        assert resp.status_code == 200, url
        assert TOKEN not in resp.get_data(as_text=True)
