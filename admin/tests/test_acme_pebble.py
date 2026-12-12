"""Real ACME DNS-01 issuance against Pebble (Let's Encrypt's test CA), no Cloudflare.

    ./scripts/get-pebble.sh            # once: downloads binaries into .pebble/
    .venv/bin/python -m pytest -m pebble admin/tests/test_acme_pebble.py

Exercises the real AcmeClient, the real propagation check and the real job runner.
Only the TXT provider is swapped for pebble-challtestsrv's management API.
Skipped when the Pebble binaries are not present.
"""
import json
import os
import socket
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest

from eznginx import settings
from eznginx.certs import acme_client, jobs, propagation
from eznginx.extensions import db
from eznginx.models import Certificate, CertJob, DnsZone

PEBBLE = Path(os.environ.get("EZ_PEBBLE_DIR", Path(__file__).resolve().parents[2] / ".pebble"))
pytestmark = [
    pytest.mark.pebble,
    pytest.mark.skipif(not (PEBBLE / "pebble").exists(), reason="run scripts/get-pebble.sh first"),
]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError("port %d did not open" % port)


@pytest.fixture
def pebble(tmp_path):
    dns_port, mgmt_port, acme_port, pmgmt_port = free_port(), free_port(), free_port(), free_port()
    cts = subprocess.Popen([str(PEBBLE / "pebble-challtestsrv"), "-dnsserver", "127.0.0.1:%d" % dns_port,
                            "-management", "127.0.0.1:%d" % mgmt_port, "-http01", "", "-https01", "",
                            "-tlsalpn01", "", "-doh", ""], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cfg = tmp_path / "pebble.json"
    cfg.write_text(json.dumps({"pebble": {
        "listenAddress": "127.0.0.1:%d" % acme_port, "managementListenAddress": "127.0.0.1:%d" % pmgmt_port,
        "certificate": str(PEBBLE / "cert.pem"), "privateKey": str(PEBBLE / "key.pem"),
        "httpPort": 5002, "tlsPort": 5001, "ocspResponderURL": "", "externalAccountBindingRequired": False}}))
    env = dict(os.environ, PEBBLE_VA_NOSLEEP="1", PEBBLE_WFE_NONCEREJECT="0", PEBBLE_AUTHZREUSE="0")
    peb = subprocess.Popen([str(PEBBLE / "pebble"), "-config", str(cfg), "-dnsserver", "127.0.0.1:%d" % dns_port],
                           env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_port(mgmt_port)
        wait_port(acme_port)
        yield {"dir": "https://127.0.0.1:%d/dir" % acme_port, "dns": ("127.0.0.1", dns_port),
               "mgmt": "http://127.0.0.1:%d" % mgmt_port}
    finally:
        for p in (peb, cts):
            p.terminate()
            p.wait(timeout=10)


class ChallTestSrvProvider:
    """TXT provider backed by pebble-challtestsrv instead of Cloudflare."""

    def __init__(self, mgmt, dns, seen):
        self.mgmt, self.dns, self.seen = mgmt, dns, seen

    def _post(self, path, body):
        req = urllib.request.Request(self.mgmt + path, data=json.dumps(body).encode(), method="POST")
        urllib.request.urlopen(req, timeout=5).read()

    def create(self, name, value):
        self._post("/set-txt", {"host": name + ".", "value": value})
        self.seen.append(("create", name))
        return name

    def delete(self, handle):
        self._post("/clear-txt", {"host": handle + "."})
        self.seen.append(("delete", handle))

    def nameservers(self):
        return [self.dns]

    def close(self):
        pass


def test_issue_certificate_from_pebble(app, pebble, monkeypatch):
    seen = []
    app.config["EZ_ACME_DIRECTORY_URL"] = pebble["dir"]
    app.config["EZ_ACME_CA_BUNDLE"] = str(PEBBLE / "pebble.minica.pem")
    monkeypatch.setattr(jobs, "DEPS", jobs.Deps(
        acme_factory=acme_client.AcmeClient,
        provider_factory=lambda token, zone: ChallTestSrvProvider(pebble["mgmt"], pebble["dns"], seen),
        wait_for_txt=lambda records, ns, timeout, log: propagation.wait_for_txt(records, ns, timeout=30,
                                                                                interval=0.5, log=log),
    ))
    with app.app_context():
        settings.set_("acme_email", "ops@example.com")
        zone = DnsZone(name="example.com", cf_zone_id="a" * 32)
        db.session.add(zone)
        db.session.flush()
        cert = Certificate(zone_id=zone.id, key_type="ecdsa-p256", status="pending")
        cert.domains = ["example.com", "*.example.com", "app.example.com"]
        db.session.add(cert)
        db.session.flush()
        job = CertJob(certificate_id=cert.id, kind="issue", method="token", started_by="alice")
        db.session.add(job)
        db.session.commit()
        jobs.run_job(job.id, "unused-token-value")
        job = db.session.get(CertJob, job.id)
        assert job.status == "succeeded", job.step_log
        cert = db.session.get(Certificate, cert.id)
        assert cert.status == "valid" and cert.serial and cert.not_after
        account_url = settings.get("acme_account_url:custom")
        assert account_url.startswith("https://127.0.0.1:")

        # A second order reuses the stored account (no re-registration).
        job2 = CertJob(certificate_id=cert.id, kind="renew", method="token", started_by="alice")
        db.session.add(job2)
        db.session.commit()
        jobs.run_job(job2.id, "unused-token-value")
        job2 = db.session.get(CertJob, job2.id)
        assert job2.status == "succeeded", job2.step_log
        assert "Registered the ACME account." not in job2.step_log
        assert settings.get("acme_account_url:custom") == account_url
        cert_id = cert.id

    creates = [s for s in seen if s[0] == "create"]
    deletes = [s for s in seen if s[0] == "delete"]
    assert len(creates) == len(deletes) >= 2  # wildcard + apex share a name; app has its own
    fullchain = Path(app.config["EZ_CERTS_DIR"], str(cert_id), "current", "fullchain.pem").read_text()
    assert fullchain.count("BEGIN CERTIFICATE") >= 2
