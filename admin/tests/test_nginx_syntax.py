"""Run the real `nginx -t` on rendered config inside the nginx image.

    .venv/bin/python -m pytest -m integration admin/tests/test_nginx_syntax.py

Needs Docker; skipped otherwise. Uses the same scenario as the golden-file test,
with throwaway self-signed certificates.
"""
import datetime
import shutil
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from eznginx.nginx import renderer

from .test_renderer import AUTH, CERTS, NOW, RELEASES, RID, scenario

pytestmark = pytest.mark.integration
IMAGE = "nginx:stable-alpine"


def self_signed(names):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


@pytest.mark.skipif(shutil.which("docker") is None, reason="Docker is not installed")
def test_rendered_config_passes_nginx_t(tmp_path, monkeypatch):
    monkeypatch.setattr(renderer, "cert_files_exist", lambda d: True)
    hosts, certs = scenario()
    result = renderer.render(hosts, certs, RELEASES, CERTS, RID, NOW, auth=AUTH)
    releases = tmp_path / "releases"
    releases.mkdir()
    renderer.write_release(str(releases), result)
    for c in certs:
        d = tmp_path / "certs" / str(c.id) / "current"
        d.mkdir(parents=True)
        chain, key = self_signed([n.replace("*.", "wild.") for n in c.domains])
        (d / "fullchain.pem").write_bytes(chain)
        (d / "privkey.pem").write_bytes(key)
    proc = subprocess.run(
        ["docker", "run", "--rm", "--add-host", "host.docker.internal:host-gateway", "--add-host", "admin:127.0.0.1",
         "-v", "%s:%s:ro" % (releases, RELEASES), "-v", "%s:%s:ro" % (tmp_path / "certs", CERTS),
         IMAGE, "nginx", "-t", "-c", "%s/%s/nginx.conf" % (RELEASES, RID)],
        capture_output=True, text=True, timeout=180,
    )
    assert proc.returncode == 0, proc.stderr
    assert "test is successful" in proc.stderr
