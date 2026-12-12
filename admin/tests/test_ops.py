"""Operations: audit log, log viewer, backup/restore, admin accounts, own password."""
import io
import json
import os
import tarfile

import pytest

from eznginx import backup, security
from eznginx.extensions import db
from eznginx.models import AdminSession, AdminUser, AuditLog, ProxyHost

from .conftest import PASSWORD, login_client, make_cert
from .test_hosts import host_data


def test_audit_page_filters_and_paginates(app, client):
    client.post("/hosts/new", data=host_data())
    with app.app_context():
        for i in range(60):
            db.session.add(AuditLog(actor="system", action="test.event", target="t%d" % i))
        db.session.commit()
    page = client.get("/audit").get_data(as_text=True)
    assert "test.event" in page and "Older" in page
    filtered = client.get("/audit?action=host.").get_data(as_text=True)
    assert "host.created" in filtered and "test.event" not in filtered
    assert "Newer" in client.get("/audit?page=2").get_data(as_text=True)


def test_log_viewer(app, client, tmp_path):
    app.config["EZ_NGINX_LOG_DIR"] = str(tmp_path)
    assert "No access log yet" in client.get("/logs").get_data(as_text=True)
    lines = ['10.0.0.%d - - [01/Dec/2026] "GET /p%d HTTP/2.0" 200 5 "-" "ua" host%d' % (i, i, i % 2) for i in range(300)]
    (tmp_path / "access.log").write_text("\n".join(lines) + "\n")
    page = client.get("/logs?lines=100").get_data(as_text=True)
    assert "/p299 " in page and "/p199 " not in page
    page = client.get("/logs?q=GET+/p25&lines=1000").get_data(as_text=True)
    assert "/p250 " in page and "/p100 " not in page
    partial = client.get("/logs/tail?live=1").get_data(as_text=True)
    assert 'hx-trigger="every 5s"' in partial and "<html" not in partial


def test_backup_requires_password(app, client):
    body = client.post("/backup", data={"password": "nope"}).get_data(as_text=True)
    assert "not correct" in body
    with app.app_context():
        assert "backup.denied" in [a.action for a in db.session.query(AuditLog)]


def test_backup_download_and_restore_round_trip(app, client, tmp_path):
    client.post("/hosts/new", data=host_data())
    cid = make_cert(app, ["app.example.com"], write_files=False)
    from eznginx.certs import storage
    storage.write_certificate(app.config["EZ_CERTS_DIR"], cid, "abc123", "dummy chain", b"dummy key")
    resp = client.post("/backup", data={"password": PASSWORD})
    assert resp.status_code == 200 and resp.mimetype == "application/gzip"
    assert "attachment" in resp.headers["Content-Disposition"]
    archive = tmp_path / "b.tar.gz"
    archive.write_bytes(resp.data)
    manifest = backup.inspect(str(archive))
    assert manifest["format"] == 1 and manifest["schema_revision"]
    with tarfile.open(archive) as tar:
        names = tar.getnames()
    assert "eznginx.db" in names and "certs/%d/current" % cid in names

    # Lose data, then restore.
    client.post("/hosts/1/delete")
    certs = app.config["EZ_CERTS_DIR"]
    import shutil
    shutil.rmtree(os.path.join(certs, str(cid)))
    backup.restore(app, str(archive))
    with app.app_context():
        assert db.session.query(ProxyHost).one().domain == "app.example.com"
    assert os.path.islink(os.path.join(certs, str(cid), "current"))
    assert open(os.path.join(certs, str(cid), "current", "privkey.pem")).read() == "dummy key"


def _evil(tmp_path, name, kind="file", target=""):
    path = tmp_path / ("evil-%d.tar.gz" % abs(hash(name + kind)))
    with tarfile.open(path, "w:gz") as tar:
        for n, data in (("manifest.json", json.dumps({"format": 1}).encode()), ("eznginx.db", b"x")):
            info = tarfile.TarInfo(n)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        info = tarfile.TarInfo(name)
        if kind == "symlink":
            info.type, info.linkname = tarfile.SYMTYPE, target
            tar.addfile(info)
        else:
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
    return str(path)


@pytest.mark.parametrize("name,kind,target", [
    ("../etc/passwd", "file", ""), ("/etc/passwd", "file", ""), ("certs/../../x", "file", ""),
    ("other.txt", "file", ""), ("certs/1/current", "symlink", "/etc"), ("certs/1/current", "symlink", "../../x"),
])
def test_restore_refuses_unsafe_archives(app, tmp_path, name, kind, target):
    with pytest.raises(backup.BackupError):
        backup.restore(app, _evil(tmp_path, name, kind, target))


def test_backup_cli_create(app, tmp_path, monkeypatch):
    monkeypatch.setattr("eznginx.create_admin_app", lambda: app)
    out = tmp_path / "cli.tar.gz"
    assert backup.main(["create", str(out)]) == 0
    assert oct(os.stat(out).st_mode & 0o777) == "0o600"
    assert backup.main(["restore", str(out), "--yes"]) == 0


def test_admin_accounts(app, client, admin):
    body = client.post("/admins", data={"username": "bo", "password": "x"}).get_data(as_text=True)
    assert "3–64" in body
    client.post("/admins", data={"username": "bob", "password": "another long password"})
    with app.app_context():
        bob = db.session.query(AdminUser).filter_by(username="bob").one()
        bob_id = bob.id
        assert not bob.totp_enabled
    # bob must enroll TOTP at first login
    c = app.test_client()
    assert c.post("/login", data={"username": "bob", "password": "another long password"}).headers[
        "Location"].endswith("/totp/enroll")
    assert "can&#39;t delete your own" in client.post("/admins/%d/delete" % admin, follow_redirects=True).get_data(as_text=True)
    client.post("/admins/%d/reset-totp" % bob_id)
    client.post("/admins/%d/delete" % bob_id)
    with app.app_context():
        assert db.session.get(AdminUser, bob_id) is None


def test_change_own_password_signs_out_other_sessions(app, client, admin):
    other = login_client(app, admin)
    body = client.post("/account", data={"current_password": "wrong", "new_password": "x" * 12,
                                         "confirm": "x" * 12}).get_data(as_text=True)
    assert "not correct" in body
    client.post("/account", data={"current_password": PASSWORD, "new_password": "brand new passphrase 1",
                                  "confirm": "brand new passphrase 1"})
    with app.app_context():
        assert security.verify_password(db.session.get(AdminUser, admin).password_hash, "brand new passphrase 1")
        assert db.session.query(AdminSession).count() == 1
    assert client.get("/").status_code == 200
    assert other.get("/").status_code == 302


def test_phase4_pages_render(client):
    for url in ("/audit", "/logs", "/backup", "/admins", "/account", "/users", "/groups", "/sessions", "/renewals"):
        assert client.get(url).status_code == 200, url
