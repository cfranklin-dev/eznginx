"""Backup and restore of eznginx state.

    python -m eznginx.backup create /tmp/eznginx-backup.tar.gz
    python -m eznginx.backup restore /tmp/eznginx-backup.tar.gz --yes

A backup is a .tar.gz with:
    manifest.json   format version, creation time, schema revision
    eznginx.db      consistent SQLite snapshot (online backup API)
    certs/...       certificate files and their `current` symlinks

It contains TLS private keys and the passphrase-encrypted Cloudflare tokens. It does NOT
contain secrets/credential_pepper: back that up separately. Without the pepper, stored
tokens can't be decrypted (renew with a new API token instead), and admin/portal TOTP
secrets can't be opened (reset two-factor for those accounts).

Restore while the admin web processes are stopped, then apply a release from the UI.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from typing import Optional

FORMAT = 1
DB_NAME = "eznginx.db"


class BackupError(Exception):
    pass


def _db_path(app) -> str:
    return app.config["SQLALCHEMY_DATABASE_URI"].replace("sqlite:///", "", 1)


def _schema_revision(db_file: str) -> Optional[str]:
    try:
        with sqlite3.connect(db_file) as conn:
            row = conn.execute("SELECT version_num FROM alembic_version").fetchone()
            return row[0] if row else None
    except sqlite3.Error:
        return None


def create(app, out_path: str) -> str:
    """Write a backup archive to out_path and return it."""
    from . import __version__

    with tempfile.TemporaryDirectory() as tmp:
        snap = os.path.join(tmp, DB_NAME)
        src = sqlite3.connect(_db_path(app))
        dst = sqlite3.connect(snap)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        manifest = {
            "format": FORMAT, "app_version": __version__,
            "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "schema_revision": _schema_revision(snap),
            "note": "Does not include secrets/credential_pepper. Back that up separately.",
        }
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh, tarfile.open(fileobj=fh, mode="w:gz") as tar:
            data = json.dumps(manifest, indent=2).encode()
            info = tarfile.TarInfo("manifest.json")
            info.size, info.mode = len(data), 0o600
            tar.addfile(info, io.BytesIO(data))
            tar.add(snap, arcname=DB_NAME)
            certs = app.config["EZ_CERTS_DIR"]
            if os.path.isdir(certs):
                tar.add(certs, arcname="certs")
    return out_path


def _check_member(m: tarfile.TarInfo) -> None:
    name = m.name
    if name.startswith("/") or ".." in name.split("/") or "\\" in name:
        raise BackupError("unsafe path in backup: %r" % name)
    if name in ("manifest.json", DB_NAME):
        if not m.isfile():
            raise BackupError("%s must be a regular file" % name)
        return
    if name != "certs" and not name.startswith("certs/"):
        raise BackupError("unexpected file in backup: %r" % name)
    if m.issym():
        if "/" in m.linkname or m.linkname in ("", ".", ".."):
            raise BackupError("unsafe symlink in backup: %r -> %r" % (name, m.linkname))
    elif not (m.isfile() or m.isdir()):
        raise BackupError("unsupported entry in backup: %r" % name)


def inspect(path: str) -> dict:
    with tarfile.open(path, "r:gz") as tar:
        members = tar.getmembers()
        for m in members:
            _check_member(m)
        names = {m.name for m in members}
        if "manifest.json" not in names or DB_NAME not in names:
            raise BackupError("not an eznginx backup (manifest or database missing)")
        manifest = json.loads(tar.extractfile("manifest.json").read())
    if manifest.get("format") != FORMAT:
        raise BackupError("unsupported backup format %r" % manifest.get("format"))
    return manifest


def restore(app, path: str) -> dict:
    """Replace the database and certificates with the backup, then migrate the schema."""
    manifest = inspect(path)
    db_file = _db_path(app)
    certs = app.config["EZ_CERTS_DIR"]
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(path, "r:gz") as tar:
            for m in tar.getmembers():
                _check_member(m)
            tar.extractall(tmp, filter="data")
        try:
            from .extensions import db

            with app.app_context():
                db.session.remove()
                db.engine.dispose()
        except Exception:
            pass
        for suffix in ("-wal", "-shm"):
            if os.path.exists(db_file + suffix):
                os.remove(db_file + suffix)
        staged = db_file + ".restore"
        shutil.copyfile(os.path.join(tmp, DB_NAME), staged)
        os.chmod(staged, 0o600)
        os.replace(staged, db_file)
        if os.path.isdir(certs):
            for entry in os.listdir(certs):
                p = os.path.join(certs, entry)
                if os.path.islink(p) or os.path.isfile(p):
                    os.remove(p)
                else:
                    shutil.rmtree(p)
        src_certs = os.path.join(tmp, "certs")
        if os.path.isdir(src_certs):
            os.makedirs(certs, exist_ok=True)
            for entry in os.listdir(src_certs):
                s, d = os.path.join(src_certs, entry), os.path.join(certs, entry)
                if os.path.isdir(s) and not os.path.islink(s):
                    shutil.copytree(s, d, symlinks=True)
                else:
                    shutil.copy2(s, d, follow_symlinks=False)
    from flask_migrate import upgrade

    with app.app_context():
        upgrade()
    return manifest


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m eznginx.backup", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create", help="write a backup archive")
    c.add_argument("path")
    r = sub.add_parser("restore", help="replace the database and certificates from an archive")
    r.add_argument("path")
    r.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    args = parser.parse_args(argv)

    from . import create_admin_app

    app = create_admin_app()
    try:
        if args.cmd == "create":
            print("Backup written to %s" % create(app, args.path))
            print("Remember: secrets/credential_pepper is NOT in the backup.")
            return 0
        manifest = inspect(args.path)
        print("Backup from %s (app %s, schema %s)" % (manifest.get("created_at"), manifest.get("app_version"),
                                                      manifest.get("schema_revision")))
        if not args.yes:
            if input("This replaces the current database and certificates. Type 'restore' to continue: ") != "restore":
                print("Cancelled.")
                return 1
        restore(app, args.path)
        print("Restored. Start the admin container, log in and apply a release from the Releases page.")
        return 0
    except BackupError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
