"""Certificate files on the shared certs volume.

    <certs>/<cert-id>/<serial>/fullchain.pem   0644
    <certs>/<cert-id>/<serial>/privkey.pem     0640  (group eznginx-shared via setgid dirs)
    <certs>/<cert-id>/current -> <serial>      swapped atomically
"""
from __future__ import annotations

import os
import re
import shutil
from typing import Optional

SERIAL_RE = re.compile(r"^[0-9a-f]{1,64}$")
KEEP_SERIALS = 3


def _write(path: str, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(path, mode)  # umask may have narrowed it


def write_certificate(certs_dir: str, cert_id: int, serial: str, fullchain_pem: str, key_pem: bytes) -> str:
    if not SERIAL_RE.match(serial):
        raise ValueError("unexpected certificate serial")
    base = os.path.join(certs_dir, str(int(cert_id)))
    os.makedirs(base, exist_ok=True)
    os.chmod(base, 0o2750)
    name, n = serial, 1
    while os.path.exists(os.path.join(base, name)):
        n += 1
        name = "%s-%d" % (serial, n)
    final = os.path.join(base, name)
    tmp = os.path.join(base, ".tmp-" + name)
    shutil.rmtree(tmp, ignore_errors=True)
    os.mkdir(tmp, 0o2750)
    os.chmod(tmp, 0o2750)
    _write(os.path.join(tmp, "fullchain.pem"), fullchain_pem.encode("ascii"), 0o644)
    _write(os.path.join(tmp, "privkey.pem"), key_pem, 0o640)
    os.rename(tmp, final)
    link_tmp = os.path.join(base, ".current.tmp")
    if os.path.lexists(link_tmp):
        os.unlink(link_tmp)
    os.symlink(name, link_tmp)
    os.replace(link_tmp, os.path.join(base, "current"))
    _prune(base, keep=name)
    return final


def _prune(base: str, keep: str) -> None:
    dirs = sorted((d for d in os.listdir(base) if not d.startswith(".") and d != "current"
                   and os.path.isdir(os.path.join(base, d))),
                  key=lambda d: os.path.getmtime(os.path.join(base, d)), reverse=True)
    for d in dirs[KEEP_SERIALS:]:
        if d != keep:
            shutil.rmtree(os.path.join(base, d), ignore_errors=True)


def delete_certificate(certs_dir: str, cert_id: int) -> None:
    shutil.rmtree(os.path.join(certs_dir, str(int(cert_id))), ignore_errors=True)


def current_dir(certs_dir: str, cert_id: int) -> Optional[str]:
    d = os.path.join(certs_dir, str(int(cert_id)), "current")
    return d if os.path.isdir(d) else None
