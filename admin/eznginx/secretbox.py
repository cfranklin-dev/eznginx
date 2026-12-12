"""Seal small server-side secrets (TOTP secrets, the ACME account key) at rest.

key = HKDF-SHA256(ikm=credential_pepper, info="eznginx:secretbox:v1:<purpose>")
AES-256-GCM, random 12-byte nonce, associated data = "<purpose>|<record_id>".

This protects against a database-only leak. It is NOT the passphrase vault for
Cloudflare tokens; that is vault.py.
"""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import current_app

VERSION = b"\x01"


class SecretBoxError(Exception):
    pass


def _key(pepper: bytes, purpose: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=b"eznginx:secretbox:v1:" + purpose.encode("utf-8"),
    ).derive(pepper)


def _pepper() -> bytes:
    return current_app.config["EZ_CREDENTIAL_PEPPER"].encode("utf-8")


def seal(purpose: str, record_id: str, plaintext: bytes, pepper: bytes | None = None) -> bytes:
    nonce = os.urandom(12)
    aad = ("%s|%s" % (purpose, record_id)).encode("utf-8")
    ct = AESGCM(_key(pepper or _pepper(), purpose)).encrypt(nonce, plaintext, aad)
    return VERSION + nonce + ct


def open_(purpose: str, record_id: str, blob: bytes, pepper: bytes | None = None) -> bytes:
    if not blob or blob[:1] != VERSION or len(blob) < 1 + 12 + 16:
        raise SecretBoxError("unsupported sealed value")
    aad = ("%s|%s" % (purpose, record_id)).encode("utf-8")
    try:
        return AESGCM(_key(pepper or _pepper(), purpose)).decrypt(blob[1:13], blob[13:], aad)
    except InvalidTag as exc:
        raise SecretBoxError("sealed value could not be opened (wrong pepper or record)") from exc
