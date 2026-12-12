"""Passphrase-encrypted storage of Cloudflare API tokens, one credential per zone.

    argon2_out = Argon2id(passphrase, salt[16], m=64 MiB, t=3, p=1) -> 32 bytes
    key        = HKDF-SHA256(ikm=argon2_out, salt=credential_pepper, info="dnscred:v1")
    ciphertext = AES-256-GCM(key, nonce[12], token, aad="zone_id|credential_id|provider")

- No passphrase hash or verifier is stored; the GCM tag tells us whether it was right.
- KDF parameters are stored per record, so they can be raised later.
- The pepper (a Docker secret) means a stolen database alone can't be brute-forced.
- Plaintext tokens live only in memory for the duration of a job. Python can't reliably
  wipe memory, so we drop references as soon as possible and never log them.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional, Sequence

from argon2.low_level import ARGON2_VERSION, Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MIN_PASSPHRASE_LENGTH = 12
MIN_ZXCVBN_SCORE = 3
MAX_FAILURES = 5
FAILURE_WINDOW = timedelta(minutes=15)
LOCKOUT = timedelta(minutes=15)
HKDF_INFO = b"dnscred:v1"


@dataclass(frozen=True)
class KdfParams:
    memory_kib: int = 64 * 1024
    time_cost: int = 3
    parallelism: int = 1
    version: int = ARGON2_VERSION


DEFAULT_PARAMS = KdfParams()


@dataclass
class Sealed:
    ciphertext: bytes
    nonce: bytes
    salt: bytes
    params: KdfParams


class VaultError(Exception):
    pass


class WrongPassphrase(VaultError):
    pass


class LockedOut(VaultError):
    def __init__(self, until: datetime) -> None:
        super().__init__("Too many wrong passphrases for this zone. Try again after %s UTC, "
                         "or use an API token instead." % until.strftime("%H:%M"))
        self.until = until


class WeakPassphrase(VaultError):
    pass


def aad(zone_id: int, credential_id: int, provider: str) -> bytes:
    return ("%d|%d|%s" % (int(zone_id), int(credential_id), provider)).encode("utf-8")


def derive_key(passphrase: str, salt: bytes, params: KdfParams, pepper: bytes) -> bytes:
    raw = hash_secret_raw(
        secret=passphrase.encode("utf-8"), salt=salt, time_cost=params.time_cost,
        memory_cost=params.memory_kib, parallelism=params.parallelism, hash_len=32,
        type=Type.ID, version=params.version,
    )
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=pepper, info=HKDF_INFO).derive(raw)


def seal(token: str, passphrase: str, associated: bytes, pepper: bytes,
         params: KdfParams = DEFAULT_PARAMS) -> Sealed:
    salt, nonce = os.urandom(16), os.urandom(12)
    key = derive_key(passphrase, salt, params, pepper)
    ct = AESGCM(key).encrypt(nonce, token.encode("utf-8"), associated)
    return Sealed(ciphertext=ct, nonce=nonce, salt=salt, params=params)


def unseal(sealed: Sealed, passphrase: str, associated: bytes, pepper: bytes) -> str:
    key = derive_key(passphrase, sealed.salt, sealed.params, pepper)
    try:
        return AESGCM(key).decrypt(sealed.nonce, sealed.ciphertext, associated).decode("utf-8")
    except InvalidTag:
        raise WrongPassphrase("That passphrase is not correct for this zone.") from None


def check_strength(passphrase: str, user_inputs: Sequence[str] = ()) -> dict:
    """Return {"ok", "score" (0-4), "message"} for a candidate passphrase."""
    from zxcvbn import zxcvbn

    if not passphrase:
        return {"ok": False, "score": 0, "message": "Enter a passphrase."}
    result = zxcvbn(passphrase[:128], user_inputs=list(user_inputs))
    score = int(result["score"])
    feedback = result.get("feedback") or {}
    hint = feedback.get("warning") or " ".join(feedback.get("suggestions") or [])
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        return {"ok": False, "score": min(score, 1),
                "message": "Use at least %d characters." % MIN_PASSPHRASE_LENGTH}
    if score < MIN_ZXCVBN_SCORE:
        return {"ok": False, "score": score, "message": "Too easy to guess. " + (hint or "Add more words.")}
    return {"ok": True, "score": score, "message": "Strong enough." if score == 3 else "Strong."}


def require_strong(passphrase: str, confirm: str, user_inputs: Sequence[str] = ()) -> None:
    if passphrase != confirm:
        raise WeakPassphrase("The passphrases don't match.")
    s = check_strength(passphrase, user_inputs)
    if not s["ok"]:
        raise WeakPassphrase(s["message"])


# ---- per-credential state (works on models.DnsCredential) ----------------------------
def sealed_of(cred) -> Sealed:
    return Sealed(ciphertext=cred.ciphertext, nonce=cred.nonce, salt=cred.salt,
                  params=KdfParams(cred.kdf_memory_kib, cred.kdf_time, cred.kdf_parallelism, cred.kdf_version))


def apply_sealed(cred, sealed: Sealed) -> None:
    cred.ciphertext, cred.nonce, cred.salt = sealed.ciphertext, sealed.nonce, sealed.salt
    cred.kdf_memory_kib, cred.kdf_time = sealed.params.memory_kib, sealed.params.time_cost
    cred.kdf_parallelism, cred.kdf_version = sealed.params.parallelism, sealed.params.version


def check_not_locked(cred, now: datetime) -> None:
    if cred.lockout_until and cred.lockout_until > now:
        raise LockedOut(cred.lockout_until)


def record_failure(cred, now: datetime) -> None:
    if cred.first_failed_at is None or now - cred.first_failed_at > FAILURE_WINDOW:
        cred.first_failed_at, cred.failed_unlocks = now, 0
    cred.failed_unlocks += 1
    if cred.failed_unlocks >= MAX_FAILURES:
        cred.lockout_until = now + LOCKOUT
        cred.failed_unlocks, cred.first_failed_at = 0, None


def record_success(cred, now: datetime) -> None:
    cred.failed_unlocks, cred.first_failed_at, cred.lockout_until = 0, None, None
    cred.last_used_at = now


def unlock(cred, passphrase: str, pepper: bytes, now: datetime) -> str:
    """Decrypt a stored token. Caller commits the session (failure counters change)."""
    check_not_locked(cred, now)
    try:
        token = unseal(sealed_of(cred), passphrase, aad(cred.zone_id, cred.id, cred.provider), pepper)
    except WrongPassphrase:
        record_failure(cred, now)
        raise
    record_success(cred, now)
    if sealed_of(cred).params != DEFAULT_PARAMS:  # upgrade old KDF parameters transparently
        apply_sealed(cred, seal(token, passphrase, aad(cred.zone_id, cred.id, cred.provider), pepper))
    return token


def store(cred, token: str, passphrase: str, pepper: bytes, now: Optional[datetime] = None) -> None:
    """(Re-)encrypt token into an existing, flushed credential row (cred.id must be set)."""
    if cred.id is None:
        raise VaultError("flush the credential before sealing so its id can be bound")
    apply_sealed(cred, seal(token, passphrase, aad(cred.zone_id, cred.id, cred.provider), pepper))
    cred.failed_unlocks, cred.first_failed_at, cred.lockout_until = 0, None, None
