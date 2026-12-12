"""Vault: round trip, every tamper case, lockout, KDF upgrades, strength, and no secrets in logs."""
import logging
from dataclasses import replace
from datetime import datetime, timedelta

import pytest

from eznginx import vault
from eznginx.logfilter import REDACTED, install_secret_filter, redact_while
from eznginx.models import DnsCredential

TOKEN = "cf-token-for-tests-" + "y" * 21  # pragma: allowlist secret
PASS = "tangerine orbit lantern 47"
PEPPER = b"p" * 64
AAD = vault.aad(1, 1, "cloudflare")
NOW = datetime(2026, 12, 1, 12, 0, 0)
FAST = vault.KdfParams(memory_kib=1024, time_cost=1, parallelism=1)


def test_round_trip_with_default_parameters():
    s = vault.seal(TOKEN, PASS, AAD, PEPPER)
    assert s.params == vault.DEFAULT_PARAMS and len(s.salt) == 16 and len(s.nonce) == 12
    assert TOKEN.encode() not in s.ciphertext
    assert vault.unseal(s, PASS, AAD, PEPPER) == TOKEN


def test_each_seal_uses_fresh_salt_and_nonce():
    a, b = vault.seal(TOKEN, PASS, AAD, PEPPER, FAST), vault.seal(TOKEN, PASS, AAD, PEPPER, FAST)
    assert a.salt != b.salt and a.nonce != b.nonce and a.ciphertext != b.ciphertext


@pytest.mark.parametrize("case", ["passphrase", "pepper", "zone", "credential", "provider", "params", "ciphertext"])
def test_tampering_fails(case):
    s = vault.seal(TOKEN, PASS, AAD, PEPPER, FAST)
    passphrase, pepper, aad = PASS, PEPPER, AAD
    if case == "passphrase":
        passphrase = PASS + "!"
    elif case == "pepper":
        pepper = b"q" * 64
    elif case == "zone":
        aad = vault.aad(2, 1, "cloudflare")
    elif case == "credential":
        aad = vault.aad(1, 2, "cloudflare")
    elif case == "provider":
        aad = vault.aad(1, 1, "other")
    elif case == "params":
        s = replace(s, params=replace(s.params, time_cost=2))
    else:
        s = replace(s, ciphertext=bytes([s.ciphertext[0] ^ 1]) + s.ciphertext[1:])
    with pytest.raises(vault.WrongPassphrase):
        vault.unseal(s, passphrase, aad, pepper)


def cred():
    c = DnsCredential(id=7, zone_id=3, provider="cloudflare", failed_unlocks=0)
    vault.store(c, TOKEN, PASS, PEPPER)
    return c


def test_store_and_unlock_credential():
    c = cred()
    assert vault.unlock(c, PASS, PEPPER, NOW) == TOKEN
    assert c.last_used_at == NOW


def test_store_requires_an_id():
    with pytest.raises(vault.VaultError):
        vault.store(DnsCredential(zone_id=1, provider="cloudflare"), TOKEN, PASS, PEPPER)


def test_lockout_after_five_failures_and_expiry():
    c = cred()
    for i in range(5):
        with pytest.raises(vault.WrongPassphrase):
            vault.unlock(c, "wrong passphrase %d" % i, PEPPER, NOW)
    with pytest.raises(vault.LockedOut):
        vault.unlock(c, PASS, PEPPER, NOW + timedelta(minutes=1))  # even the right one
    assert vault.unlock(c, PASS, PEPPER, NOW + timedelta(minutes=16)) == TOKEN


def test_failures_outside_the_window_do_not_accumulate():
    c = cred()
    for i in range(4):
        with pytest.raises(vault.WrongPassphrase):
            vault.unlock(c, "nope nope nope", PEPPER, NOW)
    with pytest.raises(vault.WrongPassphrase):
        vault.unlock(c, "nope nope nope", PEPPER, NOW + timedelta(minutes=20))
    assert c.lockout_until is None and c.failed_unlocks == 1


def test_old_kdf_parameters_are_upgraded_on_unlock():
    c = DnsCredential(id=7, zone_id=3, provider="cloudflare", failed_unlocks=0)
    vault.apply_sealed(c, vault.seal(TOKEN, PASS, vault.aad(3, 7, "cloudflare"), PEPPER, FAST))
    assert vault.unlock(c, PASS, PEPPER, NOW) == TOKEN
    assert vault.sealed_of(c).params == vault.DEFAULT_PARAMS
    assert vault.unlock(c, PASS, PEPPER, NOW) == TOKEN


@pytest.mark.parametrize("pw,ok", [
    ("short", False), ("password1234", False), ("aaaaaaaaaaaaaaaa", False), ("qwertyuiop123", False),
    ("tangerine orbit lantern 47", True),
])
def test_passphrase_strength(pw, ok):
    assert vault.check_strength(pw, ["example.com"])["ok"] is ok


def test_require_strong_checks_confirmation():
    with pytest.raises(vault.WeakPassphrase, match="don't match"):
        vault.require_strong(PASS, PASS + "x")
    vault.require_strong(PASS, PASS)


def test_secrets_never_reach_logs(caplog):
    install_secret_filter()
    log = logging.getLogger("eznginx.test")
    with caplog.at_level(logging.DEBUG):
        with redact_while(TOKEN, PASS):
            log.info("about to use %s with %s", TOKEN, PASS)
            log.warning("error: " + TOKEN)
            c = cred()
            vault.unlock(c, PASS, PEPPER, NOW)
    text = caplog.text
    assert TOKEN not in text and PASS not in text
    assert text.count(REDACTED) >= 3
