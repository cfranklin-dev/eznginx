"""Issue/renew certificates in a background thread (DNS-01 via Cloudflare).

The decrypted Cloudflare token is passed to the thread as an argument, used, and
dropped when the thread ends. It is registered with the log redaction filter for the
duration, scrubbed from the step log, and never stored.

Steps:
 1. load or create the ACME account (key sealed with the server pepper)
 2. create the order with a NEW private key
 3. create _acme-challenge TXT records through Cloudflare
 4. wait until the zone's authoritative nameservers serve them
 5. answer the challenges and finalize
 6. ALWAYS delete the TXT records (finally)
 7. write the files and swap certs/<id>/current
 8. apply a new release (or reload nginx)
"""
from __future__ import annotations

import base64
import threading
import traceback
from dataclasses import dataclass
from datetime import timedelta
from typing import Callable, List, Optional, Tuple

from flask import Flask, current_app
from sqlalchemy import select

from .. import secretbox, settings
from ..audit import audit
from ..config import LE_PRODUCTION, LE_STAGING
from ..extensions import db
from ..logfilter import REDACTED, redact_while
from ..models import Certificate, CertJob, DnsZone
from ..timeutil import utcnow
from . import acme_client, keys, propagation, storage
from .providers import CloudflareTxtProvider, TxtProvider

PROPAGATION_TIMEOUT = 180.0
FINALIZE_TIMEOUT = 180.0


class JobBusy(Exception):
    pass


@dataclass
class Deps:
    """Factories that tests replace (fake ACME, fake DNS, local Pebble)."""
    acme_factory: Callable[..., acme_client.AcmeClient]
    provider_factory: Callable[[str, DnsZone], TxtProvider]
    wait_for_txt: Callable[..., None]


DEPS = Deps(
    acme_factory=acme_client.AcmeClient,
    provider_factory=lambda token, zone: CloudflareTxtProvider(token, zone.cf_zone_id),
    wait_for_txt=propagation.wait_for_txt,
)


# ---- ACME account -------------------------------------------------------------------
def acme_directory() -> Tuple[str, str]:
    override = current_app.config.get("EZ_ACME_DIRECTORY_URL")
    if override:
        return override, "custom"
    env = settings.get("acme_environment")
    return (LE_PRODUCTION, "production") if env == "production" else (LE_STAGING, "staging")


def load_account(env: str) -> Tuple[bytes, Optional[str]]:
    sealed = settings.get("acme_account_key:" + env)
    if sealed:
        key = secretbox.open_("acme-account", env, base64.b64decode(sealed))
    else:
        key = acme_client.new_account_key()
        settings.set_("acme_account_key:" + env,
                      base64.b64encode(secretbox.seal("acme-account", env, key)).decode("ascii"))
    return key, (settings.get("acme_account_url:" + env) or None)


# ---- job lifecycle ------------------------------------------------------------------
def start_job(cert: Certificate, token: str, kind: str, method: str, actor: str) -> int:
    return start_batch([cert], token, method, actor, kind=kind)[0]


def start_batch(certs: List[Certificate], token: str, method: str, actor: str,
                kind: Optional[str] = None) -> List[int]:
    """Queue one job per certificate and run them one after another in a single thread.

    Used by the renewal prompt: one zone unlock renews every due certificate in the zone.
    """
    busy = db.session.scalars(select(CertJob).where(
        CertJob.certificate_id.in_([c.id for c in certs]), CertJob.status.in_(("queued", "running")))).first()
    if busy is not None:
        raise JobBusy("A job for %s is already running." % ", ".join(busy.certificate.domains))
    job_ids = []
    for cert in certs:
        job = CertJob(certificate_id=cert.id, kind=kind or ("renew" if cert.issued else "issue"),
                      method=method, started_by=actor)
        db.session.add(job)
        if cert.issued:
            cert.status = "renewing"
        db.session.flush()
        job_ids.append(job.id)
    db.session.commit()
    for cert, job_id in zip(certs, job_ids):
        audit("cert.job_started", ", ".join(cert.domains), {"job": job_id, "method": method}, actor=actor)
    app = current_app._get_current_object()
    threading.Thread(target=_thread_main, args=(app, job_ids, token),
                     name="cert-jobs-%s" % "-".join(map(str, job_ids)), daemon=True).start()
    return job_ids


def _thread_main(app: Flask, job_ids: List[int], token: str) -> None:
    with app.app_context():
        with redact_while(token):
            for job_id in job_ids:
                try:
                    run_job(job_id, token)
                except Exception:  # last resort: never let a thread die silently
                    app.logger.error("certificate job %s crashed:\n%s", job_id, traceback.format_exc())
                    _mark_failed(job_id, "Internal error; see the admin container logs.")
            db.session.remove()
    del token


class _Log:
    def __init__(self, job: CertJob, token: str) -> None:
        self.job, self.token = job, token

    def __call__(self, msg: str) -> None:
        msg = msg.replace(self.token, REDACTED) if self.token else msg
        self.job.step_log = (self.job.step_log or "") + "%s  %s\n" % (utcnow().strftime("%H:%M:%S"), msg)
        db.session.commit()


def run_job(job_id: int, token: str) -> None:
    job = db.session.get(CertJob, job_id)
    cert = job.certificate
    zone = cert.zone
    log = _Log(job, token)
    job.status, job.started_at = "running", utcnow()
    db.session.commit()

    key_pem = keys.generate_key(cert.key_type)
    fullchain: Optional[str] = None
    try:
        directory, env = acme_directory()
        log("Using the %s ACME environment (%s)." % (env, directory))
        account_key, account_url = load_account(env)
        acme = DEPS.acme_factory(directory, account_key, account_url,
                                 current_app.config.get("EZ_ACME_CA_BUNDLE") or None)
        url = acme.ensure_account(settings.get("acme_email"))
        if url != account_url:
            settings.set_("acme_account_url:" + env, url)
            log("Registered the ACME account.")
        log("Creating an order for %s with a new %s key." % (", ".join(cert.domains), cert.key_type))
        pending = acme.new_order(cert.domains, key_pem)
        provider = DEPS.provider_factory(token, zone)
        created: List[Tuple[str, str]] = []
        try:
            for ch in pending.challenges:
                log("Creating TXT record %s." % ch.name)
                created.append((ch.name, provider.create(ch.name, ch.value)))
            if pending.challenges:
                ns = provider.nameservers()
                log("Waiting for %d nameserver(s) to serve the records." % len(ns))
                DEPS.wait_for_txt([(c.name, c.value) for c in pending.challenges], ns,
                                  timeout=PROPAGATION_TIMEOUT, log=log)
            log("Asking the CA to validate and issue.")
            fullchain = acme.complete(pending, timeout=FINALIZE_TIMEOUT)
        finally:
            for name, handle in created:
                try:
                    provider.delete(handle)
                    log("Deleted TXT record %s." % name)
                except Exception as exc:  # keep going: delete the rest
                    log("Could not delete TXT record %s (%s). Remove it in Cloudflare." % (name, exc))
            provider.close()
    except Exception as exc:
        _fail(job, cert, describe(exc), log)
        return

    serial, not_before, not_after, _sans = keys.parse_fullchain(fullchain)
    storage.write_certificate(current_app.config["EZ_CERTS_DIR"], cert.id, serial, fullchain, key_pem)
    del key_pem
    window = timedelta(days=settings.get_int("renewal_window_days"))
    cert.serial, cert.not_before, cert.not_after = serial, not_before, not_after
    cert.renewal_due_at, cert.status, cert.last_error = not_after - window, "valid", None
    log("Certificate issued: serial %s, valid until %s UTC." % (serial, not_after.strftime("%Y-%m-%d %H:%M")))

    from ..nginx import service

    try:
        log(service.reload_after_cert_change(job.started_by))
    except Exception as exc:
        job.warning = "The certificate was saved, but nginx was not updated: %s. Apply from the Releases page." % exc
        log(job.warning)
    job.status, job.finished_at = "succeeded", utcnow()
    db.session.commit()
    audit("cert.issued", ", ".join(cert.domains), {"job": job.id, "serial": serial,
                                                   "not_after": not_after.isoformat()}, actor=job.started_by)


def describe(exc: Exception) -> str:
    from acme import errors as acme_errors

    if isinstance(exc, acme_errors.ValidationError):
        details = []
        for authzr in exc.failed_authzrs:
            for ch in authzr.body.challenges:
                if ch.error is not None:
                    details.append("%s: %s" % (authzr.body.identifier.value, ch.error.detail or ch.error.typ))
        return "The CA could not validate the DNS records. " + "; ".join(details)
    if isinstance(exc, acme_errors.TimeoutError):
        return "The CA did not finish in time. Try again in a few minutes."
    return "%s" % exc or type(exc).__name__


def _fail(job: CertJob, cert: Certificate, message: str, log: Callable[[str], None]) -> None:
    log("Failed: " + message)
    now = utcnow()
    if cert.issued and cert.not_after > now:
        due = cert.renewal_due_at and cert.renewal_due_at <= now
        cert.status = "renewal_due" if due else "valid"
    else:
        cert.status = "failed" if not cert.issued else "expired"
    cert.last_error = message[:2000]
    job.status, job.error, job.finished_at = "failed", message[:2000], now
    db.session.commit()
    audit("cert.job_failed", ", ".join(cert.domains), {"job": job.id, "error": message[:500]},
          actor=job.started_by)


def _mark_failed(job_id: int, message: str) -> None:
    db.session.rollback()
    job = db.session.get(CertJob, job_id)
    if job is not None and not job.done:
        _fail(job, job.certificate, message, lambda m: None)


def mark_interrupted() -> None:
    """At start-up: jobs that were running when the container stopped have failed."""
    for job in db.session.scalars(select(CertJob).where(CertJob.status.in_(("queued", "running")))):
        _fail(job, job.certificate, "Interrupted by a restart of the admin container.", lambda m: None)
