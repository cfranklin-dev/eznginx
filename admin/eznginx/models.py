"""Database models. Every model change needs an Alembic migration in the same commit.

Timestamps are naive UTC (see timeutil.utcnow). Secrets are never stored in plaintext:
passwords are Argon2id hashes, session tokens are SHA-256 hashes, and TOTP secrets are
sealed with secretbox.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Optional

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, LargeBinary, String, Table, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .extensions import db
from .timeutil import utcnow


class AdminUser(db.Model):
    __tablename__ = "admin_user"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    totp_secret_sealed: Mapped[Optional[bytes]] = mapped_column(LargeBinary)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_last_step: Mapped[int] = mapped_column(Integer, default=0)  # replay protection
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime)

    sessions: Mapped[list["AdminSession"]] = relationship(
        back_populates="admin", cascade="all, delete-orphan"
    )


class AdminSession(db.Model):
    __tablename__ = "admin_session"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)  # sha256 hex, never the raw token
    admin_id: Mapped[int] = mapped_column(ForeignKey("admin_user.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(255), default="")

    admin: Mapped[AdminUser] = relationship(back_populates="sessions")


class Setting(db.Model):
    __tablename__ = "setting"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")


class AuditLog(db.Model):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(255), default="")
    details_json: Mapped[str] = mapped_column(Text, default="{}")

    @property
    def details(self) -> Any:
        return json.loads(self.details_json or "{}")


class ProxyHost(db.Model):
    """One public site proxied to one upstream. Served over plain HTTP unless HTTPS is turned on."""
    __tablename__ = "proxy_host"

    id: Mapped[int] = mapped_column(primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), unique=True)
    aliases_json: Mapped[str] = mapped_column(Text, default="[]")
    upstream_type: Mapped[str] = mapped_column(String(16))           # docker | host | ip
    upstream_scheme: Mapped[str] = mapped_column(String(8), default="http")
    upstream_host: Mapped[str] = mapped_column(String(253), default="")  # '' for type host
    upstream_port: Mapped[int] = mapped_column(Integer)
    websockets: Mapped[bool] = mapped_column(Boolean, default=False)
    max_body_mb: Mapped[int] = mapped_column(Integer, default=25)
    # off = HTTP only (default) | on = HTTP and HTTPS | redirect = HTTP -> HTTPS.
    # HTTPS modes are only rendered when a usable certificate covers every name.
    https_mode: Mapped[str] = mapped_column(String(8), default="off", server_default="off")
    hsts: Mapped[bool] = mapped_column(Boolean, default=True)              # redirect mode only
    hsts_preload: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # Per-app login (auth portal). Empty allow-lists mean "any portal user".
    auth_required: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    allowed_users: Mapped[list["PortalUser"]] = relationship(secondary="host_allowed_user", order_by="PortalUser.username")
    allowed_groups: Mapped[list["PortalGroup"]] = relationship(secondary="host_allowed_group", order_by="PortalGroup.name")

    @property
    def aliases(self) -> list:
        return json.loads(self.aliases_json or "[]")

    @aliases.setter
    def aliases(self, value: list) -> None:
        self.aliases_json = json.dumps(list(value))

    @property
    def names(self) -> list:
        return [self.domain] + self.aliases

    @property
    def upstream_label(self) -> str:
        if self.upstream_type == "host":
            return "%s://host:%d" % (self.upstream_scheme, self.upstream_port)
        host = "[%s]" % self.upstream_host if ":" in self.upstream_host else self.upstream_host
        return "%s://%s:%d" % (self.upstream_scheme, host, self.upstream_port)


class DnsZone(db.Model):
    """A Cloudflare zone (for example example.com). 'Domain' in the passphrase sense."""
    __tablename__ = "dns_zone"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(253), unique=True)
    cf_zone_id: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Certificate(db.Model):
    """A Let's Encrypt certificate. Files live in <certs>/<id>/current/{fullchain,privkey}.pem."""
    __tablename__ = "certificate"

    id: Mapped[int] = mapped_column(primary_key=True)
    zone_id: Mapped[Optional[int]] = mapped_column(ForeignKey("dns_zone.id", ondelete="RESTRICT"), index=True)
    domains_json: Mapped[str] = mapped_column(Text, default="[]")
    key_type: Mapped[str] = mapped_column(String(16), default="ecdsa-p256")
    # pending | valid | renewal_due | renewing | failed | expired
    status: Mapped[str] = mapped_column(String(16), default="pending")
    serial: Mapped[Optional[str]] = mapped_column(String(64))
    not_before: Mapped[Optional[datetime]] = mapped_column(DateTime)
    not_after: Mapped[Optional[datetime]] = mapped_column(DateTime)
    renewal_due_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    last_error: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    zone: Mapped[Optional[DnsZone]] = relationship()

    @property
    def domains(self) -> list:
        return json.loads(self.domains_json or "[]")

    @domains.setter
    def domains(self, value: list) -> None:
        self.domains_json = json.dumps(list(value))

    @property
    def issued(self) -> bool:
        return self.serial is not None and self.not_after is not None


class Release(db.Model):
    """A rendered NGINX config release and the outcome of applying it."""
    __tablename__ = "release"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)  # YYYYMMDDTHHMMSSZ-xxxxxx
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    created_by: Mapped[str] = mapped_column(String(64))
    host_count: Mapped[int] = mapped_column(Integer, default=0)
    diff: Mapped[str] = mapped_column(Text, default="")
    result: Mapped[str] = mapped_column(String(16), default="pending")  # pending | applied | failed
    error: Mapped[Optional[str]] = mapped_column(Text)
    output: Mapped[str] = mapped_column(Text, default="")


class DnsCredential(db.Model):
    """A Cloudflare token for one zone, encrypted with that zone's passphrase (vault.py)."""
    __tablename__ = "dns_credential"

    id: Mapped[int] = mapped_column(primary_key=True)
    zone_id: Mapped[int] = mapped_column(ForeignKey("dns_zone.id", ondelete="CASCADE"), unique=True)
    provider: Mapped[str] = mapped_column(String(16), default="cloudflare")
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, default=b"")
    nonce: Mapped[bytes] = mapped_column(LargeBinary, default=b"")
    salt: Mapped[bytes] = mapped_column(LargeBinary, default=b"")
    kdf_memory_kib: Mapped[int] = mapped_column(Integer, default=0)
    kdf_time: Mapped[int] = mapped_column(Integer, default=0)
    kdf_parallelism: Mapped[int] = mapped_column(Integer, default=0)
    kdf_version: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    failed_unlocks: Mapped[int] = mapped_column(Integer, default=0)
    first_failed_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    lockout_until: Mapped[Optional[datetime]] = mapped_column(DateTime)

    zone: Mapped[DnsZone] = relationship(backref=db.backref("credential", uselist=False))


class CertJob(db.Model):
    """One issue/renew run. The step log is shown to admins and never contains secrets."""
    __tablename__ = "cert_job"

    id: Mapped[int] = mapped_column(primary_key=True)
    certificate_id: Mapped[int] = mapped_column(ForeignKey("certificate.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(8))            # issue | renew
    method: Mapped[str] = mapped_column(String(16))         # passphrase | token
    started_by: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued | running | succeeded | failed
    step_log: Mapped[str] = mapped_column(Text, default="")
    error: Mapped[Optional[str]] = mapped_column(Text)
    warning: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime)

    certificate: Mapped[Certificate] = relationship(
        backref=db.backref("jobs", cascade="all, delete-orphan", passive_deletes=True))

    @property
    def done(self) -> bool:
        return self.status in ("succeeded", "failed")


# ---- auth portal (per-app login) ------------------------------------------------------
portal_membership = Table(
    "portal_membership", db.metadata,
    Column("user_id", ForeignKey("portal_user.id", ondelete="CASCADE"), primary_key=True),
    Column("group_id", ForeignKey("portal_group.id", ondelete="CASCADE"), primary_key=True),
)
host_allowed_user = Table(
    "host_allowed_user", db.metadata,
    Column("host_id", ForeignKey("proxy_host.id", ondelete="CASCADE"), primary_key=True),
    Column("user_id", ForeignKey("portal_user.id", ondelete="CASCADE"), primary_key=True),
)
host_allowed_group = Table(
    "host_allowed_group", db.metadata,
    Column("host_id", ForeignKey("proxy_host.id", ondelete="CASCADE"), primary_key=True),
    Column("group_id", ForeignKey("portal_group.id", ondelete="CASCADE"), primary_key=True),
)


class PortalUser(db.Model):
    """An end user who signs in to protected apps. Separate from AdminUser."""
    __tablename__ = "portal_user"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    totp_secret_sealed: Mapped[Optional[bytes]] = mapped_column(LargeBinary)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_required: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_last_step: Mapped[int] = mapped_column(Integer, default=0)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime)

    groups: Mapped[list["PortalGroup"]] = relationship(secondary=portal_membership, back_populates="users",
                                                       order_by="PortalGroup.name")
    sessions: Mapped[list["PortalSession"]] = relationship(back_populates="user", cascade="all, delete-orphan",
                                                           passive_deletes=True)


class PortalGroup(db.Model):
    __tablename__ = "portal_group"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    users: Mapped[list[PortalUser]] = relationship(secondary=portal_membership, back_populates="groups",
                                                   order_by="PortalUser.username")


class PortalSession(db.Model):
    """A signed-in portal user. Only the SHA-256 of the cookie token is stored."""
    __tablename__ = "portal_session"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("portal_user.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(255), default="")

    user: Mapped[PortalUser] = relationship(back_populates="sessions")
