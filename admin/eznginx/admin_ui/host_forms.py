"""Proxy host form. All rules come from validators.py."""
from __future__ import annotations

from typing import Callable, Iterable, Optional

from flask_wtf import FlaskForm
from wtforms import (BooleanField, IntegerField, SelectChoice, SelectField, SelectMultipleField, StringField,
                     TextAreaField)
from wtforms.validators import Optional as Opt

from .. import validators as v

UPSTREAM_CHOICES = [
    SelectChoice("docker", "Docker service (on the eznginx-apps network)"),
    SelectChoice("host", "Service on this host machine"),
    SelectChoice("ip", "IP address"),
]
SCHEME_CHOICES = [SelectChoice("http"), SelectChoice("https")]
HTTPS_CHOICES = [
    SelectChoice("off", "HTTP only"),
    SelectChoice("on", "HTTP and HTTPS (no redirect)"),
    SelectChoice("redirect", "HTTPS, redirect HTTP to HTTPS (recommended)"),
]


class HostForm(FlaskForm):
    domain = StringField("Domain")
    aliases = TextAreaField("Other names (optional)")
    upstream_type = SelectField("Upstream type", choices=UPSTREAM_CHOICES, default="docker")
    upstream_scheme = SelectField("Upstream protocol", choices=SCHEME_CHOICES, default="http")
    upstream_host = StringField("Service name or IP")
    upstream_port = IntegerField("Port", validators=[Opt()])
    websockets = BooleanField("Allow WebSockets")
    max_body_mb = IntegerField("Maximum upload size (MB, 0 = no limit)", default=25, validators=[Opt()])
    https_mode = SelectField("HTTPS", choices=HTTPS_CHOICES, default="off")
    hsts = BooleanField("Send HSTS when redirecting (browsers will then insist on HTTPS)", default=True)
    hsts_preload = BooleanField("HSTS preload (only if you will submit to hstspreload.org)")
    enabled = BooleanField("Enabled", default=True)
    auth_required = BooleanField("Require sign-in through the login portal")
    allowed_users = SelectMultipleField("Allowed users", coerce=int, validate_choice=False)
    allowed_groups = SelectMultipleField("Allowed groups", coerce=int, validate_choice=False)

    def __init__(self, *args, taken_names: Iterable[str] = (),
                 has_certificate: Callable[[list], bool] = lambda names: False, **kwargs):
        super().__init__(*args, **kwargs)
        self.taken_names = set(taken_names)
        self.has_certificate = has_certificate
        self.clean: dict = {}

    def _check(self, field, fn, *args):
        try:
            return fn(*args)
        except v.Invalid as exc:
            field.errors = list(field.errors) + [str(exc)]
            return None

    def validate(self, extra_validators=None) -> bool:
        if not super().validate(extra_validators):
            return False
        domain = self._check(self.domain, v.normalize_domain, self.domain.data or "")
        aliases = self._check(self.aliases, v.parse_domain_list, self.aliases.data or "")
        kind = self._check(self.upstream_type, v.upstream_type, self.upstream_type.data)
        scheme = self._check(self.upstream_scheme, v.scheme, self.upstream_scheme.data)
        target = None
        if kind:
            port = self._check(self.upstream_port, v.port, self.upstream_port.data)
            if kind == "docker":
                host = self._check(self.upstream_host, v.docker_service, self.upstream_host.data or "")
            elif kind == "ip":
                host = self._check(self.upstream_host, v.ip_literal, self.upstream_host.data or "")
            else:
                host = ""
            if port is not None and host is not None:
                target = (host, port)
        body = self._check(self.max_body_mb, v.max_body_mb,
                           25 if self.max_body_mb.data is None else self.max_body_mb.data)
        if domain is not None and aliases is not None:
            aliases = [a for a in aliases if a != domain]
            clash = [n for n in [domain] + aliases if n in self.taken_names]
            if clash:
                self.domain.errors = list(self.domain.errors) + [
                    "Already used by another host: %s" % ", ".join(clash)]
            if len(aliases) + 1 > v.MAX_NAMES_PER_HOST:
                self.aliases.errors = list(self.aliases.errors) + ["Too many names."]
        mode = self._check(self.https_mode, v.https_mode, self.https_mode.data)
        if mode and mode != "off" and domain is not None and aliases is not None \
                and not self.has_certificate([domain] + aliases):
            self.https_mode.errors = list(self.https_mode.errors) + [
                "HTTPS needs a valid certificate covering all of this host's names. Request one first."]
        if self.auth_required.data and mode != "redirect":
            self.auth_required.errors = list(self.auth_required.errors) + [
                "Sign-in needs HTTPS with the redirect from HTTP: the portal's cookie is only sent over HTTPS."]
        if self.hsts_preload.data and not self.hsts.data:
            self.hsts_preload.errors = list(self.hsts_preload.errors) + ["Preload needs HSTS turned on."]
        if any(f.errors for f in self):
            return False
        assert target is not None
        self.clean = {
            "domain": domain, "aliases": aliases, "upstream_type": kind, "upstream_scheme": scheme,
            "upstream_host": target[0], "upstream_port": target[1], "websockets": bool(self.websockets.data),
            "max_body_mb": body, "https_mode": mode, "hsts": bool(self.hsts.data), "hsts_preload": bool(self.hsts_preload.data),
            "enabled": bool(self.enabled.data), "auth_required": bool(self.auth_required.data),
            "allowed_users": [int(x) for x in (self.allowed_users.data or [])],
            "allowed_groups": [int(x) for x in (self.allowed_groups.data or [])],
        }
        return True
