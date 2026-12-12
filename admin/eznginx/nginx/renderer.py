"""Render the database into a self-contained NGINX release directory.

    releases/<id>/nginx.conf
    releases/<id>/conf.d/host-<host-id>.conf

Every value is re-validated here (validators.py) even though the forms already did,
so nothing unvalidated can ever reach a template.

Hosts are served over plain HTTP unless their `https_mode` is "on" (HTTP and HTTPS) or
"redirect" (HTTP -> HTTPS). An HTTPS host without a usable certificate is left out and
reported as "awaiting certificate"; it is never silently downgraded to plain HTTP.

The renderer never touches the `current`/`previous` symlinks; the agent owns those.
"""
from __future__ import annotations

import difflib
import os
import re
import secrets
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from .. import validators as v
from ..models import Certificate, ProxyHost

TEMPLATES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
RELEASE_ID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$")
PLACEHOLDER_DIR = "<RELEASE_DIR>"
PLACEHOLDER_ID = "<RELEASE_ID>"

_env = Environment(
    loader=FileSystemLoader(TEMPLATES),
    undefined=StrictUndefined,
    autoescape=False,          # NGINX config, not HTML; safety comes from validators
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)


class RenderError(Exception):
    pass


@dataclass
class HostContext:
    id: int
    server_names: List[str]
    upstream_type: str
    upstream_scheme: str
    upstream_host: str
    upstream_target: str
    upstream_label: str
    websockets: bool
    max_body_mb: int
    https_mode: str
    hsts: bool
    hsts_preload: bool
    cert_dir: str            # "" when https_mode is "off"
    auth_required: bool = False
    auth_domain: str = ""


@dataclass
class AuthSettings:
    """The login portal: served at `domain`, session cookie set on `cookie_domain`."""
    domain: str
    cookie_domain: str


@dataclass
class RenderResult:
    release_id: str
    files: Dict[str, str]
    included: List[ProxyHost] = field(default_factory=list)
    awaiting: List[ProxyHost] = field(default_factory=list)          # no usable certificate
    blocked: List[Tuple[ProxyHost, str]] = field(default_factory=list)  # protected, can't be served yet
    portal_ready: bool = False
    portal_problem: str = ""


def new_release_id(now: Optional[datetime] = None) -> str:
    now = now or datetime.now(timezone.utc)
    return now.strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)


# ---- certificates ---------------------------------------------------------------
def cert_dir(certs_dir: str, cert: Certificate) -> str:
    return os.path.join(certs_dir, str(int(cert.id)), "current")


def cert_usable(cert: Certificate, certs_dir: str, now: datetime) -> bool:
    if not cert.issued or cert.not_after is None or cert.not_after <= now:
        return False
    return cert_files_exist(cert_dir(certs_dir, cert))


def cert_files_exist(d: str) -> bool:
    return os.path.isfile(os.path.join(d, "fullchain.pem")) and os.path.isfile(os.path.join(d, "privkey.pem"))


def find_certificate(names: Sequence[str], certs: Sequence[Certificate], certs_dir: str,
                     now: datetime) -> Optional[Certificate]:
    """The usable certificate covering all names that expires last, or None."""
    best = None
    for cert in certs:
        if cert_usable(cert, certs_dir, now) and v.all_covered(cert.domains, names):
            if best is None or cert.not_after > best.not_after:
                best = cert
    return best


# ---- context ----------------------------------------------------------------------
def _host_context(h: ProxyHost, cert: Optional[Certificate], certs_dir: str, auth_domain: str = "") -> HostContext:
    try:
        mode = v.https_mode(h.https_mode)
        names = [v.normalize_domain(n) for n in h.names]
        kind = v.upstream_type(h.upstream_type)
        scheme = v.scheme(h.upstream_scheme)
        host, port = v.upstream(kind, h.upstream_host, h.upstream_port)
        body = v.max_body_mb(h.max_body_mb)
    except v.Invalid as exc:
        raise RenderError("host %s has invalid data: %s" % (h.domain, exc)) from exc
    if kind == "docker":
        target = "%s:%d" % (host, port)
    elif kind == "host":
        target = "host.docker.internal:%d" % port
    else:
        target = ("[%s]:%d" % (host, port)) if ":" in host else ("%s:%d" % (host, port))
    if (mode == "off") != (cert is None):
        raise RenderError("host %s: HTTPS mode and certificate don't match" % h.domain)
    cdir = cert_dir(certs_dir, cert) if cert is not None else ""
    checks = [(target, "upstream")] + [(n, "domain") for n in names]
    if cdir:
        checks.append((cdir, "certificate path"))
    for value, what in checks:
        v.assert_safe(value, what)
    hsts = bool(h.hsts) and mode == "redirect"
    return HostContext(
        id=int(h.id), server_names=names, upstream_type=kind, upstream_scheme=scheme,
        upstream_host=host, upstream_target=target, upstream_label=h.upstream_label,
        websockets=bool(h.websockets), max_body_mb=body, https_mode=mode, hsts=hsts,
        hsts_preload=hsts and bool(h.hsts_preload), cert_dir=cdir,
        auth_required=bool(h.auth_required), auth_domain=auth_domain if h.auth_required else "",
    )


def _portal(auth: Optional[AuthSettings], certs: Sequence[Certificate], certs_dir: str,
            now: datetime) -> Tuple[Optional[Dict[str, str]], str]:
    """Validated portal context, or (None, reason it can't be served)."""
    if auth is None or not auth.domain:
        return None, "Set the login portal domain in Settings."
    try:
        domain = v.normalize_domain(auth.domain, allow_wildcard=False)
        cookie = v.normalize_domain(auth.cookie_domain, allow_wildcard=False)
    except v.Invalid as exc:
        raise RenderError("login portal settings are invalid: %s" % exc) from exc
    if not v.in_zone(domain, cookie):
        raise RenderError("the login portal domain must be inside the cookie domain")
    cert = find_certificate([domain], certs, certs_dir, now)
    if cert is None:
        return None, "Request a certificate for the login portal domain %s." % domain
    cdir = cert_dir(certs_dir, cert)
    v.assert_safe(cdir, "certificate path")
    return {"domain": domain, "cookie_domain": cookie, "cert_dir": cdir}, ""


def render(hosts: Sequence[ProxyHost], certs: Sequence[Certificate], releases_dir: str,
           certs_dir: str, release_id: Optional[str] = None, now: Optional[datetime] = None,
           auth: Optional[AuthSettings] = None) -> RenderResult:
    release_id = release_id or new_release_id()
    if not RELEASE_ID_RE.match(release_id):
        raise RenderError("invalid release id")
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    release_dir = os.path.join(os.path.abspath(releases_dir), release_id)
    v.assert_safe(release_dir, "release directory")

    result = RenderResult(release_id=release_id, files={})
    result.files["nginx.conf"] = _env.get_template("nginx.conf.j2").render(
        release_id=release_id, release_dir=release_dir)
    host_tpl = _env.get_template("host.conf.j2")
    portal, result.portal_problem = _portal(auth, certs, certs_dir, now)
    if portal is not None:
        result.portal_ready = True
        result.files["conf.d/auth-portal.conf"] = _env.get_template("auth_portal.conf.j2").render(a=portal)
    for h in sorted(hosts, key=lambda x: x.id):
        if not h.enabled:
            continue
        try:
            names = [v.normalize_domain(n) for n in h.names]
        except v.Invalid as exc:
            raise RenderError("host %s has invalid data: %s" % (h.domain, exc)) from exc
        try:
            mode = v.https_mode(h.https_mode)
        except v.Invalid as exc:
            raise RenderError("host %s has invalid data: %s" % (h.domain, exc)) from exc
        cert = None
        if mode != "off":
            cert = find_certificate(names, certs, certs_dir, now)
            if cert is None:
                result.awaiting.append(h)
                continue
        if h.auth_required and mode != "redirect":
            # The portal cookie is Secure, so sign-in only works over HTTPS.
            result.blocked.append((h, "Sign-in needs HTTPS with the redirect from HTTP turned on."))
            continue
        if h.auth_required:
            if portal is None:
                result.blocked.append((h, result.portal_problem))
                continue
            outside = [n for n in names if not v.in_zone(n, portal["cookie_domain"])]
            if outside:
                result.blocked.append((h, "%s is not under the portal cookie domain %s."
                                       % (", ".join(outside), portal["cookie_domain"])))
                continue
        ctx = _host_context(h, cert, certs_dir, portal["domain"] if portal else "")
        result.files["conf.d/host-%d.conf" % ctx.id] = host_tpl.render(h=ctx)
        result.included.append(h)
    return result


# ---- release directories ----------------------------------------------------------
def current_release_id(releases_dir: str) -> Optional[str]:
    try:
        target = os.readlink(os.path.join(releases_dir, "current"))
    except OSError:
        return None
    return target if (RELEASE_ID_RE.match(target) or target == "bootstrap") else None


def previous_release_id(releases_dir: str) -> Optional[str]:
    try:
        target = os.readlink(os.path.join(releases_dir, "previous"))
    except OSError:
        return None
    return target if (RELEASE_ID_RE.match(target) or target == "bootstrap") else None


def read_release(releases_dir: str, release_id: Optional[str]) -> Dict[str, str]:
    files: Dict[str, str] = {}
    if not release_id:
        return files
    base = os.path.join(releases_dir, release_id)
    for root, _dirs, names in os.walk(base):
        for name in names:
            if not name.endswith(".conf"):
                continue
            path = os.path.join(root, name)
            with open(path, encoding="utf-8") as fh:
                files[os.path.relpath(path, base)] = fh.read()
    return files


def write_release(releases_dir: str, result: RenderResult) -> str:
    final = os.path.join(releases_dir, result.release_id)
    tmp = os.path.join(releases_dir, ".tmp-" + result.release_id)
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(os.path.join(tmp, "conf.d"), mode=0o755)
    for rel, content in result.files.items():
        path = os.path.join(tmp, rel)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(path, 0o644)
    os.rename(tmp, final)
    return final


def prune_releases(releases_dir: str, keep: int) -> List[str]:
    """Delete old rendered releases, never touching current, previous or bootstrap."""
    protected = {current_release_id(releases_dir), previous_release_id(releases_dir), "bootstrap"}
    ids = sorted((d for d in os.listdir(releases_dir) if RELEASE_ID_RE.match(d)), reverse=True)
    removed = []
    for rid in ids[keep:]:
        if rid in protected:
            continue
        shutil.rmtree(os.path.join(releases_dir, rid), ignore_errors=True)
        removed.append(rid)
    return removed


# ---- diffs ------------------------------------------------------------------------
def _normalize(text: str, releases_dir: str, release_id: Optional[str]) -> str:
    if not release_id:
        return text
    text = text.replace(os.path.join(os.path.abspath(releases_dir), release_id), PLACEHOLDER_DIR)
    return text.replace(release_id, PLACEHOLDER_ID)


def diff_releases(releases_dir: str, old_id: Optional[str], old: Dict[str, str],
                  new_id: str, new: Dict[str, str]) -> Tuple[str, int]:
    """Unified diff with release-specific paths/IDs masked. Returns (diff, files_changed)."""
    chunks: List[str] = []
    changed = 0
    for name in sorted(set(old) | set(new)):
        a = _normalize(old.get(name, ""), releases_dir, old_id)
        b = _normalize(new.get(name, ""), releases_dir, new_id)
        if a == b:
            continue
        changed += 1
        chunks.extend(difflib.unified_diff(
            a.splitlines(keepends=True), b.splitlines(keepends=True),
            fromfile=("a/" + name) if name in old else "/dev/null",
            tofile=("b/" + name) if name in new else "/dev/null",
        ))
    return "".join(chunks), changed
