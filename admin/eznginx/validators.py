"""Pure validation functions shared by the forms AND the NGINX renderer.

Every value that ends up in NGINX config passes through here twice: once when the form
is submitted, and again when the release is rendered. Each function returns the
normalised value or raises Invalid with a message suitable for the UI.
"""
from __future__ import annotations

import ipaddress
import re
import string
from typing import Iterable, List, Optional, Sequence, Tuple

import idna

UPSTREAM_TYPES = ("docker", "host", "ip")
SCHEMES = ("http", "https")
# How a host is served: plain HTTP only (default), HTTP and HTTPS side by side, or HTTPS
# with port 80 redirecting to it. The last two need a certificate covering the host.
HTTPS_MODES = ("off", "on", "redirect")
KEY_TYPES = ("ecdsa-p256", "rsa-2048")

# Characters that could break out of an NGINX directive or start a variable/comment.
FORBIDDEN_CHARS = frozenset(';{}#$"\'\\`') | frozenset(string.whitespace)
LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
DOCKER_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_.-]{0,62})$")
MAX_DOMAIN_LENGTH = 253
MAX_NAMES_PER_HOST = 20
MAX_NAMES_PER_CERT = 50
MAX_BODY_MB = 10240


class Invalid(ValueError):
    pass


def assert_safe(value: str, what: str = "value") -> str:
    """Last line of defence: refuse any string that could inject NGINX syntax."""
    if not isinstance(value, str) or not value:
        raise Invalid("%s must not be empty" % what)
    if any(c in FORBIDDEN_CHARS for c in value) or not value.isprintable():
        raise Invalid("%s contains characters that are not allowed" % what)
    return value


def normalize_domain(value: str, allow_wildcard: bool = True) -> str:
    """Return the lower-case ASCII (IDNA) form of a hostname, optionally '*.'-prefixed."""
    if not isinstance(value, str):
        raise Invalid("Enter a domain name.")
    raw = value.strip().rstrip(".").lower()
    if not raw:
        raise Invalid("Enter a domain name.")
    wildcard = raw.startswith("*.")
    if wildcard:
        if not allow_wildcard:
            raise Invalid("Wildcard domains are not allowed here.")
        raw = raw[2:]
    if "*" in raw:
        raise Invalid("A wildcard is only allowed as the first label, like *.example.com.")
    if any(c in FORBIDDEN_CHARS for c in raw) or "/" in raw or ":" in raw or "@" in raw:
        raise Invalid("%r is not a valid domain name." % value.strip())
    try:
        ascii_name = idna.encode(raw, uts46=True).decode("ascii")
    except (idna.IDNAError, UnicodeError, ValueError):
        raise Invalid("%r is not a valid domain name." % value.strip()) from None
    labels = ascii_name.split(".")
    if len(labels) < 2 or (wildcard and len(labels) < 2):
        raise Invalid("Use a full domain name, like app.example.com.")
    if not all(LABEL_RE.match(label) for label in labels):
        raise Invalid("%r is not a valid domain name." % value.strip())
    if labels[-1].isdigit():
        raise Invalid("IP addresses are not domain names.")
    result = ("*." if wildcard else "") + ascii_name
    if len(result) > MAX_DOMAIN_LENGTH:
        raise Invalid("Domain names can be at most 253 characters.")
    return assert_safe(result, "domain")


def parse_domain_list(text: str, allow_wildcard: bool = True, max_items: int = MAX_NAMES_PER_HOST,
                      allow_empty: bool = True) -> List[str]:
    """Split on commas, spaces or newlines; normalise and de-duplicate (order kept)."""
    parts = [p for p in re.split(r"[\s,]+", text or "") if p]
    out: List[str] = []
    for p in parts:
        d = normalize_domain(p, allow_wildcard)
        if d not in out:
            out.append(d)
    if not out and not allow_empty:
        raise Invalid("Enter at least one domain name.")
    if len(out) > max_items:
        raise Invalid("At most %d domain names are allowed." % max_items)
    return out


def docker_service(value: str) -> str:
    v = (value or "").strip().lower()
    if not DOCKER_NAME_RE.match(v):
        raise Invalid("Use the container or service name as Docker knows it "
                      "(letters, digits, '.', '-', '_'; up to 63 characters).")
    return assert_safe(v, "service name")


def port(value) -> int:
    try:
        p = int(value)
    except (TypeError, ValueError):
        raise Invalid("Enter a port number.") from None
    if not 1 <= p <= 65535:
        raise Invalid("Ports range from 1 to 65535.")
    return p


def scheme(value: str) -> str:
    if value not in SCHEMES:
        raise Invalid("Choose http or https.")
    return value


def https_mode(value: str) -> str:
    if value not in HTTPS_MODES:
        raise Invalid("Choose HTTP only, HTTP and HTTPS, or redirect to HTTPS.")
    return value


def upstream_type(value: str) -> str:
    if value not in UPSTREAM_TYPES:
        raise Invalid("Choose an upstream type.")
    return value


def ip_literal(value: str) -> str:
    try:
        ip = ipaddress.ip_address((value or "").strip().strip("[]"))
    except ValueError:
        raise Invalid("Enter an IPv4 or IPv6 address.") from None
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved:
        raise Invalid("That address can't be used as an upstream (loopback, link-local, "
                      "multicast or reserved).")
    return assert_safe(ip.compressed, "IP address")


def upstream(kind: str, host: Optional[str], port_value) -> Tuple[str, int]:
    """Validate an upstream target; returns (host, port). host is '' for kind='host'."""
    kind = upstream_type(kind)
    p = port(port_value)
    if kind == "docker":
        return docker_service(host or ""), p
    if kind == "ip":
        return ip_literal(host or ""), p
    return "", p


def max_body_mb(value) -> int:
    try:
        v = int(value)
    except (TypeError, ValueError):
        raise Invalid("Enter a size in megabytes.") from None
    if not 0 <= v <= MAX_BODY_MB:
        raise Invalid("Use 0 (no limit) up to %d MB." % MAX_BODY_MB)
    return v


def key_type(value: str) -> str:
    if value not in KEY_TYPES:
        raise Invalid("Choose a key type.")
    return value


def zone_name(value: str) -> str:
    return normalize_domain(value, allow_wildcard=False)


def in_zone(domain: str, zone: str) -> bool:
    """True if domain (possibly *.x) is the zone apex or inside the zone."""
    base = domain[2:] if domain.startswith("*.") else domain
    return base == zone or base.endswith("." + zone)


def cert_covers(cert_names: Iterable[str], name: str) -> bool:
    """True if a certificate with these SANs is valid for `name` (one-level wildcards)."""
    names = set(cert_names)
    if name in names:
        return True
    if name.startswith("*."):
        return False  # a wildcard host needs a wildcard SAN, which the exact check handled
    parent = name.split(".", 1)[1] if "." in name else ""
    return bool(parent) and ("*." + parent) in names


def all_covered(cert_names: Sequence[str], names: Sequence[str]) -> bool:
    return all(cert_covers(cert_names, n) for n in names)
