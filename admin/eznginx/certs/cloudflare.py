"""Cloudflare API client for DNS-01, accepting ONLY zone-scoped API Tokens.

Rules:
- Tokens are sent only as `Authorization: Bearer`. The Global API Key (X-Auth-Key /
  X-Auth-Email) is never used, and input shaped like one is refused before any request.
- A token is accepted only if it is active, can see exactly one zone (the right one),
  and can read DNS records there. Write access is proven when the TXT record is created.
- The token never appears in exceptions, logs or return values.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import httpx

API = "https://api.cloudflare.com/client/v4"
GLOBAL_KEY_RE = re.compile(r"^[0-9a-fA-F]{37}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-.]{20,255}$")
HOW_TO = ("Create one in the Cloudflare dashboard under My Profile → API Tokens → Create Token, "
          "with permissions Zone → DNS → Edit and Zone → Zone → Read, and Zone Resources set to "
          "only the zone you need.")


class TokenRejected(Exception):
    """The token is unsuitable. The message is safe to show to the admin."""


class CloudflareError(Exception):
    """Cloudflare could not be reached or returned an unexpected error."""


@dataclass
class Zone:
    id: str
    name: str
    name_servers: List[str] = field(default_factory=list)


def check_token_format(token: str) -> str:
    token = (token or "").strip()
    if not token:
        raise TokenRejected("Enter a Cloudflare API token.")
    if GLOBAL_KEY_RE.match(token):
        raise TokenRejected("That looks like a Cloudflare Global API Key, which eznginx never accepts "
                            "because it can control your whole account. Use a scoped API Token instead. " + HOW_TO)
    if not TOKEN_RE.match(token):
        raise TokenRejected("That doesn't look like a Cloudflare API token. " + HOW_TO)
    return token


class CloudflareClient:
    def __init__(self, token: str, base_url: str = API, timeout: float = 15.0,
                 transport: Optional[httpx.BaseTransport] = None) -> None:
        self._http = httpx.Client(
            base_url=base_url, timeout=timeout, transport=transport,
            headers={"Authorization": "Bearer " + token, "User-Agent": "eznginx"},
        )

    def __enter__(self) -> "CloudflareClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def _call(self, method: str, path: str, **kwargs: Any) -> Tuple[int, Dict[str, Any]]:
        try:
            resp = self._http.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise CloudflareError("Could not reach Cloudflare (%s)." % type(exc).__name__) from None
        try:
            body = resp.json()
        except ValueError:
            body = {}
        return resp.status_code, body if isinstance(body, dict) else {}

    @staticmethod
    def _errors(body: Dict[str, Any]) -> str:
        msgs = ["%s (%s)" % (e.get("message", "error"), e.get("code", "?"))
                for e in body.get("errors") or [] if isinstance(e, dict)]
        return "; ".join(msgs) or "unknown error"

    def _ok(self, method: str, path: str, **kwargs: Any) -> Dict[str, Any]:
        status, body = self._call(method, path, **kwargs)
        if status >= 400 or not body.get("success"):
            raise CloudflareError("Cloudflare %s %s failed: HTTP %d, %s" % (method, path.split("?")[0], status,
                                                                          self._errors(body)))
        return body

    # ---- API calls ----------------------------------------------------------------
    def verify_user_token(self) -> Optional[Dict[str, Any]]:
        status, body = self._call("GET", "/user/tokens/verify")
        return body.get("result") if status == 200 and body.get("success") else None

    def verify_account_token(self, account_id: str) -> Optional[Dict[str, Any]]:
        status, body = self._call("GET", "/accounts/%s/tokens/verify" % account_id)
        return body.get("result") if status == 200 and body.get("success") else None

    def list_zones(self) -> Tuple[List[Dict[str, Any]], int]:
        status, body = self._call("GET", "/zones", params={"per_page": 50})
        if status >= 400 or not body.get("success"):
            return [], -1
        zones = body.get("result") or []
        total = (body.get("result_info") or {}).get("total_count", len(zones))
        return zones, int(total)

    def get_zone(self, zone_id: str) -> Dict[str, Any]:
        return self._ok("GET", "/zones/%s" % zone_id).get("result") or {}

    def can_read_dns(self, zone_id: str) -> bool:
        status, body = self._call("GET", "/zones/%s/dns_records" % zone_id, params={"per_page": 1})
        return status == 200 and bool(body.get("success"))

    def create_txt(self, zone_id: str, name: str, content: str, ttl: int = 60) -> str:
        body = self._ok("POST", "/zones/%s/dns_records" % zone_id,
                        json={"type": "TXT", "name": name, "content": content, "ttl": ttl,
                              "comment": "eznginx ACME challenge (temporary)"})
        return str(body["result"]["id"])

    def delete_record(self, zone_id: str, record_id: str) -> None:
        self._ok("DELETE", "/zones/%s/dns_records/%s" % (zone_id, record_id))


def validate_token(token: str, expected_zone: Optional[str] = None,
                   client: Optional[CloudflareClient] = None) -> Zone:
    """Check a token against every rule; return the single zone it can access."""
    token = check_token_format(token)
    owns_client = client is None
    client = client or CloudflareClient(token)
    try:
        verified = client.verify_user_token()
        zones, total = client.list_zones()
        if verified is None and zones:
            # Account-owned tokens verify under /accounts/<id>/tokens/verify.
            account_id = ((zones[0].get("account") or {}).get("id") or "")
            if re.match(r"^[0-9a-f]{32}$", account_id):
                verified = client.verify_account_token(account_id)
        if verified is None:
            raise TokenRejected("Cloudflare did not accept this token. Check that you copied all of it. " + HOW_TO)
        if verified.get("status") != "active":
            raise TokenRejected("This token is %s, not active. Create a new one. %s"
                                % (verified.get("status", "not active"), HOW_TO))
        if total <= 0:
            raise TokenRejected("This token can't see any zones. Give it Zone → Zone → Read for your zone.")
        if total > 1:
            target = expected_zone or "a single zone"
            raise TokenRejected("This token can access %d zones; create one limited to %s. %s"
                                % (total, target, HOW_TO))
        z = zones[0]
        zone = Zone(id=str(z.get("id", "")), name=str(z.get("name", "")).lower(),
                    name_servers=[str(n).lower() for n in z.get("name_servers") or []])
        if not re.match(r"^[0-9a-f]{32}$", zone.id) or not zone.name:
            raise CloudflareError("Cloudflare returned an unexpected zone record.")
        if expected_zone and zone.name != expected_zone:
            raise TokenRejected("This token is for %s, but these domains are in %s." % (zone.name, expected_zone))
        if not client.can_read_dns(zone.id):
            raise TokenRejected("This token can't read DNS records in %s. Give it Zone → DNS → Edit." % zone.name)
        return zone
    finally:
        if owns_client:
            client.close()
