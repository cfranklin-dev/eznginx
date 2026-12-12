"""TXT record providers used by the DNS-01 job. Only Cloudflare for now."""
from __future__ import annotations

from typing import List, Protocol

from .cloudflare import CloudflareClient
from .propagation import Nameserver, resolve_nameservers


class TxtProvider(Protocol):
    def create(self, name: str, value: str) -> str: ...
    def delete(self, handle: str) -> None: ...
    def nameservers(self) -> List[Nameserver]: ...
    def close(self) -> None: ...


class CloudflareTxtProvider:
    def __init__(self, token: str, zone_id: str) -> None:
        self.client = CloudflareClient(token)
        self.zone_id = zone_id

    def create(self, name: str, value: str) -> str:
        return self.client.create_txt(self.zone_id, name, value)

    def delete(self, handle: str) -> None:
        self.client.delete_record(self.zone_id, handle)

    def nameservers(self) -> List[Nameserver]:
        return resolve_nameservers(self.client.get_zone(self.zone_id).get("name_servers") or [])

    def close(self) -> None:
        self.client.close()
