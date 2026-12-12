"""Wait until TXT records are visible on the zone's authoritative nameservers."""
from __future__ import annotations

import time
from typing import Callable, Iterable, List, Optional, Sequence, Set, Tuple

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rdatatype
import dns.resolver

Nameserver = Tuple[str, int]


class PropagationTimeout(Exception):
    pass


def resolve_nameservers(hostnames: Iterable[str]) -> List[Nameserver]:
    out: List[Nameserver] = []
    for host in hostnames:
        try:
            for rr in dns.resolver.resolve(host, "A", lifetime=5):
                out.append((rr.address, 53))
        except dns.exception.DNSException:
            continue
    if not out:
        raise PropagationTimeout("could not resolve the zone's nameservers")
    return out


def txt_values(name: str, ns: Nameserver, timeout: float = 3.0) -> Set[str]:
    q = dns.message.make_query(name, dns.rdatatype.TXT)
    try:
        resp = dns.query.udp(q, ns[0], port=ns[1], timeout=timeout)
        if resp.flags & dns.flags.TC:
            resp = dns.query.tcp(q, ns[0], port=ns[1], timeout=timeout)
    except (dns.exception.DNSException, OSError):
        return set()
    values: Set[str] = set()
    for rrset in resp.answer:
        if rrset.rdtype == dns.rdatatype.TXT:
            for rd in rrset:
                values.add(b"".join(rd.strings).decode("ascii", "replace"))
    return values


def wait_for_txt(records: Sequence[Tuple[str, str]], nameservers: Sequence[Nameserver],
                 timeout: float = 180.0, interval: float = 5.0,
                 log: Optional[Callable[[str], None]] = None) -> None:
    deadline = time.monotonic() + timeout
    while True:
        missing = [(name, ns) for name, value in records for ns in nameservers
                   if value not in txt_values(name, ns)]
        if not missing:
            return
        if time.monotonic() >= deadline:
            raise PropagationTimeout("TXT records did not appear on the nameservers within %d s (still missing: %s)"
                                     % (timeout, ", ".join(sorted({n for n, _ in missing}))))
        if log:
            log("Waiting for DNS: %d of %d checks pending" % (len(missing), len(records) * len(nameservers)))
        time.sleep(interval)
