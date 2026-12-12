"""ACME (RFC 8555) DNS-01 client, in-process, built on certbot's `acme` library.

No certbot, no credentials file on disk. The Cloudflare token is never seen here; the
job creates the TXT records through a provider.
"""
from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from typing import List, Optional

import josepy as jose
from acme import challenges, client, crypto_util, errors, messages
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .. import __version__

USER_AGENT = "eznginx/%s" % __version__


@dataclass
class ChallengeTodo:
    domain: str
    name: str       # _acme-challenge.<domain> (no trailing dot)
    value: str      # TXT record content
    challb: messages.ChallengeBody = field(repr=False)


@dataclass
class PendingOrder:
    order: messages.OrderResource = field(repr=False)
    challenges: List[ChallengeTodo]


def new_account_key() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


class AcmeClient:
    def __init__(self, directory_url: str, account_key_pem: bytes, account_url: Optional[str] = None,
                 ca_bundle: Optional[str] = None) -> None:
        key = serialization.load_pem_private_key(account_key_pem, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError("ACME account key must be ECDSA P-256")
        self.jwk = jose.JWKEC(key=key)
        verify = ca_bundle or True
        self.net = client.ClientNetwork(self.jwk, alg=jose.ES256, verify_ssl=verify, user_agent=USER_AGENT)
        if account_url:
            self.net.account = messages.RegistrationResource(uri=account_url, body=messages.Registration())
        self.client = client.ClientV2(client.ClientV2.get_directory(directory_url, self.net), self.net)

    def ensure_account(self, email: str) -> str:
        """Register (agreeing to the CA's terms) or find the existing account; return its URL."""
        if self.net.account is not None:
            return self.net.account.uri
        reg = messages.NewRegistration.from_data(email=email or None, terms_of_service_agreed=True)
        try:
            regr = self.client.new_account(reg)
        except errors.ConflictError as exc:  # key already registered
            regr = messages.RegistrationResource(uri=exc.location, body=messages.Registration())
            self.net.account = regr
        return regr.uri

    def new_order(self, domains: List[str], cert_key_pem: bytes) -> PendingOrder:
        csr = crypto_util.make_csr(cert_key_pem, domains)
        order = self.client.new_order(csr)
        todos: List[ChallengeTodo] = []
        for authz in order.authorizations:
            if authz.body.status == messages.STATUS_VALID:
                continue
            domain = authz.body.identifier.value
            challb = next((c for c in authz.body.challenges if isinstance(c.chall, challenges.DNS01)), None)
            if challb is None:
                raise errors.Error("the CA offered no DNS-01 challenge for %s" % domain)
            todos.append(ChallengeTodo(
                domain=domain,
                name=challb.chall.validation_domain_name(domain),
                value=challb.chall.validation(self.jwk),
                challb=challb,
            ))
        return PendingOrder(order=order, challenges=todos)

    def complete(self, pending: PendingOrder, timeout: float = 180.0) -> str:
        """Answer the challenges, wait for validation and finalize. Returns the PEM chain."""
        for todo in pending.challenges:
            self.client.answer_challenge(todo.challb, todo.challb.chall.response(self.jwk))
        deadline = datetime.datetime.now() + datetime.timedelta(seconds=timeout)
        order = self.client.poll_and_finalize(pending.order, deadline=deadline)
        return order.fullchain_pem
