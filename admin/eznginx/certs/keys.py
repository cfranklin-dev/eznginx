"""Private keys and certificate parsing."""
from __future__ import annotations

from datetime import datetime
from typing import List, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def generate_key(key_type: str) -> bytes:
    """A new private key in PEM PKCS#8 (a fresh key for every issuance)."""
    if key_type == "ecdsa-p256":
        key = ec.generate_private_key(ec.SECP256R1())
    elif key_type == "rsa-2048":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        raise ValueError("unsupported key type")
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def parse_fullchain(pem: str) -> Tuple[str, datetime, datetime, List[str]]:
    """Return (serial hex, not_before, not_after, SANs) of the leaf certificate (naive UTC)."""
    certs = x509.load_pem_x509_certificates(pem.encode("ascii"))
    leaf = certs[0]
    try:
        sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    return ("%x" % leaf.serial_number, leaf.not_valid_before_utc.replace(tzinfo=None),
            leaf.not_valid_after_utc.replace(tzinfo=None), list(sans))
