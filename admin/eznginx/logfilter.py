"""A logging filter that redacts values registered as secret.

Code that holds a secret in memory (a Cloudflare token, a passphrase) registers it with
`redact_while(...)`; any log record containing it is rewritten. This is a safety net:
code must still never log secrets on purpose.
"""
from __future__ import annotations

import contextlib
import logging
import threading
from typing import Iterator, Set

_lock = threading.Lock()
_secrets: Set[str] = set()
_installed = False
REDACTED = "[REDACTED]"


class SecretFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        with _lock:
            secrets = [s for s in _secrets if s]
        if not secrets:
            return True
        try:
            msg = record.getMessage()
        except Exception:  # malformed format args: leave the record alone
            return True
        changed = False
        for s in secrets:
            if s in msg:
                msg = msg.replace(s, REDACTED)
                changed = True
        if changed:
            record.msg, record.args = msg, None
        return True


def install_secret_filter() -> None:
    global _installed
    if _installed:
        return
    flt = SecretFilter()
    root = logging.getLogger()
    root.addFilter(flt)
    for handler in root.handlers:
        handler.addFilter(flt)
    # Records from child loggers skip root filters, so patch the record factory as well.
    old_factory = logging.getLogRecordFactory()

    def factory(*args, **kwargs):
        record = old_factory(*args, **kwargs)
        flt.filter(record)
        return record

    logging.setLogRecordFactory(factory)
    _installed = True


@contextlib.contextmanager
def redact_while(*values: str) -> Iterator[None]:
    vals = [v for v in values if v and len(v) >= 4]
    with _lock:
        _secrets.update(vals)
    try:
        yield
    finally:
        with _lock:
            for v in vals:
                _secrets.discard(v)
