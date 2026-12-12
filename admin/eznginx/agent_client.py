"""Client for the eznginx agent running in the nginx container.

Talks JSON over the Unix socket on the shared agent-sock volume. Every request is
signed with HMAC-SHA256 using the shared agent_token secret. The signing code must
stay identical to nginx/agent/agent.py (a test checks this).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import socket
import time
from typing import Any, Dict, Optional

RELEASE_RE = re.compile(r"^(bootstrap|[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6})$")
MAX_RESPONSE_BYTES = 1024 * 1024


def canonical(payload: Dict[str, Any]) -> bytes:
    body = {k: payload[k] for k in ("cmd", "args", "ts", "nonce")}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign(token: bytes, payload: Dict[str, Any]) -> str:
    return hmac.new(token, canonical(payload), hashlib.sha256).hexdigest()


class AgentError(Exception):
    """The agent refused or failed a command. `output` holds nginx -t output if any."""

    def __init__(self, message: str, output: str = "") -> None:
        super().__init__(message)
        self.output = output


class AgentUnavailable(AgentError):
    """The agent socket could not be reached."""


class AgentClient:
    def __init__(self, socket_path: str, token: str, timeout: float = 5.0) -> None:
        self.socket_path = socket_path
        self.token = token.encode("utf-8")
        self.timeout = timeout

    # ---- public commands --------------------------------------------------
    def status(self) -> Dict[str, Any]:
        return self._call("status")

    def test(self, release: str) -> Dict[str, Any]:
        return self._call("test", {"release": self._check_release(release)}, timeout=60)

    def apply(self, release: str) -> Dict[str, Any]:
        return self._call("apply", {"release": self._check_release(release)}, timeout=90)

    def rollback(self) -> Dict[str, Any]:
        return self._call("rollback", timeout=90)

    def reload(self) -> Dict[str, Any]:
        return self._call("reload", timeout=90)

    # ---- internals --------------------------------------------------------
    @staticmethod
    def _check_release(release: str) -> str:
        if not isinstance(release, str) or not RELEASE_RE.match(release):
            raise AgentError("invalid release id")
        return release

    def _call(self, cmd: str, args: Optional[Dict[str, Any]] = None,
              timeout: Optional[float] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "cmd": cmd,
            "args": args or {},
            "ts": int(time.time()),
            "nonce": secrets.token_hex(16),
        }
        payload["mac"] = sign(self.token, payload)
        data = json.dumps(payload).encode("utf-8") + b"\n"
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout or self.timeout)
                sock.connect(self.socket_path)
                sock.sendall(data)
                buf = b""
                while not buf.endswith(b"\n"):
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                    if len(buf) > MAX_RESPONSE_BYTES:
                        raise AgentError("agent response too large")
        except (OSError, socket.timeout) as exc:
            raise AgentUnavailable("cannot reach the nginx agent: %s" % exc) from exc
        try:
            resp = json.loads(buf.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise AgentError("malformed response from the nginx agent") from exc
        if not isinstance(resp, dict) or not resp.get("ok"):
            err = resp.get("error", "unknown error") if isinstance(resp, dict) else "unknown error"
            out = resp.get("output", "") if isinstance(resp, dict) else ""
            raise AgentError(str(err), str(out or ""))
        return resp.get("data") or {}
