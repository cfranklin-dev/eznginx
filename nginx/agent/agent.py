#!/usr/bin/env python3
"""eznginx agent: supervises nginx and applies config releases.

Runs as the main process of the nginx container (under tini). Standard library only.

It accepts a FIXED set of JSON commands over a Unix socket. Each request is
authenticated with an HMAC-SHA256 token shared with the admin container:

    request:  {"cmd": str, "args": {...}, "ts": int, "nonce": hex32, "mac": hex64}\\n
    response: {"ok": bool, "data": {...}, "error": str, "output": str}\\n

    mac = HMAC-SHA256(token, canonical_json({"cmd", "args", "ts", "nonce"}))

Commands: status, test {release}, apply {release}, rollback, reload.
There is deliberately no way to run arbitrary commands or write arbitrary files.

Releases live in $EZ_RELEASES_DIR/<release-id>/nginx.conf. "current" and
"previous" are relative symlinks in the same directory. nginx always runs with
-c $EZ_RELEASES_DIR/current/nginx.conf, so swapping the symlink and sending
SIGHUP switches config. Every release must serve
    127.0.0.1:$EZ_HEALTH_PORT/healthz  with header  X-EZ-Release: <release-id>
which is how the agent confirms that the new config is live.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import logging
import os
import re
import shlex
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

RELEASE_RE = re.compile(r"^(bootstrap|[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6})$")
NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
MAC_RE = re.compile(r"^[0-9a-f]{64}$")
COMMANDS = ("status", "test", "apply", "rollback", "reload")
RELEASE_COMMANDS = ("test", "apply")
REQUEST_KEYS = {"cmd", "args", "ts", "nonce", "mac"}
MAX_REQUEST_BYTES = 4096
MAX_CLOCK_SKEW = 30  # seconds
MIN_TOKEN_LENGTH = 32
MAX_OUTPUT_CHARS = 8000

log = logging.getLogger("eznginx.agent")


# --------------------------------------------------------------------------- #
# Protocol helpers (keep identical to admin/eznginx/agent_client.py)
# --------------------------------------------------------------------------- #
def canonical(payload: Dict[str, Any]) -> bytes:
    body = {k: payload[k] for k in ("cmd", "args", "ts", "nonce")}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign(token: bytes, payload: Dict[str, Any]) -> str:
    return hmac.new(token, canonical(payload), hashlib.sha256).hexdigest()


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
class Config:
    def __init__(self, env: Optional[Dict[str, str]] = None) -> None:
        e = os.environ if env is None else env
        self.releases_dir = os.path.abspath(e.get("EZ_RELEASES_DIR", "/etc/eznginx/releases"))
        self.socket_path = e.get("EZ_AGENT_SOCKET", "/run/eznginx/agent.sock")
        self.token_file = e.get("EZ_AGENT_TOKEN_FILE", "/run/secrets/agent_token")
        self.bootstrap_dir = e.get("EZ_BOOTSTRAP_DIR", "/opt/eznginx/bootstrap")
        self.nginx_cmd = shlex.split(e.get("EZ_NGINX_BIN", "nginx"))
        self.health_port = int(e.get("EZ_HEALTH_PORT", "8081"))
        self.health_timeout = float(e.get("EZ_HEALTH_TIMEOUT", "10"))
        self.shared_gid = int(e.get("EZ_SHARED_GID", "1500"))

    def load_token(self) -> bytes:
        with open(self.token_file, "rb") as fh:
            token = fh.read().strip()
        if len(token) < MIN_TOKEN_LENGTH:
            raise SystemExit(
                "agent token in %s is shorter than %d characters" % (self.token_file, MIN_TOKEN_LENGTH)
            )
        return token


class AgentError(Exception):
    def __init__(self, message: str, output: str = "") -> None:
        super().__init__(message)
        self.output = output


# --------------------------------------------------------------------------- #
# Supervisor: owns the nginx process and the release symlinks
# --------------------------------------------------------------------------- #
class Supervisor:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.lock = threading.RLock()
        self.proc: Optional[subprocess.Popen] = None
        self.stopping = threading.Event()
        self.last_error: Optional[str] = None
        self.agent_started_at = utcnow_iso()
        self.nginx_started_at: Optional[str] = None
        self.restarts = 0
        self.nginx_version = self._nginx_version()

    # ---- paths and symlinks ------------------------------------------------
    def _link(self, name: str) -> str:
        return os.path.join(self.cfg.releases_dir, name)

    def release_dir(self, release: Any) -> str:
        """Return the directory for a release ID, refusing anything suspicious."""
        if not isinstance(release, str) or not RELEASE_RE.match(release):
            raise AgentError("invalid release id")
        path = os.path.join(self.cfg.releases_dir, release)
        if os.path.islink(path) or not os.path.isdir(path):
            raise AgentError("release %s does not exist" % release)
        if os.path.dirname(os.path.realpath(path)) != os.path.realpath(self.cfg.releases_dir):
            raise AgentError("release %s is outside the releases directory" % release)
        if not os.path.isfile(os.path.join(path, "nginx.conf")):
            raise AgentError("release %s has no nginx.conf" % release)
        return path

    def read_link(self, name: str) -> Optional[str]:
        try:
            target = os.readlink(self._link(name))
        except OSError:
            return None
        return target if RELEASE_RE.match(target) else None

    def set_link(self, name: str, release: str) -> None:
        """Atomically point releases/<name> at <release> (a relative symlink)."""
        tmp = self._link(".%s.tmp" % name)
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        os.symlink(release, tmp)
        os.replace(tmp, self._link(name))

    # ---- filesystem setup -------------------------------------------------
    def prepare_dirs(self) -> None:
        os.makedirs(self.cfg.releases_dir, exist_ok=True)
        if os.geteuid() == 0:
            # Admin container (shared GID) writes releases; the setgid bit keeps the group.
            os.chown(self.cfg.releases_dir, 0, self.cfg.shared_gid)
            os.chmod(self.cfg.releases_dir, 0o2775)

    def install_bootstrap(self) -> None:
        """Copy the built-in bootstrap release into place (refreshed on every start)."""
        dest = os.path.join(self.cfg.releases_dir, "bootstrap")
        tmp = os.path.join(self.cfg.releases_dir, ".bootstrap.tmp")
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.copytree(self.cfg.bootstrap_dir, tmp)
        shutil.rmtree(dest, ignore_errors=True)
        os.rename(tmp, dest)

    # ---- nginx process ----------------------------------------------------
    def _nginx_version(self) -> str:
        try:
            out = subprocess.run(
                self.cfg.nginx_cmd + ["-v"], capture_output=True, text=True, timeout=10
            )
            return (out.stderr or out.stdout).strip().replace("nginx version: ", "")
        except (OSError, subprocess.SubprocessError):
            return "unknown"

    def nginx_test(self, release: str) -> Tuple[bool, str]:
        conf = os.path.join(self.release_dir(release), "nginx.conf")
        try:
            out = subprocess.run(
                self.cfg.nginx_cmd + ["-t", "-c", conf],
                capture_output=True, text=True, timeout=30,
            )
        except subprocess.TimeoutExpired:
            return False, "nginx -t timed out"
        output = ((out.stdout or "") + (out.stderr or "")).strip()[-MAX_OUTPUT_CHARS:]
        return out.returncode == 0, output

    def nginx_running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start_nginx(self) -> None:
        conf = os.path.join(self._link("current"), "nginx.conf")
        self.proc = subprocess.Popen(self.cfg.nginx_cmd + ["-c", conf, "-g", "daemon off;"])
        self.nginx_started_at = utcnow_iso()
        log.info("started nginx pid=%s release=%s", self.proc.pid, self.read_link("current"))

    def hup(self) -> None:
        if not self.nginx_running():
            raise AgentError("nginx is not running")
        assert self.proc is not None
        self.proc.send_signal(signal.SIGHUP)

    def healthy(self, release: str) -> bool:
        """Poll /healthz until it reports the expected release, or time out."""
        deadline = time.monotonic() + self.cfg.health_timeout
        while time.monotonic() < deadline:
            if not self.nginx_running():
                return False
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.cfg.health_port, timeout=1)
                conn.request("GET", "/healthz")
                resp = conn.getresponse()
                resp.read()
                served = resp.getheader("X-EZ-Release")
                conn.close()
                if resp.status == 200 and served == release:
                    return True
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.2)
        return False

    def choose_startup_release(self) -> None:
        """Make sure 'current' points at a release that passes nginx -t."""
        candidates: List[str] = []
        for name in ("current", "previous"):
            rel = self.read_link(name)
            if rel and rel not in candidates:
                candidates.append(rel)
        candidates.append("bootstrap")
        for rel in candidates:
            try:
                ok, output = self.nginx_test(rel)
            except AgentError as exc:
                ok, output = False, str(exc)
            if ok:
                if rel != self.read_link("current"):
                    log.warning("falling back to release %s at startup", rel)
                    self.set_link("current", rel)
                return
            self.last_error = "release %s failed nginx -t at startup: %s" % (rel, output)
            log.error(self.last_error)
        raise SystemExit("no release (not even bootstrap) passes nginx -t")

    # ---- commands ---------------------------------------------------------
    def status(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "nginx_running": self.nginx_running(),
                "nginx_pid": self.proc.pid if self.nginx_running() and self.proc else None,
                "nginx_version": self.nginx_version,
                "nginx_started_at": self.nginx_started_at,
                "agent_started_at": self.agent_started_at,
                "current_release": self.read_link("current"),
                "previous_release": self.read_link("previous"),
                "restarts": self.restarts,
                "last_error": self.last_error,
            }

    def test(self, release: str) -> Dict[str, Any]:
        ok, output = self.nginx_test(release)
        if not ok:
            raise AgentError("nginx -t failed for release %s" % release, output)
        return {"release": release, "output": output}

    def apply(self, release: str) -> Dict[str, Any]:
        with self.lock:
            ok, output = self.nginx_test(release)
            if not ok:
                raise AgentError("nginx -t failed for release %s" % release, output)
            old = self.read_link("current")
            self.set_link("current", release)
            self.hup()
            if self.healthy(release):
                if old and old != release:
                    self.set_link("previous", old)
                self.last_error = None
                log.info("applied release %s (previous %s)", release, old)
                return {"release": release, "previous": old, "output": output}
            # Health check failed: switch back automatically.
            msg = "release %s failed its health check" % release
            if old:
                self.set_link("current", old)
                if self.nginx_running():
                    self.hup()
                    self.healthy(old)
                msg += "; rolled back to %s" % old
            self.last_error = msg
            log.error(msg)
            raise AgentError(msg, output)

    def rollback(self) -> Dict[str, Any]:
        with self.lock:
            prev = self.read_link("previous")
            if not prev:
                raise AgentError("there is no previous release to roll back to")
            return self.apply(prev)

    def reload(self) -> Dict[str, Any]:
        with self.lock:
            cur = self.read_link("current")
            if not cur:
                raise AgentError("there is no current release")
            ok, output = self.nginx_test(cur)
            if not ok:
                raise AgentError("nginx -t failed for current release %s" % cur, output)
            self.hup()
            if not self.healthy(cur):
                self.last_error = "nginx did not become healthy after reload"
                raise AgentError(self.last_error, output)
            return {"release": cur, "output": output}

    # ---- supervision loop -------------------------------------------------
    def supervise(self) -> None:
        """Keep nginx running; restart it with exponential backoff if it exits."""
        backoff = 1.0
        started_mono = 0.0
        while not self.stopping.is_set():
            crashed = False
            with self.lock:
                if not self.nginx_running():
                    if self.proc is not None:
                        self.restarts += 1
                        self.last_error = "nginx exited with code %s; restarting" % self.proc.returncode
                        log.error(self.last_error)
                        crashed = True
            if crashed and time.monotonic() - started_mono < 10:
                # Crash loop: wait before trying again.
                self.stopping.wait(backoff)
                backoff = min(backoff * 2, 30.0)
            elif crashed:
                backoff = 1.0
            if self.stopping.is_set():
                break
            with self.lock:
                if not self.nginx_running():
                    try:
                        self.choose_startup_release()
                        self.start_nginx()
                        started_mono = time.monotonic()
                    except (OSError, SystemExit) as exc:
                        self.last_error = "could not start nginx: %s" % exc
                        log.error(self.last_error)
                        started_mono = time.monotonic()
                        self.proc = None
                        self.stopping.wait(backoff)
                        backoff = min(backoff * 2, 30.0)
                        continue
            self.stopping.wait(0.5)

    def stop(self) -> None:
        self.stopping.set()
        with self.lock:
            if self.nginx_running():
                assert self.proc is not None
                self.proc.send_signal(signal.SIGQUIT)  # graceful shutdown
                try:
                    self.proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    self.proc.kill()


# --------------------------------------------------------------------------- #
# Request handling
# --------------------------------------------------------------------------- #
class ReplayGuard:
    def __init__(self) -> None:
        self.seen: Dict[str, float] = {}
        self.lock = threading.Lock()

    def check_and_store(self, nonce: str) -> bool:
        now = time.time()
        with self.lock:
            for n, t in list(self.seen.items()):
                if now - t > 2 * MAX_CLOCK_SKEW:
                    del self.seen[n]
            if nonce in self.seen:
                return False
            self.seen[nonce] = now
            return True


class Agent:
    def __init__(self, supervisor: Supervisor, token: bytes) -> None:
        self.sup = supervisor
        self.token = token
        self.replay = ReplayGuard()

    def dispatch(self, raw: bytes) -> Dict[str, Any]:
        try:
            req = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return {"ok": False, "error": "malformed request"}
        if not isinstance(req, dict) or set(req) != REQUEST_KEYS:
            return {"ok": False, "error": "malformed request"}
        cmd, args, ts, nonce, mac = (req[k] for k in ("cmd", "args", "ts", "nonce", "mac"))
        if (
            not isinstance(cmd, str) or not isinstance(args, dict)
            or not isinstance(ts, int) or isinstance(ts, bool)
            or not isinstance(nonce, str) or not NONCE_RE.match(nonce)
            or not isinstance(mac, str) or not MAC_RE.match(mac)
        ):
            return {"ok": False, "error": "malformed request"}
        if not hmac.compare_digest(sign(self.token, req), mac):
            log.warning("rejected request with a bad MAC")
            return {"ok": False, "error": "unauthorized"}
        if abs(time.time() - ts) > MAX_CLOCK_SKEW:
            return {"ok": False, "error": "request expired"}
        if not self.replay.check_and_store(nonce):
            log.warning("rejected a replayed request")
            return {"ok": False, "error": "replayed request"}
        if cmd not in COMMANDS:
            return {"ok": False, "error": "unknown command"}
        if cmd in RELEASE_COMMANDS:
            if set(args) != {"release"}:
                return {"ok": False, "error": "command %s needs exactly one argument: release" % cmd}
        elif args:
            return {"ok": False, "error": "command %s takes no arguments" % cmd}

        log.info("command %s %s", cmd, args.get("release", ""))
        try:
            if cmd == "status":
                data = self.sup.status()
            elif cmd == "test":
                data = self.sup.test(args["release"])
            elif cmd == "apply":
                data = self.sup.apply(args["release"])
            elif cmd == "rollback":
                data = self.sup.rollback()
            else:
                data = self.sup.reload()
        except AgentError as exc:
            return {"ok": False, "error": str(exc), "output": exc.output}
        except Exception:  # never leak a traceback over the socket
            log.exception("command %s failed", cmd)
            return {"ok": False, "error": "internal agent error"}
        return {"ok": True, "data": data}


class Handler(socketserver.StreamRequestHandler):
    server: "AgentServer"

    def handle(self) -> None:
        self.connection.settimeout(5)
        try:
            raw = self.rfile.readline(MAX_REQUEST_BYTES + 1)
        except socket.timeout:
            return
        if len(raw) > MAX_REQUEST_BYTES:
            resp: Dict[str, Any] = {"ok": False, "error": "request too large"}
        else:
            resp = self.server.agent.dispatch(raw)
        try:
            self.wfile.write(json.dumps(resp).encode("utf-8") + b"\n")
        except OSError:
            pass


class AgentServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path: str, agent: Agent) -> None:
        self.agent = agent
        super().__init__(path, Handler)


def open_server(cfg: Config, agent: Agent) -> AgentServer:
    sock_dir = os.path.dirname(cfg.socket_path)
    os.makedirs(sock_dir, exist_ok=True)
    try:
        os.unlink(cfg.socket_path)
    except FileNotFoundError:
        pass
    old_umask = os.umask(0o117)  # socket is created 0660, never world-accessible
    try:
        server = AgentServer(cfg.socket_path, agent)
    finally:
        os.umask(old_umask)
    if os.geteuid() == 0:
        os.chown(sock_dir, 0, cfg.shared_gid)
        os.chmod(sock_dir, 0o750)
        os.chown(cfg.socket_path, 0, cfg.shared_gid)
    os.chmod(cfg.socket_path, 0o660)
    return server


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("EZ_LOG_LEVEL", "INFO"),
        format="%(asctime)s eznginx-agent %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    cfg = Config()
    token = cfg.load_token()
    sup = Supervisor(cfg)
    sup.prepare_dirs()
    sup.install_bootstrap()
    sup.choose_startup_release()

    agent = Agent(sup, token)
    server = open_server(cfg, agent)
    threading.Thread(target=server.serve_forever, name="agent-socket", daemon=True).start()
    log.info("listening on %s (nginx %s)", cfg.socket_path, sup.nginx_version)

    def on_signal(signum: int, _frame: Any) -> None:
        log.info("received signal %s, shutting down", signum)
        sup.stopping.set()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    sup.supervise()
    sup.stop()
    server.shutdown()
    server.server_close()
    try:
        os.unlink(cfg.socket_path)
    except OSError:
        pass
    log.info("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
