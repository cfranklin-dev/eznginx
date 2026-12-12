"""Tests for the nginx agent, run against fake_nginx.py (no Docker needed)."""
import importlib.util
import json
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
AGENT_PY = HERE.parent / "agent" / "agent.py"
BOOTSTRAP = HERE.parent / "bootstrap"
FAKE_NGINX = HERE / "fake_nginx.py"
TOKEN = b"t" * 64

spec = importlib.util.spec_from_file_location("ez_agent", AGENT_PY)
agent_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent_mod)

REL_A = "20261130T120000Z-aaaaaa"
REL_B = "20261130T120500Z-bbbbbb"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(sock_path, cmd, args=None, token=TOKEN, ts=None, nonce=None, mac=None):
    payload = {
        "cmd": cmd,
        "args": args or {},
        "ts": int(time.time()) if ts is None else ts,
        "nonce": nonce or uuid.uuid4().hex,
    }
    payload["mac"] = mac or agent_mod.sign(token, payload)
    return raw_call(sock_path, json.dumps(payload).encode() + b"\n")


def raw_call(sock_path, data):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(30)
        s.connect(sock_path)
        s.sendall(data)
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf)


def make_release(releases, rid, extra=""):
    d = releases / rid
    d.mkdir()
    (d / "nginx.conf").write_text("add_header X-EZ-Release %s always;\n%s\n" % (rid, extra))


@pytest.fixture
def agent():
    # Unix socket paths are limited to ~104 bytes on macOS, so keep the base short.
    base = Path(tempfile.mkdtemp(prefix="ez", dir="/tmp"))
    releases = base / "releases"
    token_file = base / "token"
    token_file.write_bytes(TOKEN)
    sock = str(base / "a.sock")
    port = free_port()
    env = dict(
        os.environ,
        EZ_RELEASES_DIR=str(releases),
        EZ_AGENT_SOCKET=sock,
        EZ_AGENT_TOKEN_FILE=str(token_file),
        EZ_BOOTSTRAP_DIR=str(BOOTSTRAP),
        EZ_NGINX_BIN="%s %s" % (shlex.quote(sys.executable), shlex.quote(str(FAKE_NGINX))),
        EZ_HEALTH_PORT=str(port),
        FAKE_HEALTH_PORT=str(port),
        EZ_HEALTH_TIMEOUT="3",
    )
    proc = subprocess.Popen([sys.executable, str(AGENT_PY)], env=env)
    deadline = time.time() + 15
    while time.time() < deadline:
        if os.path.exists(sock):
            try:
                if call(sock, "status")["data"]["nginx_running"]:
                    break
            except (OSError, ValueError, KeyError):
                pass
        time.sleep(0.1)
    else:
        proc.kill()
        pytest.fail("agent did not start")
    yield {"sock": sock, "releases": releases, "proc": proc}
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()
    shutil.rmtree(base, ignore_errors=True)


def test_starts_on_bootstrap(agent):
    st = call(agent["sock"], "status")
    assert st["ok"] is True
    assert st["data"]["current_release"] == "bootstrap"
    assert st["data"]["nginx_version"] == "fake/1.0"
    assert oct(os.stat(agent["sock"]).st_mode & 0o777) == "0o660"


def test_apply_then_rollback(agent):
    make_release(agent["releases"], REL_A)
    r = call(agent["sock"], "apply", {"release": REL_A})
    assert r["ok"], r
    st = call(agent["sock"], "status")["data"]
    assert (st["current_release"], st["previous_release"]) == (REL_A, "bootstrap")

    r = call(agent["sock"], "rollback")
    assert r["ok"], r
    st = call(agent["sock"], "status")["data"]
    assert (st["current_release"], st["previous_release"]) == ("bootstrap", REL_A)


def test_apply_refuses_config_that_fails_nginx_t(agent):
    make_release(agent["releases"], REL_A, "BROKEN")
    r = call(agent["sock"], "apply", {"release": REL_A})
    assert not r["ok"]
    assert "nginx -t failed" in r["error"]
    assert "BROKEN" in r["output"]
    assert call(agent["sock"], "status")["data"]["current_release"] == "bootstrap"


def test_apply_rolls_back_automatically_when_unhealthy(agent):
    make_release(agent["releases"], REL_A)
    assert call(agent["sock"], "apply", {"release": REL_A})["ok"]
    make_release(agent["releases"], REL_B, "UNHEALTHY")
    r = call(agent["sock"], "apply", {"release": REL_B})
    assert not r["ok"]
    assert "rolled back to %s" % REL_A in r["error"]
    st = call(agent["sock"], "status")["data"]
    assert st["current_release"] == REL_A
    assert st["previous_release"] == "bootstrap"
    assert "health check" in st["last_error"]


def test_test_command(agent):
    make_release(agent["releases"], REL_A)
    assert call(agent["sock"], "test", {"release": REL_A})["ok"]
    assert call(agent["sock"], "status")["data"]["current_release"] == "bootstrap"


def test_reload(agent):
    r = call(agent["sock"], "reload")
    assert r["ok"], r
    assert r["data"]["release"] == "bootstrap"


def test_restarts_nginx_after_crash(agent):
    pid = call(agent["sock"], "status")["data"]["nginx_pid"]
    os.kill(pid, signal.SIGKILL)
    deadline = time.time() + 15
    while time.time() < deadline:
        st = call(agent["sock"], "status")["data"]
        if st["nginx_running"] and st["nginx_pid"] != pid:
            break
        time.sleep(0.2)
    assert st["nginx_pid"] != pid
    assert st["restarts"] == 1


@pytest.mark.parametrize(
    "release",
    ["../etc", "current", "previous", "20261130T120000Z-AAAAAA", "x" * 40, "", 5, None],
)
def test_rejects_bad_release_ids(agent, release):
    r = call(agent["sock"], "apply", {"release": release})
    assert not r["ok"]


def test_rejects_symlinked_release(agent):
    outside = agent["releases"].parent / "outside"
    outside.mkdir()
    (outside / "nginx.conf").write_text("add_header X-EZ-Release %s;" % REL_A)
    os.symlink(outside, agent["releases"] / REL_A)
    r = call(agent["sock"], "apply", {"release": REL_A})
    assert not r["ok"]
    assert call(agent["sock"], "status")["data"]["current_release"] == "bootstrap"


def test_rejects_bad_mac(agent):
    r = call(agent["sock"], "status", token=b"w" * 64)
    assert r == {"ok": False, "error": "unauthorized"}


def test_rejects_replayed_nonce(agent):
    nonce = uuid.uuid4().hex
    assert call(agent["sock"], "status", nonce=nonce)["ok"]
    assert call(agent["sock"], "status", nonce=nonce)["error"] == "replayed request"


def test_rejects_expired_request(agent):
    r = call(agent["sock"], "status", ts=int(time.time()) - 120)
    assert r["error"] == "request expired"


def test_rejects_unknown_command_and_extra_args(agent):
    assert call(agent["sock"], "exec", {"cmd": "id"})["error"] == "unknown command"
    assert not call(agent["sock"], "status", {"x": 1})["ok"]
    assert not call(agent["sock"], "apply", {"release": REL_A, "x": 1})["ok"]


def test_rejects_malformed_and_oversized_requests(agent):
    assert raw_call(agent["sock"], b"not json\n")["error"] == "malformed request"
    assert raw_call(agent["sock"], b'{"cmd": "status"}\n')["error"] == "malformed request"
    assert raw_call(agent["sock"], b"x" * 5000 + b"\n")["error"] == "request too large"
