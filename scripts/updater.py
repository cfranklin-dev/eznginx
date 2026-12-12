#!/usr/bin/env python3
"""eznginx updater: runs on the server, next to Docker. Standard library only.

    scripts/updater.py --install     install and start it as a systemd service
    scripts/updater.py               run it in the foreground
    scripts/updater.py --restore     undo the last update (asks first; --yes to skip)

The admin container has no Docker access, so it can't update itself. This script polls it
over loopback (secrets/updater_token) and acts only on what an admin confirmed in
Settings -> Updates. It runs a fixed set of commands, and only ever fast-forwards this
checkout to a commit of the public repository.

An update:
  1. fetches, and checks that the confirmed commit is a fast-forward
  2. keeps the running images under the tag :ez-rollback, and copies .env, secrets/ and
     Compose override files to backups/<id>/host/
  3. moves the checkout, runs setup.sh, and builds the images while the old version runs
  4. stops the admin and saves the database, certificates and releases volumes to
     backups/<id>/volumes.tar
  5. starts the new version and waits until both containers and the sign-in pages work and
     nginx still serves the same release
If anything fails, the old commit, images, volumes and files are put back and the old
version is started again. An update cut short (a crash, a reboot) is undone the same way
the next time this script starts. The last 3 backups are kept. They hold private keys.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List

ROOT = Path(__file__).resolve().parent.parent
BACKUPS = ROOT / "backups"
MARKER = BACKUPS / "in-progress"          # holds the id of an unfinished update
DEFAULT_REPO = "https://github.com/cfranklin-dev/eznginx.git"
UPDATE_REF = "refs/eznginx/update"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
BACKUP_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")
ROLLBACK_TAG = "ez-rollback"
SERVICES = ("nginx", "admin")
VOLUMES = ("admin-data", "certs", "nginx-releases")
HOST_FILES = (".env", "secrets", "compose.override.yaml", "compose.override.yml",
              "docker-compose.override.yaml", "docker-compose.override.yml")
KEEP_BACKUPS = 3
MIN_FREE_BYTES = 1024 ** 3
POLL_SECONDS = 5
HEALTH_TIMEOUT = float(os.environ.get("EZ_UPDATE_HEALTH_TIMEOUT", "240"))
MAX_LOG = 20000
UNIT = "eznginx-updater.service"
# Run inside the admin container: both web apps answer, and /login reads the database.
PROBE = """
import sys, urllib.request
for path in ("8000/healthz", "9000/healthz", "8000/login"):
    try:
        urllib.request.urlopen("http://127.0.0.1:" + path, timeout=5).read()
    except Exception as exc:
        sys.exit("port %s does not answer (%s)" % (path, exc))
"""


class UpdateError(Exception):
    pass


def say(msg: str) -> None:
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def read_env() -> Dict[str, str]:
    """.env as a dict; the process environment wins."""
    out: Dict[str, str] = {}
    try:
        for line in (ROOT / ".env").read_text().splitlines():
            key, eq, value = line.strip().partition("=")
            if eq and not key.startswith("#"):
                out[key.strip()] = value.split(" #")[0].strip().strip("'\"")
    except FileNotFoundError:
        pass
    out.update({k: v for k, v in os.environ.items() if k.startswith("EZ_")})
    return out


def admin_url(bind: str) -> str:
    """The admin's address on this machine, from EZ_ADMIN_BIND (host:port or port)."""
    host, _, port = bind.rpartition(":")
    return "http://%s:%s" % ("127.0.0.1" if host in ("", "0.0.0.0", "[::]") else host, port)


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
class Shell:
    """Runs the fixed commands in the checkout. `log` receives output worth showing."""

    def __init__(self) -> None:
        self.log: Callable[[str], None] = lambda text: None

    def out(self, *cmd: str, timeout: float = 120) -> str:
        """Run quietly and return stdout."""
        try:
            p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout,
                               stdin=subprocess.DEVNULL, env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise UpdateError("%s: %s" % (" ".join(cmd[:3]), exc)) from exc
        if p.returncode != 0:
            raise UpdateError("%s failed: %s" % (" ".join(cmd[:3]), (p.stderr or p.stdout).strip()[-400:]))
        return p.stdout.strip()

    def show(self, *cmd: str) -> None:
        """Run and pass the output on line by line."""
        self.log("$ %s\n" % " ".join(cmd))
        p = subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, errors="replace")
        assert p.stdout is not None
        for line in p.stdout:
            self.log(line)
        if p.wait() != 0:
            raise UpdateError("`%s` failed with status %d." % (" ".join(cmd), p.returncode))

    def git(self, *args: str) -> str:
        # No repository hooks: an update must only move files.
        return self.out("git", "-c", "core.hooksPath=/dev/null", *args)

    def compose(self, *args: str) -> str:
        return self.out("docker", "compose", *args)


# --------------------------------------------------------------------------- #
# Update and rollback
# --------------------------------------------------------------------------- #
class Updater:
    def __init__(self, repo: str, branch: str) -> None:
        self.repo, self.branch = repo, branch
        self.sh = Shell()

    # ---- checking ---------------------------------------------------------
    def fetch(self) -> str:
        self.sh.git("fetch", "--quiet", "--no-tags", self.repo, "+refs/heads/%s:%s" % (self.branch, UPDATE_REF))
        return self.sh.git("rev-parse", UPDATE_REF)

    def head(self) -> str:
        return self.sh.git("rev-parse", "HEAD")

    def is_ancestor(self, a: str, b: str) -> bool:
        try:
            self.sh.git("merge-base", "--is-ancestor", a, b)
            return True
        except UpdateError:
            return False

    def check(self) -> dict:
        remote, head = self.fetch(), self.head()
        if not self.is_ancestor(head, remote):
            raise UpdateError("This checkout has commits that are not in the public repository, so it can't be "
                              "updated from here.")
        commits = []
        for entry in self.sh.git("log", "-n", "50", "--format=%H%x01%s%x01%b%x02", "HEAD.." + UPDATE_REF).split("\x02"):
            if entry.strip():
                sha, subject, body = entry.strip().split("\x01")
                notes = [ln[2:] for ln in body.splitlines() if ln.startswith("- ")]
                commits.append({"hash": sha, "subject": subject, "notes": notes})
        return {"head": head, "remote": remote, "commits": commits}

    # ---- journal ----------------------------------------------------------
    @staticmethod
    def save(j: dict) -> None:
        path = BACKUPS / j["id"] / "journal.json"
        tmp = path.with_suffix(".tmp")
        with open(tmp, "w") as fh:
            json.dump(j, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)

    @staticmethod
    def load(backup_id: str) -> dict:
        if not BACKUP_RE.match(backup_id):
            raise UpdateError("invalid backup id")
        return json.loads((BACKUPS / backup_id / "journal.json").read_text())

    def phase(self, j: dict, name: str) -> None:
        j["phase"] = name
        self.save(j)

    # ---- update -----------------------------------------------------------
    def prepare(self, target: str) -> dict:
        """Everything that can be checked or saved without touching the running version."""
        if MARKER.exists():
            raise UpdateError("An earlier update was not undone completely. Run scripts/updater.py --restore "
                              "on the server.")
        if not SHA_RE.match(target or ""):
            raise UpdateError("invalid commit")
        old, remote = self.head(), self.fetch()
        if target == old or not (self.is_ancestor(old, target) and self.is_ancestor(target, remote)):
            raise UpdateError("The confirmed commit is not an update of this checkout. Check for updates again.")
        if shutil.disk_usage(ROOT).free < MIN_FREE_BYTES:
            raise UpdateError("Less than 1 GB of disk space is free.")
        cfg = json.loads(self.sh.compose("config", "--format", "json"))
        images, volumes = {}, {}
        for svc in SERVICES:
            container = self.sh.compose("ps", "--quiet", svc)
            if not container:
                raise UpdateError("The %s container is not running." % svc)
            images[cfg["services"][svc]["image"]] = self.sh.out("docker", "inspect", "--format", "{{.Image}}", container)
        for v in VOLUMES:
            volumes[v] = cfg["volumes"][v]["name"]
        j = {"id": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "old": old, "target": target,
             "images": {name: rollback_name(name) for name in images}, "volumes": volumes,
             "admin_image": rollback_name(cfg["services"]["admin"]["image"]),
             "release": self.release(), "volumes_saved": False}
        host = BACKUPS / j["id"] / "host"
        host.mkdir(parents=True, mode=0o700)
        for name in HOST_FILES:
            copy(ROOT / name, host / name)
        for name, image_id in images.items():
            self.sh.out("docker", "tag", image_id, rollback_name(name))
        self.phase(j, "prepared")
        return j

    def install(self, j: dict) -> None:
        self.sh.log("Backup: backups/%s\n" % j["id"])
        MARKER.write_text(j["id"])
        self.phase(j, "source")
        self.sh.git("merge", "--ff-only", "--quiet", j["target"])
        self.sh.show("./scripts/setup.sh")
        self.sh.show("docker", "compose", "--progress", "plain", "build", "--pull")
        self.phase(j, "backup")
        self.sh.log("Saving the database, certificates and releases.\n")
        self.sh.compose("stop", "admin")
        self.save_volumes(j)
        j["volumes_saved"] = True
        self.phase(j, "start")
        self.sh.show("docker", "compose", "--progress", "plain", "up", "-d", "--no-build", "--remove-orphans")
        self.wait_healthy(j)
        self.phase(j, "done")
        MARKER.unlink()
        self.prune()

    def rollback(self, j: dict) -> None:
        """Put the old version back. Safe to run again if it is interrupted."""
        self.sh.log("Restoring the previous version.\n")
        MARKER.write_text(j["id"])
        if j["volumes_saved"]:
            # The new version may have run: remove its containers before changing their data.
            self.sh.compose("down", "--remove-orphans", "--timeout", "30")
        if self.head() != j["old"]:
            self.sh.git("reset", "--quiet", "--keep", j["old"])  # --keep: never discards local edits
        host = BACKUPS / j["id"] / "host"
        for name in HOST_FILES:
            copy(host / name, ROOT / name)
        for name, saved in j["images"].items():
            self.sh.out("docker", "tag", saved, name)
        if j["volumes_saved"]:
            self.restore_volumes(j)
        self.sh.show("docker", "compose", "--progress", "plain", "up", "-d", "--no-build", "--remove-orphans")
        self.wait_healthy(j)
        self.phase(j, "restored")
        MARKER.unlink()
        self.prune()
        self.sh.log("The previous version is running again.\n")

    # ---- volumes ----------------------------------------------------------
    @staticmethod
    def _tar_cmd(j: dict, mode: str, *cmd: str) -> List[str]:
        mounts: List[str] = []
        for key, name in j["volumes"].items():
            mounts += ["--volume", "%s:/v/%s%s" % (name, key, mode)]
        return ["docker", "run", "--rm", "--interactive", "--network", "none", "--user", "0:0",
                *mounts, "--entrypoint", cmd[0], j["admin_image"], *cmd[1:]]

    def save_volumes(self, j: dict) -> None:
        path = BACKUPS / j["id"] / "volumes.tar"
        with open(path, "wb") as fh:
            p = subprocess.run(self._tar_cmd(j, ":ro", "tar", "-C", "/v", "--numeric-owner", "-cf", "-", *j["volumes"]),
                               stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.PIPE)
            fh.flush()
            os.fsync(fh.fileno())
        if p.returncode != 0:
            raise UpdateError("the backup failed: %s" % p.stderr.decode("utf-8", "replace").strip()[-400:])
        try:
            with tarfile.open(path) as tar:
                names = set(tar.getnames())
        except tarfile.TarError as exc:
            raise UpdateError("the backup can't be read: %s" % exc) from exc
        if "admin-data/eznginx.db" not in names:
            raise UpdateError("the backup has no database in it")

    def restore_volumes(self, j: dict) -> None:
        script = "find /v -mindepth 2 -delete && tar -C /v --numeric-owner -xpf -"
        with open(BACKUPS / j["id"] / "volumes.tar", "rb") as fh:
            p = subprocess.run(self._tar_cmd(j, "", "sh", "-c", script), stdin=fh, capture_output=True)
        if p.returncode != 0:
            raise UpdateError("restoring the volumes failed: %s" % p.stderr.decode("utf-8", "replace").strip()[-400:])

    # ---- health -----------------------------------------------------------
    def release(self) -> str:
        return self.sh.compose("exec", "-T", "nginx", "readlink", "/etc/eznginx/releases/current")

    def unhealthy(self, j: dict) -> str:
        """Why the stack isn't healthy yet, or ''."""
        try:
            for svc in SERVICES:
                container = self.sh.compose("ps", "--quiet", svc)
                state = self.sh.out("docker", "inspect", "--format", "{{.State.Status}} {{.State.Health.Status}}",
                                    container) if container else "missing"
                if state != "running healthy":
                    return "%s is %s" % (svc, state)
            self.sh.compose("exec", "-T", "admin", "python", "-c", PROBE)
            current = self.release()
        except UpdateError as exc:
            return str(exc)
        if current != j["release"]:
            return "nginx fell back from release %s to %s" % (j["release"], current)
        return ""

    def wait_healthy(self, j: dict) -> None:
        self.sh.log("Waiting for eznginx to become healthy.\n")
        deadline = time.monotonic() + HEALTH_TIMEOUT
        passes = 0
        while True:
            problem = self.unhealthy(j)
            passes = 0 if problem else passes + 1
            if passes == 2:  # still fine a moment later
                return
            if problem and time.monotonic() > deadline:
                raise UpdateError("eznginx did not become healthy: %s." % problem)
            time.sleep(3)

    # ---- housekeeping -----------------------------------------------------
    @staticmethod
    def prune() -> None:
        for old in backup_ids()[:-KEEP_BACKUPS]:
            shutil.rmtree(BACKUPS / old, ignore_errors=True)


def rollback_name(image: str) -> str:
    repo, colon, tag = image.rpartition(":")
    return "%s:%s" % (repo if colon and "/" not in tag else image, ROLLBACK_TAG)


def copy(src: Path, dst: Path) -> None:
    """Copy a file or folder over dst, if src exists. Extra files in dst stay."""
    if src.is_dir():
        shutil.copytree(src, dst, dirs_exist_ok=True)
    elif src.exists():
        shutil.copy2(src, dst)


def backup_ids() -> List[str]:
    return sorted(p.parent.name for p in BACKUPS.glob("*/journal.json") if BACKUP_RE.match(p.parent.name))


# --------------------------------------------------------------------------- #
# Talking to the admin
# --------------------------------------------------------------------------- #
class Admin:
    def __init__(self, url: str, token: str) -> None:
        self.url, self.token = url, token

    def call(self, path: str, body: dict) -> dict:
        req = urllib.request.Request(self.url + path, data=json.dumps(body).encode(), headers={
            "X-Updater-Token": self.token, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read() or b"{}")

    def report(self, body: dict, retry_for: float = 0) -> bool:
        deadline = time.monotonic() + retry_for
        while True:
            try:
                self.call("/updater/report", body)
                return True
            except urllib.error.HTTPError as exc:
                say("report refused: %s" % exc)
                return False
            except (OSError, ValueError) as exc:
                if time.monotonic() >= deadline:
                    if retry_for:
                        say("report failed: %s" % exc)
                    return False
                time.sleep(2)


class Progress:
    """Collects the update log and sends it to the admin every few seconds."""

    def __init__(self, admin: Admin) -> None:
        self.admin, self.text, self.sent = admin, "", 0.0

    def __call__(self, text: str) -> None:
        sys.stdout.write(text)
        sys.stdout.flush()
        self.text = (self.text + text)[-MAX_LOG:]
        if time.monotonic() - self.sent > 3:
            self.sent = time.monotonic()
            self.admin.report({"phase": "progress", "log": self.text})


def undo(up: Updater, admin: Admin, log: Progress, j: dict, reason: str) -> None:
    """Roll back and report. Leaves the marker in place if the rollback itself fails."""
    log("\nFailed: %s\n" % reason)
    restored = True
    try:
        up.rollback(j)
    except Exception as exc:  # whatever happens, report it and keep the backup
        restored = False
        reason += " Restoring the previous version failed too: %s. Run scripts/updater.py --restore on the server." % exc
        log("\nRestore failed: %s\n" % exc)
    admin.report({"phase": "failed", "error": reason, "restored": restored, "log": log.text}, retry_for=60)


def run_update(up: Updater, admin: Admin, target: str) -> bool:
    log = Progress(admin)
    up.sh.log = log
    try:
        j = up.prepare(target)
    except Exception as exc:
        say("update refused: %s" % exc)
        admin.report({"phase": "failed", "error": "%s Nothing was changed." % exc, "log": log.text}, retry_for=30)
        return False
    try:
        up.install(j)
    except Exception as exc:
        undo(up, admin, log, j, str(exc))
        return False
    log("\nUpdated to %s.\n" % target[:12])
    admin.report({"phase": "done", "head": target, "log": log.text}, retry_for=60)
    return True


def recover(up: Updater, admin: Admin) -> None:
    """Undo an update that was cut short."""
    if not MARKER.exists():
        return
    j = up.load(MARKER.read_text().strip())
    if j["phase"] in ("done", "restored"):  # cut short right before removing the marker
        MARKER.unlink()
        return
    say("the last update did not finish; restoring the previous version")
    log = Progress(admin)
    up.sh.log = log
    undo(up, admin, log, j, "The update was interrupted.")


def run_check(up: Updater, admin: Admin) -> None:
    try:
        admin.report(dict(up.check(), phase="checked"))
    except Exception as exc:
        say("check failed: %s" % exc)
        admin.report({"phase": "failed", "error": str(exc)})


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #
def lock():
    """One updater at a time per checkout."""
    BACKUPS.mkdir(exist_ok=True)
    BACKUPS.chmod(0o700)  # holds private keys and secrets
    fh = open(BACKUPS / ".lock", "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise SystemExit("Another eznginx updater is running for this folder (systemctl --user stop %s)." % UNIT)
    return fh


def serve(up: Updater, admin: Admin) -> None:
    held = lock()
    recover(up, admin)
    say("eznginx updater for %s, polling %s" % (ROOT, admin.url))
    while True:
        try:
            job = admin.call("/updater/poll", {})
        except urllib.error.HTTPError as exc:
            say("poll refused: %s (is secrets/updater_token the one the admin container uses?)" % exc)
            time.sleep(30)
            continue
        except (OSError, ValueError):
            time.sleep(POLL_SECONDS)
            continue
        if job.get("action") == "check":
            run_check(up, admin)
        elif job.get("action") == "update" and run_update(up, admin, job.get("target", "")):
            held.close()
            os.execv(sys.executable, [sys.executable, str(Path(__file__).resolve())])  # run the new updater
        time.sleep(POLL_SECONDS)


def restore(up: Updater, yes: bool) -> int:
    held = lock()
    up.sh.log = lambda text: print(text, end="", flush=True)
    ids = backup_ids()
    if not ids:
        print("There is no backup to restore.")
        return 1
    # Only the newest backup still has its images.
    j = up.load(ids[-1])
    if j["phase"] in ("prepared", "restored"):
        print("The last update was already undone, or changed nothing.")
        return 0
    print("This goes back to commit %s and the data saved at %s.\nAnything changed in eznginx since then is lost."
          % (j["old"][:12], j["id"]))
    if not yes and input("Type 'restore' to continue: ") != "restore":
        print("Cancelled.")
        return 1
    up.rollback(j)
    held.close()
    return 0


def install_service() -> int:
    system = os.geteuid() == 0
    if system and ROOT.stat().st_uid != 0:  # git refuses to work in another user's folder
        raise UpdateError("This folder belongs to another user. Run --install as that user, without sudo.")
    unit = (Path("/etc/systemd/system") if system else Path.home() / ".config/systemd/user") / UNIT
    quoted = ['"%s"' % str(p).replace("%", "%%") for p in (sys.executable, Path(__file__).resolve())]
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\nDescription=eznginx updater\nAfter=network-online.target docker.service\n\n"
                    "[Service]\nExecStart=%s\nRestart=always\nRestartSec=10\n\n"
                    "[Install]\nWantedBy=%s\n" % (" ".join(quoted), "multi-user.target" if system else "default.target"))
    ctl = ["systemctl"] + ([] if system else ["--user"])
    subprocess.run(ctl + ["daemon-reload"], check=True)
    subprocess.run(ctl + ["enable", UNIT], check=True)
    subprocess.run(ctl + ["restart", UNIT], check=True)
    print("Installed and started %s." % unit)
    print("Logs: %s" % ("journalctl -u " + UNIT if system else "journalctl --user -u " + UNIT))
    if not system and subprocess.run(["loginctl", "enable-linger"], capture_output=True).returncode != 0:
        print("To keep it running while you are logged out: sudo loginctl enable-linger $USER")
    return 0


def main(argv: List[str]) -> int:
    # Checked-out files end up in the images, where a non-root user must read them. Backups are
    # protected by the 0700 backups/ folder instead (see lock()).
    os.umask(0o022)
    unknown = set(argv) - {"--install", "--restore", "--yes"}
    if unknown:
        print(__doc__)
        return 0 if unknown <= {"-h", "--help"} else 2
    env = read_env()
    try:
        token = (ROOT / "secrets" / "updater_token").read_text().strip()
    except OSError as exc:
        print("Can't read secrets/updater_token (%s). Run ./scripts/setup.sh first, as the same user." % exc.strerror)
        return 1
    up = Updater(env.get("EZ_UPDATE_REPO") or DEFAULT_REPO, env.get("EZ_UPDATE_BRANCH") or "main")
    if "--restore" in argv:
        return restore(up, "--yes" in argv)
    up.sh.out("docker", "version")  # fails until the Docker daemon is up; systemd then retries
    if "--install" in argv:
        return install_service()
    serve(up, Admin(admin_url(env.get("EZ_ADMIN_BIND") or "127.0.0.1:8000"), token))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except UpdateError as exc:
        sys.exit("error: %s" % exc)
    except KeyboardInterrupt:
        sys.exit(130)
