"""scripts/updater.py: real git and tar, a fake docker CLI and a fake admin."""
import importlib.util
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FAKE_DOCKER = Path(__file__).with_name("fake_docker.py")

spec = importlib.util.spec_from_file_location("ez_updater", ROOT / "scripts" / "updater.py")
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


class FakeAdmin:
    def __init__(self):
        self.reports = []

    def report(self, body, retry_for=0):
        self.reports.append(body)
        return True


class Env:
    def __init__(self, tmp):
        self.public, self.checkout, self.docker = tmp / "public", tmp / "server", tmp / "docker"
        self.admin = FakeAdmin()

    def git(self, *args, cwd=None):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                              cwd=cwd or self.public, check=True, capture_output=True, text=True).stdout.strip()

    def publish(self, version, message="Change."):
        (self.public / "VERSION").write_text(version + "\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def new(self):
        return updater.Updater(str(self.public), "main")

    def update(self, target):
        return updater.run_update(self.new(), self.admin, target)

    def state(self):
        """What must be identical before an update and after it was undone."""
        vols = {str(p.relative_to(self.docker)): os.readlink(p) if p.is_symlink() else p.read_text()
                for p in sorted((self.docker / "volumes").rglob("*")) if p.is_symlink() or p.is_file()}
        tags = json.loads((self.docker / "tags.json").read_text())
        return {"head": self.git("rev-parse", "HEAD", cwd=self.checkout), "volumes": vols,
                "running": json.loads((self.docker / "running.json").read_text()),
                "tags": {k: v for k, v in tags.items() if not k.endswith(":ez-rollback")},
                "env": (self.checkout / ".env").read_text(),
                "pepper": (self.checkout / "secrets/credential_pepper").read_text()}


@pytest.fixture
def env(tmp_path, monkeypatch):
    for var in [v for v in os.environ if v.startswith("GIT_")]:  # set when a git hook runs these tests
        monkeypatch.delenv(var)
    e = Env(tmp_path)
    (e.public / "scripts").mkdir(parents=True)
    e.git("init", "-q", "-b", "main")
    (e.public / ".gitignore").write_text("/backups/\n/secrets/\n.env\n")
    setup = e.public / "scripts/setup.sh"
    setup.write_text("#!/bin/sh\necho setup ran\n")
    setup.chmod(0o755)
    e.publish("v1")
    e.git("clone", "-q", str(e.public), str(e.checkout))
    (e.checkout / ".env").write_text("EZ_HTTP_PORT=80\n")
    (e.checkout / "secrets").mkdir()
    (e.checkout / "secrets/credential_pepper").write_text("pepper")
    vols = e.docker / "volumes"
    for v in updater.VOLUMES:
        (vols / v).mkdir(parents=True)
    (vols / "admin-data/eznginx.db").write_text("data")
    (vols / "certs/1").mkdir()
    (vols / "certs/1/key").write_text("key")
    (vols / "nginx-releases/current").symlink_to("rel-1")
    (e.docker / "running.json").write_text(json.dumps({"nginx": "v1", "admin": "v1"}))
    (e.docker / "tags.json").write_text(json.dumps({"ez-nginx:dev": "v1", "ez-admin:dev": "v1"}))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    shutil.copy(FAKE_DOCKER, bindir / "docker")
    (bindir / "docker").chmod(0o755)
    monkeypatch.setenv("PATH", "%s:%s" % (bindir, os.environ["PATH"]))
    monkeypatch.setenv("FAKE_DOCKER", str(e.docker))
    for name, value in {"ROOT": e.checkout, "BACKUPS": e.checkout / "backups", "HEALTH_TIMEOUT": 0.0,
                        "MARKER": e.checkout / "backups/in-progress"}.items():
        monkeypatch.setattr(updater, name, value)
    monkeypatch.setattr(updater.time, "sleep", lambda s: None)
    monkeypatch.setattr(updater, "MIN_FREE_BYTES", 0)
    updater.lock().close()
    return e


def test_check_lists_new_commits_with_their_notes(env):
    assert env.new().check()["commits"] == []
    sha = env.publish("v2", "Update eznginx.\n\n- Add a thing.\n- Fix another.")
    plain = env.publish("v3", "No body.")
    updater.run_check(env.new(), env.admin)
    got = env.admin.reports[-1]
    assert got["phase"] == "checked" and got["remote"] == plain
    assert got["commits"] == [{"hash": plain, "subject": "No body.", "notes": []},
                              {"hash": sha, "subject": "Update eznginx.", "notes": ["Add a thing.", "Fix another."]}]


def test_update_installs_the_confirmed_commit_after_a_backup(env, monkeypatch):
    monkeypatch.setattr(updater, "HEALTH_TIMEOUT", 5.0)
    sha = env.publish("v2")
    assert env.update(sha)
    s = env.state()
    assert s["head"] == sha and s["running"] == {"nginx": "v2", "admin": "v2"}
    assert s["volumes"]["volumes/admin-data/eznginx.db"] == "data+v2"
    assert env.admin.reports[-1]["phase"] == "done" and "setup ran" in env.admin.reports[-1]["log"]
    assert not updater.MARKER.exists()
    assert stat.S_IMODE(updater.BACKUPS.stat().st_mode) == 0o700
    backup = updater.BACKUPS / updater.backup_ids()[-1]
    assert (backup / "volumes.tar").stat().st_size and (backup / "host/secrets/credential_pepper").read_text() == "pepper"
    calls = (env.docker / "calls").read_text()
    assert calls.index(" build ") < calls.index("compose stop admin") < calls.index("run --rm") < calls.index(" up ")


@pytest.mark.parametrize("version,reason", [
    ("v2 BUILDFAIL", "build"), ("v2 UNHEALTHY", "did not become healthy"), ("v2 FALLBACK", "nginx fell back")])
def test_a_failed_update_puts_everything_back(env, monkeypatch, version, reason):
    monkeypatch.setattr(updater, "HEALTH_TIMEOUT", 0.2)
    before = env.state()
    assert not env.update(env.publish(version))
    assert env.state() == before
    last = env.admin.reports[-1]
    assert last["phase"] == "failed" and last["restored"] is True and reason in last["error"]
    assert not updater.MARKER.exists()


def test_files_changed_by_a_failed_update_are_put_back(env, monkeypatch):
    monkeypatch.setattr(updater, "HEALTH_TIMEOUT", 0.2)
    before = env.state()
    (env.public / "scripts/setup.sh").write_text("#!/bin/sh\necho broken > .env; echo x > secrets/credential_pepper\n")
    env.update(env.publish("v2 UNHEALTHY"))
    assert env.state() == before


@pytest.mark.parametrize("cut_at", ["source", "backup", "start"])
def test_an_interrupted_update_is_undone_at_the_next_start(env, monkeypatch, cut_at):
    monkeypatch.setattr(updater, "HEALTH_TIMEOUT", 5.0)
    before, target = env.state(), env.publish("v2")

    class PowerCut(BaseException):
        pass

    def phase(self, j, name, real=updater.Updater.phase):
        real(self, j, name)
        if name == cut_at:
            raise PowerCut

    with monkeypatch.context() as m:
        m.setattr(updater.Updater, "phase", phase)
        with pytest.raises(PowerCut):
            env.update(target)
    assert updater.MARKER.exists()
    updater.recover(env.new(), env.admin)
    assert env.state() == before and not updater.MARKER.exists()
    assert "interrupted" in env.admin.reports[-1]["error"] and env.admin.reports[-1]["restored"]


def test_a_failed_restore_is_reported_and_blocks_further_updates(env, monkeypatch):
    target = env.publish("v2 UNHEALTHY")
    monkeypatch.setattr(updater.Updater, "restore_volumes", lambda self, j: (_ for _ in ()).throw(updater.UpdateError("disk")))
    env.update(target)
    assert env.admin.reports[-1]["restored"] is False and "--restore" in env.admin.reports[-1]["error"]
    assert updater.MARKER.exists()
    env.update(target)
    assert "not undone completely" in env.admin.reports[-1]["error"]


def test_restore_undoes_a_finished_update(env, monkeypatch):
    monkeypatch.setattr(updater, "HEALTH_TIMEOUT", 5.0)
    before = env.state()
    env.update(env.publish("v2"))
    assert updater.restore(env.new(), yes=True) == 0
    assert env.state() == before


def test_refused_targets_change_nothing(env):
    before = env.state()
    first = before["head"]
    env.publish("v2")
    env.git("checkout", "-q", "-b", "other", first)
    stray = env.publish("evil")
    env.git("push", "-q", str(env.checkout), "other:refs/heads/stray")  # known here, not on the public main
    for target in ("", "main", "--help", "f" * 40, first, stray):
        assert not env.update(target)
        assert "Nothing was changed" in env.admin.reports[-1]["error"]
    assert env.state() == before and not updater.backup_ids()


def test_a_checkout_with_its_own_commits_is_refused(env):
    (env.checkout / "mine").write_text("x")
    env.git("add", "mine", cwd=env.checkout)
    env.git("commit", "-q", "-m", "Mine.", cwd=env.checkout)
    env.publish("v2")
    updater.run_check(env.new(), env.admin)
    assert "not in the public repository" in env.admin.reports[-1]["error"]


def test_local_edits_survive_and_conflicting_ones_stop_the_update(env, monkeypatch):
    monkeypatch.setattr(updater, "HEALTH_TIMEOUT", 5.0)
    (env.checkout / ".gitignore").write_text("edited\n")
    assert env.update(env.publish("v2"))
    assert (env.checkout / ".gitignore").read_text() == "edited\n"
    (env.public / ".gitignore").write_text("upstream\n")
    assert not env.update(env.publish("v3"))
    assert (env.checkout / ".gitignore").read_text() == "edited\n"
    assert (env.checkout / "VERSION").read_text() == "v2\n"


def test_only_the_last_backups_are_kept(env):
    for i in range(5):
        d = updater.BACKUPS / ("2026010%dT000000Z" % (i + 1))
        d.mkdir()
        (d / "journal.json").write_text("{}")
    updater.Updater.prune()
    assert updater.backup_ids() == ["2026010%dT000000Z" % i for i in (3, 4, 5)]


@pytest.mark.parametrize("bind,url", [("127.0.0.1:8000", "http://127.0.0.1:8000"), ("8005", "http://127.0.0.1:8005"),
                                      ("0.0.0.0:80", "http://127.0.0.1:80"), ("10.0.0.5:81", "http://10.0.0.5:81")])
def test_admin_url(bind, url):
    assert updater.admin_url(bind) == url


@pytest.mark.parametrize("image,tag", [("eznginx-admin:dev", "eznginx-admin:ez-rollback"), ("a/b", "a/b:ez-rollback"),
                                       ("reg:5000/a", "reg:5000/a:ez-rollback")])
def test_rollback_name(image, tag):
    assert updater.rollback_name(image) == tag


def test_install_as_root_needs_a_root_owned_checkout(env, monkeypatch):
    monkeypatch.setattr(updater.os, "geteuid", lambda: 0)
    if env.checkout.stat().st_uid != 0:
        with pytest.raises(updater.UpdateError, match="as that user"):
            updater.install_service()
