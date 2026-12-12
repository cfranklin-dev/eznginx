#!/usr/bin/env python3
"""A stand-in for the docker CLI, for test_updater.py. State lives in $FAKE_DOCKER/:

    tags.json      image name -> image id
    running.json   service -> image id
    volumes/<v>/   volume contents
    calls          one line per call

"Building" makes an image whose id is the content of the checkout's VERSION file. Version
markers: BUILDFAIL fails the build, UNHEALTHY never gets healthy, FALLBACK makes nginx serve
another release. Starting any version but v1 rewrites the database, as a
migration would.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

STATE = Path(os.environ["FAKE_DOCKER"])
IMAGES = {"nginx": "ez-nginx:dev", "admin": "ez-admin:dev"}
VOLUMES = ("admin-data", "certs", "nginx-releases")


def load(name):
    return json.loads((STATE / name).read_text())


def save(name, value):
    (STATE / name).write_text(json.dumps(value))


def compose(args):
    running = load("running.json")
    version = " ".join(running.values())
    if args[0] == "config":
        print(json.dumps({"services": {s: {"image": i} for s, i in IMAGES.items()},
                          "volumes": {v: {"name": "ez_" + v} for v in VOLUMES}}))
    elif args[0] == "ps":
        print("c-" + args[-1] if args[-1] in running else "")
    elif args[0] == "exec" and "readlink" in args:
        print("bootstrap" if "FALLBACK" in version else "rel-1")
    elif args[0] == "build":
        v = Path("VERSION").read_text().strip()
        print("building " + v)
        if "BUILDFAIL" in v:
            return 1
        save("tags.json", dict(load("tags.json"), **{i: v for i in IMAGES.values()}))
    elif args[0] == "stop":
        running.pop("admin", None)
        save("running.json", running)
    elif args[0] == "down":
        save("running.json", {})
    elif args[0] == "up":
        new = {s: load("tags.json")[i] for s, i in IMAGES.items()}
        if new["admin"] not in ("v1", running.get("admin")):
            db = STATE / "volumes/admin-data/eznginx.db"
            db.write_text(db.read_text() + "+" + new["admin"])
        save("running.json", new)
    return 0


def main(args):
    with open(STATE / "calls", "a") as fh:
        fh.write(" ".join(args) + "\n")
    if args[0] == "compose":
        args = args[1:]
        return compose(args[2:] if args[0] == "--progress" else args)
    if args[0] == "inspect":
        image = load("running.json")[args[-1][2:]]
        print(image if args[2] == "{{.Image}}" else "running " + ("unhealthy" if "UNHEALTHY" in image else "healthy"))
    elif args[0] == "tag":
        tags = load("tags.json")
        save("tags.json", dict(tags, **{args[2]: tags.get(args[1], args[1])}))
    elif args[0] == "run":
        at = args.index("--entrypoint")
        cmd = [a.replace("/v", str(STATE / "volumes")) for a in [args[at + 1]] + args[at + 3:]]
        return subprocess.run(cmd).returncode
    return 0


sys.exit(main(sys.argv[1:]))
