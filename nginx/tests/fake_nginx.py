#!/usr/bin/env python3
"""A tiny stand-in for the nginx binary, used to test the agent without Docker.

  fake_nginx.py -v                       print a version string
  fake_nginx.py -t -c FILE               "test" FILE: fails if it contains BROKEN
  fake_nginx.py -c FILE -g 'daemon off;' serve /healthz on $FAKE_HEALTH_PORT

While running it re-reads FILE on SIGHUP (following symlinks, like nginx) and
reports the release named by "X-EZ-Release <id>" in the file. If the file
contains UNHEALTHY, /healthz returns 500.
"""
import http.server
import os
import re
import signal
import sys
import threading

STATE = {"release": None, "healthy": True}


def read_conf(path):
    with open(path) as fh:
        text = fh.read()
    m = re.search(r"X-EZ-Release\s+([^\s;]+)", text)
    return text, (m.group(1) if m else None)


class Health(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        code = 200 if STATE["healthy"] and self.path == "/healthz" else 500
        self.send_response(code)
        if STATE["release"]:
            self.send_header("X-EZ-Release", STATE["release"])
        self.end_headers()
        self.wfile.write(b"ok\n")

    def log_message(self, *args):
        pass


def main(argv):
    if "-v" in argv:
        sys.stderr.write("nginx version: fake/1.0\n")
        return 0
    conf = argv[argv.index("-c") + 1]
    if "-t" in argv:
        text, _ = read_conf(conf)
        if "BROKEN" in text:
            sys.stderr.write("nginx: [emerg] unexpected BROKEN in %s\n" % conf)
            return 1
        sys.stderr.write("nginx: configuration file %s test is successful\n" % conf)
        return 0

    def load(*_):
        text, release = read_conf(conf)
        STATE["release"] = release
        STATE["healthy"] = "UNHEALTHY" not in text

    load()
    stop = threading.Event()
    signal.signal(signal.SIGHUP, load)
    signal.signal(signal.SIGQUIT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    server = http.server.ThreadingHTTPServer(("127.0.0.1", int(os.environ["FAKE_HEALTH_PORT"])), Health)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    while not stop.wait(0.1):
        pass
    server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
