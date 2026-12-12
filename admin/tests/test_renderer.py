"""Renderer: golden files for every template combination, coverage rules, fuzzing, diffs.

Regenerate golden files after an intended template change with:
    UPDATE_GOLDEN=1 .venv/bin/python -m pytest admin/tests/test_renderer.py
then review `git diff admin/tests/golden` line by line before committing.
"""
import json
import os
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from eznginx.models import Certificate, ProxyHost
from eznginx.nginx import renderer

GOLDEN = Path(__file__).parent / "golden"
RID = "20261201T000000Z-abcdef"
NOW = datetime(2026, 12, 1)
RELEASES = "/etc/eznginx/releases"
CERTS = "/etc/eznginx/certs"


def host(id, domain, **kw):
    d = dict(aliases_json="[]", upstream_type="docker", upstream_scheme="http", upstream_host="whoami",
             upstream_port=80, websockets=False, max_body_mb=25, https_mode="redirect", hsts=True,
             hsts_preload=False, enabled=True)
    d.update(kw)
    return ProxyHost(id=id, domain=domain, **d)


def cert(id, domains, days=60, serial="01"):
    return Certificate(id=id, domains_json=json.dumps(domains), key_type="ecdsa-p256", status="valid",
                       serial=serial, not_before=NOW - timedelta(days=1), not_after=NOW + timedelta(days=days))


@pytest.fixture(autouse=True)
def files_exist(monkeypatch):
    monkeypatch.setattr(renderer, "cert_files_exist", lambda d: True)


def scenario():
    hosts = [
        host(1, "app.example.com", aliases_json='["www.example.com"]'),
        host(2, "grafana.example.com", upstream_type="host", upstream_host="", upstream_port=3000,
             upstream_scheme="https", websockets=True, max_body_mb=0, hsts=False),
        host(3, "nas.example.com", upstream_type="ip", upstream_host="2001:db8::10", upstream_port=5001,
             hsts_preload=True),
        host(4, "off.example.com", enabled=False),
        host(5, "nocert.other.org"),
        host(6, "secure.example.com", upstream_host="secure-svc", upstream_port=8443, upstream_scheme="https"),
        host(7, "legacy.example.com", upstream_type="ip", upstream_host="192.168.1.20", upstream_port=8080),
        host(8, "private.example.com", auth_required=True, websockets=True),
        host(9, "plain.other.org", https_mode="off", hsts_preload=True),          # HTTP only, no cert needed
        host(10, "both.example.com", https_mode="on", hsts_preload=True),        # HTTP and HTTPS, no HSTS
    ]
    certs = [cert(10, ["app.example.com", "www.example.com"]), cert(11, ["*.example.com"])]
    return hosts, certs


AUTH = renderer.AuthSettings("auth.example.com", "example.com")


def test_golden_files():
    hosts, certs = scenario()
    result = renderer.render(hosts, certs, RELEASES, CERTS, RID, NOW, auth=AUTH)
    assert sorted(result.files, key=lambda n: (len(n), n)) == sorted(["conf.d/auth-portal.conf", "conf.d/host-1.conf", "conf.d/host-2.conf",
                                    "conf.d/host-3.conf", "conf.d/host-6.conf", "conf.d/host-7.conf",
                                    "conf.d/host-8.conf", "conf.d/host-9.conf", "conf.d/host-10.conf",
                                    "nginx.conf"], key=lambda n: (len(n), n))
    assert result.portal_ready
    assert [h.id for h in result.awaiting] == [5]
    for name, content in result.files.items():
        path = GOLDEN / name.replace("/", "__")
        if os.environ.get("UPDATE_GOLDEN"):
            path.parent.mkdir(exist_ok=True)
            path.write_text(content)
        assert path.exists(), "missing golden file %s (run with UPDATE_GOLDEN=1)" % path.name
        assert content == path.read_text(), "%s differs from its golden file" % name


def test_secure_defaults_are_present():
    hosts, certs = scenario()
    files = renderer.render(hosts, certs, RELEASES, CERTS, RID, NOW, auth=AUTH).files
    main = files["nginx.conf"]
    for needle in ("server_tokens off;", "ssl_protocols TLSv1.2 TLSv1.3;", "ssl_session_tickets off;",
                   "return 444;", "ssl_reject_handshake on;", "add_header X-EZ-Release %s always;" % RID,
                   "listen 127.0.0.1:8081;", "include %s/%s/conf.d/*.conf;" % (RELEASES, RID),
                   "limit_req_zone", "resolver 127.0.0.11"):
        assert needle in main
    for name, body in files.items():
        if name.startswith("conf.d/host-"):
            if name not in ("conf.d/host-9.conf", "conf.d/host-10.conf"):
                assert "return 301 https://$host$request_uri;" in body
            assert "proxy_set_header Cookie $ez_upstream_cookie;" in body
            if name != "conf.d/host-8.conf":
                assert 'proxy_set_header X-Auth-User "";' in body
            assert 'add_header X-Content-Type-Options "nosniff" always;' in body
            assert body.count("{") == body.count("}")
    assert "Strict-Transport-Security" not in files["conf.d/host-2.conf"]
    assert "includeSubDomains; preload" in files["conf.d/host-3.conf"]
    assert "server [2001:db8::10]:5001;" in files["conf.d/host-3.conf"]
    assert "server host.docker.internal:3000;" in files["conf.d/host-2.conf"]
    assert "set $ez_upstream http://whoami:80;" in files["conf.d/host-1.conf"]
    assert "proxy_ssl_name secure-svc;" in files["conf.d/host-6.conf"]
    assert "ssl_certificate %s/10/current/fullchain.pem;" % CERTS in files["conf.d/host-1.conf"]
    assert "ssl_certificate %s/11/current/fullchain.pem;" % CERTS in files["conf.d/host-6.conf"]
    private = files["conf.d/host-8.conf"]
    for needle in ("auth_request /_ez_auth;", "internal;", "proxy_pass http://$ez_portal_upstream/verify;",
                   "error_page 401 = @ez_login;",
                   "return 302 https://auth.example.com/login?rd=$scheme://$host$request_uri;",
                   "proxy_set_header X-Auth-User $ez_auth_user;"):
        assert needle in private
    portal = files["conf.d/auth-portal.conf"]
    assert "server_name auth.example.com;" in portal and "location = /verify" in portal
    assert "limit_req zone=ez_login" in portal


def test_https_modes():
    hosts, certs = scenario()
    files = renderer.render(hosts, certs, RELEASES, CERTS, RID, NOW, auth=AUTH).files
    plain, both = files["conf.d/host-9.conf"], files["conf.d/host-10.conf"]
    # HTTP only: proxied on port 80, no TLS, no redirect, no HSTS, even without a certificate.
    assert "listen 80;" in plain and "proxy_pass $ez_upstream;" in plain
    for needle in ("listen 443", "ssl_certificate", "return 301", "Strict-Transport-Security"):
        assert needle not in plain
    # HTTP and HTTPS: proxied on both ports, never HSTS (that would force HTTPS).
    assert both.count("proxy_pass $ez_upstream;") == 2 and "listen 443 ssl;" in both
    assert "return 301" not in both and "Strict-Transport-Security" not in both
    assert "ssl_certificate %s/11/current/fullchain.pem;" % CERTS in both


def test_https_hosts_without_a_certificate_are_never_downgraded():
    for mode in ("on", "redirect"):
        r = renderer.render([host(1, "app.other.org", https_mode=mode)], [], RELEASES, CERTS, RID, NOW)
        assert [h.id for h in r.awaiting] == [1] and "conf.d/host-1.conf" not in r.files
    r = renderer.render([host(1, "app.other.org", https_mode="off")], [], RELEASES, CERTS, RID, NOW)
    assert not r.awaiting and "conf.d/host-1.conf" in r.files


def test_sign_in_needs_https_redirect():
    hosts, certs = scenario()
    for mode in ("off", "on"):
        h = host(8, "private.example.com", auth_required=True, https_mode=mode)
        r = renderer.render([h], certs, RELEASES, CERTS, RID, NOW, auth=AUTH)
        assert "conf.d/host-8.conf" not in r.files
        assert [(x.id, why) for x, why in r.blocked] == [(8, "Sign-in needs HTTPS with the redirect from HTTP turned on.")]


def test_protected_hosts_wait_for_the_portal():
    hosts, certs = scenario()
    r = renderer.render(hosts, certs, RELEASES, CERTS, RID, NOW)
    assert "conf.d/host-8.conf" not in r.files and not r.portal_ready
    assert [(h.id, why) for h, why in r.blocked] == [(8, "Set the login portal domain in Settings.")]
    r = renderer.render(hosts, [cert(10, ["app.example.com"])], RELEASES, CERTS, RID, NOW,
                        auth=renderer.AuthSettings("auth.other.org", "other.org"))
    assert r.blocked == [] and "awaiting"  # host 8 has no certificate here at all
    r = renderer.render(hosts, certs + [cert(12, ["auth.other.org"])], RELEASES, CERTS, RID, NOW,
                        auth=renderer.AuthSettings("auth.other.org", "other.org"))
    assert [(h.id, why) for h, why in r.blocked] == [
        (8, "private.example.com is not under the portal cookie domain other.org.")]


def test_bad_portal_settings_are_refused():
    hosts, certs = scenario()
    for auth in (renderer.AuthSettings("auth.example.com", "other.org"),
                 renderer.AuthSettings("bad;name", "example.com")):
        with pytest.raises(renderer.RenderError):
            renderer.render(hosts, certs, RELEASES, CERTS, RID, NOW, auth=auth)


def test_expired_or_missing_certificates_leave_hosts_waiting(monkeypatch):
    h = [host(1, "app.example.com")]
    assert renderer.render(h, [cert(1, ["app.example.com"], days=-1)], RELEASES, CERTS, RID, NOW).awaiting
    unissued = cert(2, ["app.example.com"])
    unissued.serial = None
    assert renderer.render(h, [unissued], RELEASES, CERTS, RID, NOW).awaiting
    monkeypatch.setattr(renderer, "cert_files_exist", lambda d: False)
    assert renderer.render(h, [cert(3, ["app.example.com"])], RELEASES, CERTS, RID, NOW).awaiting


def test_partial_coverage_is_not_enough():
    h = [host(1, "app.example.com", aliases_json='["api.example.com"]')]
    r = renderer.render(h, [cert(1, ["app.example.com"])], RELEASES, CERTS, RID, NOW)
    assert r.awaiting and "conf.d/host-1.conf" not in r.files


def test_latest_expiring_certificate_wins():
    h = [host(1, "app.example.com")]
    certs = [cert(1, ["app.example.com"], days=10), cert(2, ["*.example.com"], days=80)]
    body = renderer.render(h, certs, RELEASES, CERTS, RID, NOW).files["conf.d/host-1.conf"]
    assert "/2/current/" in body


@pytest.mark.parametrize("field,value", [
    ("upstream_host", "whoami;evil"), ("upstream_host", "a b"), ("domain", "x.com { }"),
    ("aliases_json", '["ok.example.com", "bad;name.example.com"]'), ("upstream_port", 0),
    ("upstream_type", "unix"), ("upstream_scheme", "gopher"), ("max_body_mb", -5),
    ("https_mode", "always"), ("https_mode", "off;evil"),
])
def test_tampered_database_values_are_refused(field, value):
    h = host(1, "app.example.com")
    setattr(h, field, value)
    with pytest.raises(renderer.RenderError):
        renderer.render([h], [cert(1, ["*.example.com", "app.example.com", "x.com"])], RELEASES, CERTS, RID, NOW)


def test_release_id_is_validated():
    with pytest.raises(renderer.RenderError):
        renderer.render([], [], RELEASES, CERTS, "../../etc", NOW)


# ---- fuzzing: arbitrary field values never inject config ----------------------------
@settings(max_examples=300, deadline=None)
@given(domain=st.text(max_size=40), upstream=st.text(max_size=40), aliases=st.lists(st.text(max_size=20), max_size=3))
def test_fuzz_render_never_injects(domain, upstream, aliases):
    h = host(1, domain or "x", upstream_host=upstream, aliases_json=json.dumps(aliases))
    try:
        r = renderer.render([h], [cert(1, ["*" + "." + "example.com"])], RELEASES, CERTS, RID, NOW)
    except renderer.RenderError:
        return
    for body in r.files.values():
        assert body.count("{") == body.count("}")
        for raw in [domain, upstream] + aliases:
            if any(c in raw for c in ';{}#$"\'\\') and len(raw) > 2:
                assert raw not in body


# ---- releases on disk and diffs -----------------------------------------------------
def test_write_diff_and_prune(tmp_path):
    rdir = str(tmp_path)
    hosts, certs = scenario()
    r1 = renderer.render(hosts, certs, rdir, CERTS, RID, NOW)
    renderer.write_release(rdir, r1)
    os.symlink(RID, os.path.join(rdir, "current"))
    assert oct(os.stat(os.path.join(rdir, RID, "nginx.conf")).st_mode & 0o777) == "0o644"

    # Same config under a new ID: no differences once release paths are masked.
    r2 = renderer.render(hosts, certs, rdir, CERTS, "20261201T000001Z-123456", NOW)
    old = renderer.read_release(rdir, RID)
    diff, changed = renderer.diff_releases(rdir, RID, old, r2.release_id, r2.files)
    assert (diff, changed) == ("", 0)

    hosts[0].upstream_port = 8080
    r3 = renderer.render(hosts, certs, rdir, CERTS, "20261201T000002Z-123456", NOW)
    diff, changed = renderer.diff_releases(rdir, RID, old, r3.release_id, r3.files)
    assert changed == 1 and "+        set $ez_upstream http://whoami:8080;" in diff

    for i in range(25):
        rr = renderer.render([], [], rdir, CERTS, "20261201T0001%02dZ-aaaaaa" % i, NOW)
        renderer.write_release(rdir, rr)
    removed = renderer.prune_releases(rdir, keep=20)
    remaining = [d for d in os.listdir(rdir) if renderer.RELEASE_ID_RE.match(d)]
    assert RID in remaining  # current is protected even though it is the oldest
    assert len(removed) == 5 and len(remaining) == 21
