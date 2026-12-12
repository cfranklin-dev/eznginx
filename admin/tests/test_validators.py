import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from eznginx import validators as v

FORBIDDEN = set(';{}#$"\'\\`') | set(" \t\r\n\x0b\x0c")


@pytest.mark.parametrize("raw,expected", [
    ("App.Example.com", "app.example.com"),
    ("app.example.com.", "app.example.com"),
    ("*.example.com", "*.example.com"),
    ("bücher.example", "xn--bcher-kva.example"),
    ("  a-b.example.co.uk ", "a-b.example.co.uk"),
])
def test_normalize_domain_accepts(raw, expected):
    assert v.normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "localhost", "example", "-bad.example.com", "bad-.example.com", "a..b.com",
    "app.example.com;", "app.example.com { }", "$host.example.com", "a b.example.com",
    "foo.*.example.com", "*.com", "**.example.com", "1.2.3.4", "http://example.com",
    "example.com:443", "user@example.com", "a" * 64 + ".com", ("a" * 60 + ".") * 5 + "com",
    "app.exa\nmple.com", "app\x00.example.com",
])
def test_normalize_domain_rejects(raw):
    with pytest.raises(v.Invalid):
        v.normalize_domain(raw)


def test_wildcard_can_be_refused():
    with pytest.raises(v.Invalid):
        v.normalize_domain("*.example.com", allow_wildcard=False)


def test_parse_domain_list_dedupes_and_limits():
    assert v.parse_domain_list("a.example.com, b.example.com\nA.example.com") == ["a.example.com", "b.example.com"]
    with pytest.raises(v.Invalid):
        v.parse_domain_list(" ".join("h%d.example.com" % i for i in range(21)))
    with pytest.raises(v.Invalid):
        v.parse_domain_list("", allow_empty=False)


@pytest.mark.parametrize("name", ["whoami", "my_app", "app.v2", "a-b"])
def test_docker_service_accepts(name):
    assert v.docker_service(name) == name


@pytest.mark.parametrize("name", ["", "-app", "app;", "app name", "a" * 64, "app:80", "app/x", "$app"])
def test_docker_service_rejects(name):
    with pytest.raises(v.Invalid):
        v.docker_service(name)


def test_ports_and_schemes():
    assert v.port("8080") == 8080
    for bad in (0, 65536, "x", None, -1):
        with pytest.raises(v.Invalid):
            v.port(bad)
    assert v.scheme("https") == "https"
    with pytest.raises(v.Invalid):
        v.scheme("ftp")


def test_ip_literal():
    assert v.ip_literal("10.0.0.5") == "10.0.0.5"
    assert v.ip_literal("[2001:db8::0:1]") == "2001:db8::1"
    for bad in ("127.0.0.1", "::1", "0.0.0.0", "169.254.169.254", "224.0.0.1", "fe80::1", "nope", "10.0.0.5;"):
        with pytest.raises(v.Invalid):
            v.ip_literal(bad)


def test_upstream_dispatch():
    assert v.upstream("docker", "whoami", 80) == ("whoami", 80)
    assert v.upstream("host", "ignored", 3000) == ("", 3000)
    assert v.upstream("ip", "192.168.1.10", 8443) == ("192.168.1.10", 8443)
    with pytest.raises(v.Invalid):
        v.upstream("unix", "x", 1)


def test_zone_and_coverage_helpers():
    assert v.in_zone("app.example.com", "example.com")
    assert v.in_zone("*.example.com", "example.com")
    assert v.in_zone("example.com", "example.com")
    assert not v.in_zone("badexample.com", "example.com")
    assert v.cert_covers(["*.example.com"], "app.example.com")
    assert not v.cert_covers(["*.example.com"], "a.b.example.com")
    assert not v.cert_covers(["*.example.com"], "example.com")
    assert v.cert_covers(["*.example.com"], "*.example.com")
    assert not v.cert_covers(["app.example.com"], "*.example.com")
    assert v.all_covered(["example.com", "*.example.com"], ["example.com", "www.example.com"])


# ---- fuzzing: nothing that passes a validator can carry NGINX syntax ------------------
@settings(max_examples=400, deadline=None)
@given(st.text(min_size=0, max_size=80))
def test_fuzz_domain(s):
    try:
        out = v.normalize_domain(s)
    except v.Invalid:
        return
    assert not (set(out) & FORBIDDEN)
    assert out.isascii() and out == out.lower()


@settings(max_examples=300, deadline=None)
@given(st.text(min_size=0, max_size=70))
def test_fuzz_docker_service(s):
    try:
        out = v.docker_service(s)
    except v.Invalid:
        return
    assert not (set(out) & FORBIDDEN)


@settings(max_examples=300, deadline=None)
@given(st.text(min_size=0, max_size=50))
def test_fuzz_ip(s):
    try:
        out = v.ip_literal(s)
    except v.Invalid:
        return
    assert not (set(out) & FORBIDDEN)


@settings(max_examples=300, deadline=None)
@given(st.text(min_size=1, max_size=40))
def test_fuzz_assert_safe(s):
    try:
        out = v.assert_safe(s)
    except v.Invalid:
        return
    assert not (set(out) & FORBIDDEN) and out.isprintable()
