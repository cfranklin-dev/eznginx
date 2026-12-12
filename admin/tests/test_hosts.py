import pytest

from eznginx.extensions import db
from eznginx.models import AuditLog, ProxyHost

from .conftest import make_cert


def host_data(**kw):
    data = {"domain": "app.example.com", "aliases": "", "upstream_type": "docker",
            "upstream_scheme": "http", "upstream_host": "whoami", "upstream_port": "80",
            "max_body_mb": "25", "hsts": "y", "enabled": "y"}
    data.update(kw)
    return {k: v for k, v in data.items() if v is not None}


def all_hosts(app):
    with app.app_context():
        return [(h.domain, h.aliases, h.upstream_type, h.upstream_host, h.upstream_port)
                for h in db.session.query(ProxyHost).order_by(ProxyHost.id)]


def test_hosts_require_login(app, admin):
    assert app.test_client().get("/hosts").status_code == 302


def test_create_each_upstream_type(app, client):
    assert client.post("/hosts/new", data=host_data()).status_code == 302
    assert client.post("/hosts/new", data=host_data(domain="Grafana.Example.com", upstream_type="host",
                                                    upstream_host="ignored", upstream_port="3000")).status_code == 302
    assert client.post("/hosts/new", data=host_data(domain="nas.example.com", upstream_type="ip",
                                                    upstream_host="192.168.1.20", upstream_port="5001",
                                                    upstream_scheme="https")).status_code == 302
    assert all_hosts(app) == [
        ("app.example.com", [], "docker", "whoami", 80),
        ("grafana.example.com", [], "host", "", 3000),
        ("nas.example.com", [], "ip", "192.168.1.20", 5001),
    ]
    page = client.get("/hosts").get_data(as_text=True)
    assert "http://whoami:80" in page and "http://host:3000" in page and "https://192.168.1.20:5001" in page


def test_invalid_input_is_rejected_with_messages(app, client):
    resp = client.post("/hosts/new", data=host_data(domain="bad domain;", upstream_host="who;ami",
                                                    upstream_port="70000"))
    body = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "not a valid domain name" in body
    assert "Use the container or service name" in body
    assert "Ports range from 1 to 65535" in body
    assert all_hosts(app) == []


def test_ip_upstream_refuses_loopback(app, client):
    body = client.post("/hosts/new", data=host_data(upstream_type="ip", upstream_host="127.0.0.1")).get_data(as_text=True)
    assert "can&#39;t be used as an upstream" in body


def test_names_must_be_unique_across_hosts(app, client):
    client.post("/hosts/new", data=host_data(aliases="www.example.com"))
    body = client.post("/hosts/new", data=host_data(domain="www.example.com")).get_data(as_text=True)
    assert "Already used by another host: www.example.com" in body
    assert len(all_hosts(app)) == 1


def test_aliases_are_normalised_and_exclude_the_domain(app, client):
    client.post("/hosts/new", data=host_data(aliases="WWW.example.com, app.example.com\napi.example.com"))
    assert all_hosts(app)[0][1] == ["www.example.com", "api.example.com"]


def test_edit_toggle_delete(app, client):
    client.post("/hosts/new", data=host_data())
    with app.app_context():
        hid = db.session.query(ProxyHost).one().id
    page = client.get("/hosts/%d/edit" % hid).get_data(as_text=True)
    assert 'value="app.example.com"' in page
    client.post("/hosts/%d/edit" % hid, data=host_data(upstream_port="8080"))
    assert all_hosts(app)[0][4] == 8080

    resp = client.post("/hosts/%d/toggle" % hid, headers={"HX-Request": "true"})
    assert resp.headers["HX-Trigger"] == "ez-changed" and b">Off<" in resp.data

    resp = client.post("/hosts/%d/delete" % hid, headers={"HX-Request": "true"})
    assert resp.status_code == 200 and resp.data == b""
    assert all_hosts(app) == []
    with app.app_context():
        actions = [a.action for a in db.session.query(AuditLog)]
    assert actions == ["host.created", "host.updated", "host.disabled", "host.deleted"]


def test_upstream_fields_partial_swaps_by_type(client):
    assert b"host.docker.internal" in client.get("/hosts/upstream-fields?upstream_type=host").data
    assert b"IPv4 or IPv6" in client.get("/hosts/upstream-fields?upstream_type=ip").data
    assert b"eznginx-apps" in client.get("/hosts/upstream-fields?upstream_type=docker").data


def test_inline_domain_validation(client):
    assert b"not a valid domain name" in client.post("/hosts/validate-domain", data={"domain": "x y"}).data
    assert b"error" not in client.post("/hosts/validate-domain", data={"domain": "ok.example.com"}).data


def test_hsts_preload_needs_hsts(app, client):
    make_cert(app, ["app.example.com"])
    body = client.post("/hosts/new", data=host_data(hsts=None, hsts_preload="y", https_mode="redirect")).get_data(as_text=True)
    assert "Preload needs HSTS" in body


def test_new_hosts_are_http_only(app, client):
    page = client.get("/hosts/new").get_data(as_text=True)
    assert "served over <strong>HTTP only</strong>" in page and 'name="https_mode" value="off"' in page
    assert client.post("/hosts/new", data=host_data()).status_code == 302
    with app.app_context():
        assert db.session.query(ProxyHost).one().https_mode == "off"
    assert "HTTP only" in client.get("/hosts").get_data(as_text=True)


@pytest.mark.parametrize("mode", ["on", "redirect"])
def test_https_needs_a_certificate_covering_every_name(app, client, mode):
    body = client.post("/hosts/new", data=host_data(https_mode=mode)).get_data(as_text=True)
    assert "HTTPS needs a valid certificate" in body and all_hosts(app) == []
    make_cert(app, ["app.example.com"])
    body = client.post("/hosts/new", data=host_data(https_mode=mode, aliases="www.example.com")).get_data(as_text=True)
    assert "HTTPS needs a valid certificate" in body
    assert client.post("/hosts/new", data=host_data(https_mode=mode)).status_code == 302
    with app.app_context():
        assert db.session.query(ProxyHost).one().https_mode == mode


def test_https_choice_appears_once_a_certificate_exists(app, client):
    client.post("/hosts/new", data=host_data())
    assert 'name="https_mode" value="off"' in client.get("/hosts/1/edit").get_data(as_text=True)
    make_cert(app, ["*.example.com"])
    assert "Turn on HTTPS" in client.get("/hosts").get_data(as_text=True)
    page = client.get("/hosts/1/edit").get_data(as_text=True)
    assert "<select" in page and "redirect HTTP to HTTPS" in page
    assert client.post("/hosts/1/edit", data=host_data(https_mode="redirect")).status_code == 302
    assert "HTTPS + redirect" in client.get("/hosts").get_data(as_text=True)


def test_invalid_https_mode_is_refused(app, client):
    assert "Not a valid choice" in client.post("/hosts/new", data=host_data(https_mode="always")).get_data(as_text=True)
