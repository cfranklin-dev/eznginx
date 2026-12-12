"""Dashboard: the "Hosts and certificates" card links to each site."""
import re

from .conftest import make_cert


def _add(app, domain, aliases=(), **kw):
    from eznginx.extensions import db
    from eznginx.models import ProxyHost

    with app.app_context():
        host = ProxyHost(domain=domain, upstream_type="docker", upstream_host="app", upstream_port=80, **kw)
        host.aliases = list(aliases)
        db.session.add(host)
        db.session.commit()


def _links(client):
    body = client.get("/").get_data(as_text=True)
    return body, re.findall(r'<a href="(https?://[^"]+)" target="_blank" rel="noopener noreferrer">', body)


def test_hosts_link_to_their_sites_with_the_scheme_they_are_served_on(app, client):
    make_cert(app, ["*.example.com"])
    _add(app, "plain.example.com")
    _add(app, "secure.example.com", aliases=["www.example.com"], https_mode="redirect")
    _add(app, "both.example.com", https_mode="on")
    body, links = _links(client)
    site_links = [u for u in links if u.endswith("example.com/")]
    assert site_links == ["https://both.example.com/", "http://plain.example.com/",
                          "https://secure.example.com/", "https://www.example.com/"]
    assert "3 hosts</a> configured" in body
    assert "*.example.com" in body and "59 days" in body  # certificate expiry is still listed


def test_names_that_cannot_be_opened_are_not_links(app, client):
    make_cert(app, ["*.example.com"])
    _add(app, "off.example.com", enabled=False)
    _add(app, "waiting.example.org", https_mode="redirect")          # no certificate covers it
    _add(app, "blocked.example.com", auth_required=True)              # sign-in needs HTTPS
    _add(app, "*.wild.example.com")
    body, links = _links(client)
    for name in ("off.example.com", "waiting.example.org", "blocked.example.com", "*.wild.example.com"):
        assert name in body
        assert not [u for u in links if name in u]
