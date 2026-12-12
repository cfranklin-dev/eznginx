import re
from pathlib import Path

import pytest

from eznginx import create_auth_app
from eznginx.config import ConfigError, read_secret

from .conftest import PEPPER, TOKEN, create_admin


def test_dashboard_shows_agent_status(client):
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "Running" in body
    assert "bootstrap" in body
    assert 'hx-get="/partials/agent-status"' in body


def test_status_partial_is_a_fragment(client):
    resp = client.get("/partials/agent-status", headers={"HX-Request": "true"})
    body = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "<html" not in body
    assert "PID 42" in body


def test_dashboard_when_agent_is_down(app, client, tmp_path):
    app.config["EZ_AGENT_SOCKET"] = str(tmp_path / "missing.sock")
    body = client.get("/").get_data(as_text=True)
    assert "Agent unreachable" in body


def test_security_headers(client):
    resp = client.get("/")
    csp = resp.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp
    assert "unsafe-eval" not in csp and "unsafe-inline" not in csp
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Cache-Control"] == "no-store"


def test_htmx_is_served_locally(client):
    body = client.get("/").get_data(as_text=True)
    assert "/static/htmx.min.js" in body
    assert "unpkg" not in body and "cdn" not in body.lower()
    assert client.get("/static/htmx.min.js").status_code == 200


def test_health_endpoints(app, tmp_path):
    assert app.test_client().get("/healthz").status_code == 200
    auth = create_auth_app({"SECRET_KEY": "s" * 64, "EZ_AGENT_TOKEN": TOKEN,
                            "EZ_CREDENTIAL_PEPPER": PEPPER, "EZ_DATA_DIR": str(tmp_path)})
    assert auth.test_client().get("/healthz").status_code == 200


def test_missing_secret_is_a_clear_error(tmp_path):
    with pytest.raises(ConfigError, match="scripts/setup.sh"):
        read_secret("agent_token", secrets_dir=str(tmp_path))


def test_short_secret_is_refused(tmp_path):
    (tmp_path / "agent_token").write_text("short")
    with pytest.raises(ConfigError, match="at least"):
        read_secret("agent_token", secrets_dir=str(tmp_path))


# ---- theme and logo -------------------------------------------------------------------
STYLESHEET = "mydamncss-eznginx.css"
PACKAGE = Path(__file__).resolve().parents[1] / "eznginx"
TEMPLATES = [p for d in ("admin_ui", "auth_portal") for p in sorted((PACKAGE / d / "templates").rglob("*.html"))]


def _css_tokens(css):
    """(light, dark) maps of the --damn-* colours."""
    light_src, dark_src = re.search(
        r":root \{(.*?)\n\}\n\n@media \(prefers-color-scheme: dark\) \{\n  :root \{(.*?)\n  \}\n\}", css, re.S).groups()
    light, dark = (dict(re.findall(r"--damn-([\w-]+): (#[0-9a-f]{6});", src)) for src in (light_src, dark_src))
    return light, {**light, **dark}


def _contrast(a, b):
    def lum(h):
        ch = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        ch = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in ch]
        return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2]
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_stylesheet_is_readable_in_both_modes(client):
    css = client.get("/static/" + STYLESHEET).get_data(as_text=True)
    softs = ("accent-soft", "ok-soft", "warn-soft", "danger-soft")
    text = [(fg, bg) for fg in ("text", "muted", "accent-text") for bg in ("bg", "surface")]
    text += [("text", bg) for bg in softs + ("sunken",)]
    text += [(c, c + "-soft") for c in ("ok", "warn", "danger")]
    text += [("on-" + c, c) for c in ("accent", "second", "danger")]
    edges = [("control", "bg"), ("danger", "bg")]
    for mode, tokens in zip(("light", "dark"), _css_tokens(css)):
        low = {(f, b): round(_contrast(tokens[f], tokens[b]), 2)
               for pairs, least in ((text, 4.5), (edges, 3)) for f, b in pairs
               if _contrast(tokens[f], tokens[b]) < least}
        assert not low, mode


def test_templates_only_use_what_the_stylesheet_provides():
    css = (PACKAGE / "static" / STYLESHEET).read_text()
    known = set(re.findall(r"\.([a-z][\w-]*)", re.sub(r"/\*.*?\*/", "", css, flags=re.S)))
    assert {"btn", "card", "alert", "stack"} <= known
    for path in TEMPLATES:
        src = path.read_text()
        for value in re.findall(r'class="((?:\{\{.*?\}\}|[^"])*)"', src):
            static = re.sub(r"\{\{.*?\}\}|\{%.*?%\}", " ", value)
            assert set(static.split()) <= known, "%s: class=%r is not in the stylesheet" % (path.name, value)
        assert "style=" not in src and "<style" not in src, "%s: the CSP blocks inline styles" % path.name


def test_both_apps_load_only_the_one_stylesheet():
    assert [p.name for p in (PACKAGE / "static").glob("*.css")] == [STYLESHEET]
    for base in ("admin_ui/templates/base.html", "auth_portal/templates/authp/base.html"):
        src = (PACKAGE / base).read_text()
        assert src.count('rel="stylesheet"') == 1 and "filename='%s'" % STYLESHEET in src
        assert "viewport-fit=cover" in src  # required by the stylesheet


@pytest.mark.parametrize("source", ["admin_ui/auth.py", "auth_portal/routes.py"])
def test_qr_codes_have_their_own_white_background(source):
    """The stylesheet gives images no background, and a transparent code can't be scanned in dark mode."""
    assert 'light="white"' in (PACKAGE / source).read_text()


def test_logo_and_favicon_load_without_login_on_both_apps(app):
    auth = create_auth_app({"SECRET_KEY": "s" * 64, "EZ_AGENT_TOKEN": TOKEN, "TESTING": True,
                            "EZ_CREDENTIAL_PEPPER": PEPPER, "EZ_DATA_DIR": app.config["EZ_DATA_DIR"]})
    create_admin(app)
    for c, base in ((app.test_client(), "http://localhost"), (auth.test_client(), "https://auth.example.com")):
        body = c.get("/login", base_url=base).get_data(as_text=True)
        assert '<meta name="color-scheme" content="light dark">' in body
        assert re.search(r'<link rel="icon" href="/static/logo.svg"', body)
        assert '<img src="/static/logo.svg"' in body
        for name, mime in (("logo.svg", "image/svg+xml"), ("favicon.png", "image/png")):
            resp = c.get("/static/" + name, base_url=base)
            assert resp.status_code == 200 and resp.mimetype == mime


def test_header_shows_the_logo_without_the_name_beside_it(client):
    header = re.search(r"<body.*?<header>(.*?)</header>", client.get("/").get_data(as_text=True), re.S).group(1)
    assert "eznginx" not in re.sub(r"<[^>]*>", "", header)
    assert re.search(r'<a href="/"><img src="/static/logo.svg" alt="eznginx dashboard"', header)  # the link's only name


def test_footer_links_to_mydamnlemons_with_its_logo_on_both_apps(app):
    auth = create_auth_app({"SECRET_KEY": "s" * 64, "EZ_AGENT_TOKEN": TOKEN, "TESTING": True,
                            "EZ_CREDENTIAL_PEPPER": PEPPER, "EZ_DATA_DIR": app.config["EZ_DATA_DIR"]})
    create_admin(app)
    for c, base in ((app.test_client(), "http://localhost"), (auth.test_client(), "https://auth.example.com")):
        body = c.get("/login", base_url=base).get_data(as_text=True)
        footer = re.search(r"</main>\s*<footer>(.*?)</footer>\s*</body>", body, re.S).group(1)
        assert re.search(r'<a href="https://mydamnlemons.com"[^>]*><img src="/static/mydamnlemons.svg"[^>]*> mydamnlemons.com</a>',
                         footer)
        resp = c.get("/static/mydamnlemons.svg", base_url=base)
        assert resp.status_code == 200 and resp.mimetype == "image/svg+xml"
