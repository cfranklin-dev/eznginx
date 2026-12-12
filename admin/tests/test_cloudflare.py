"""Cloudflare token validation and DNS record calls, with the API mocked by respx."""
import httpx
import pytest
import respx

from eznginx.certs import cloudflare as cf

API = cf.API
TOKEN = "cf-test-token-" + "x" * 26  # pragma: allowlist secret
ZONE_ID = "a" * 32
ACCOUNT_ID = "b" * 32
ZONE = {"id": ZONE_ID, "name": "example.com", "name_servers": ["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"],
        "account": {"id": ACCOUNT_ID}}


def ok(result, **extra):
    body = {"success": True, "errors": [], "result": result}
    body.update(extra)
    return httpx.Response(200, json=body)


def fail(status=401, code=1000, message="Invalid API Token"):
    return httpx.Response(status, json={"success": False, "errors": [{"code": code, "message": message}], "result": None})


@pytest.fixture
def api():
    with respx.mock(base_url=API, assert_all_called=False) as mock:
        yield mock


def happy(api, zones=(ZONE,), status="active"):
    api.get("/user/tokens/verify").mock(return_value=ok({"id": "t", "status": status}))
    api.get("/zones").mock(return_value=ok(list(zones), result_info={"total_count": len(zones)}))
    api.get("/zones/%s/dns_records" % ZONE_ID).mock(return_value=ok([]))


def test_valid_zone_scoped_token(api):
    happy(api)
    zone = cf.validate_token(TOKEN, expected_zone="example.com")
    assert (zone.id, zone.name) == (ZONE_ID, "example.com")
    assert zone.name_servers == ["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"]
    # Only Bearer auth is ever sent.
    for call in api.calls:
        assert call.request.headers["Authorization"] == "Bearer " + TOKEN
        assert "X-Auth-Key" not in call.request.headers and "X-Auth-Email" not in call.request.headers


def test_global_api_key_shape_is_refused_without_any_request(api):
    with pytest.raises(cf.TokenRejected, match="Global API Key"):
        cf.validate_token("0123456789abcdef0123456789abcdef01234")  # pragma: allowlist secret
    assert not api.calls


@pytest.mark.parametrize("bad", ["", "short", "has spaces in it but long enough", "x" * 300])
def test_malformed_tokens_are_refused(api, bad):
    with pytest.raises(cf.TokenRejected):
        cf.validate_token(bad)
    assert not api.calls


def test_rejected_by_cloudflare(api):
    api.get("/user/tokens/verify").mock(return_value=fail())
    api.get("/zones").mock(return_value=fail())
    with pytest.raises(cf.TokenRejected, match="did not accept"):
        cf.validate_token(TOKEN)


def test_inactive_token(api):
    happy(api, status="disabled")
    with pytest.raises(cf.TokenRejected, match="disabled, not active"):
        cf.validate_token(TOKEN)


def test_token_that_sees_several_zones(api):
    other = dict(ZONE, id="c" * 32, name="other.org")
    happy(api, zones=(ZONE, other))
    with pytest.raises(cf.TokenRejected, match="can access 2 zones; create one limited to example.com"):
        cf.validate_token(TOKEN, expected_zone="example.com")


def test_token_with_no_zones(api):
    happy(api, zones=())
    with pytest.raises(cf.TokenRejected, match="can't see any zones"):
        cf.validate_token(TOKEN)


def test_token_for_the_wrong_zone(api):
    happy(api)
    with pytest.raises(cf.TokenRejected, match="is for example.com, but these domains are in example.net"):
        cf.validate_token(TOKEN, expected_zone="example.net")


def test_token_without_dns_access(api):
    happy(api)
    api.get("/zones/%s/dns_records" % ZONE_ID).mock(return_value=fail(403, 10000, "Authentication error"))
    with pytest.raises(cf.TokenRejected, match="can't read DNS records"):
        cf.validate_token(TOKEN)


def test_account_owned_token_is_verified_under_the_account(api):
    happy(api)
    api.get("/user/tokens/verify").mock(return_value=fail())
    api.get("/accounts/%s/tokens/verify" % ACCOUNT_ID).mock(return_value=ok({"id": "t", "status": "active"}))
    assert cf.validate_token(TOKEN).name == "example.com"


def test_network_errors_do_not_leak_the_token(api):
    api.get("/user/tokens/verify").mock(side_effect=httpx.ConnectError("boom"))
    with pytest.raises(cf.CloudflareError) as exc:
        cf.validate_token(TOKEN)
    assert TOKEN not in str(exc.value)


def test_create_and_delete_txt(api):
    create = api.post("/zones/%s/dns_records" % ZONE_ID).mock(return_value=ok({"id": "rec1"}))
    delete = api.delete("/zones/%s/dns_records/rec1" % ZONE_ID).mock(return_value=ok({"id": "rec1"}))
    with cf.CloudflareClient(TOKEN) as client:
        rid = client.create_txt(ZONE_ID, "_acme-challenge.app.example.com", "abc")
        client.delete_record(ZONE_ID, rid)
    assert rid == "rec1" and create.called and delete.called
    import json
    sent = json.loads(create.calls[0].request.content)
    assert sent["type"] == "TXT" and sent["name"] == "_acme-challenge.app.example.com" and sent["ttl"] == 60


def test_api_errors_are_reported_without_the_token(api):
    api.post("/zones/%s/dns_records" % ZONE_ID).mock(return_value=fail(400, 81057, "Record already exists."))
    with cf.CloudflareClient(TOKEN) as client:
        with pytest.raises(cf.CloudflareError, match="Record already exists") as exc:
            client.create_txt(ZONE_ID, "_acme-challenge.x.example.com", "abc")
    assert TOKEN not in str(exc.value)
