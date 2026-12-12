import pytest

from eznginx import agent_client
from eznginx.agent_client import AgentClient, AgentError, AgentUnavailable

from .conftest import TOKEN, agent_mod


def test_signing_matches_the_agent():
    payload = {"cmd": "apply", "args": {"release": "bootstrap"}, "ts": 1700000000, "nonce": "ab" * 16}
    assert agent_client.canonical(payload) == agent_mod.canonical(payload)
    assert agent_client.sign(b"x" * 32, payload) == agent_mod.sign(b"x" * 32, payload)


def test_release_regex_matches_the_agent():
    assert agent_client.RELEASE_RE.pattern == agent_mod.RELEASE_RE.pattern


def test_status_round_trip(stub_agent):
    client = AgentClient(stub_agent["socket"], TOKEN)
    assert client.status()["current_release"] == "bootstrap"


def test_apply_sends_release(stub_agent):
    client = AgentClient(stub_agent["socket"], TOKEN)
    client.apply("20261130T120000Z-abc123")
    assert ("apply", "20261130T120000Z-abc123") in stub_agent["supervisor"].calls


def test_wrong_token_is_rejected(stub_agent):
    client = AgentClient(stub_agent["socket"], "w" * 64)
    with pytest.raises(AgentError, match="unauthorized"):
        client.status()


def test_agent_errors_carry_nginx_output(stub_agent):
    stub_agent["supervisor"].fail_with = ("nginx -t failed", "emerg: bad directive")
    client = AgentClient(stub_agent["socket"], TOKEN)
    with pytest.raises(AgentError) as exc:
        client.test("bootstrap")
    assert exc.value.output == "emerg: bad directive"


def test_invalid_release_is_rejected_before_sending(stub_agent):
    client = AgentClient(stub_agent["socket"], TOKEN)
    with pytest.raises(AgentError, match="invalid release id"):
        client.apply("../../etc")
    assert stub_agent["supervisor"].calls == []


def test_missing_socket_raises_unavailable(tmp_path):
    client = AgentClient(str(tmp_path / "nope.sock"), TOKEN)
    with pytest.raises(AgentUnavailable):
        client.status()
