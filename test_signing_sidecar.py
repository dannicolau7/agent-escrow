"""The local signer: any MCP client gets agent signatures by pointing at it."""

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from proxy import agent_identity, checkpoint, db, signer
from proxy.main import app as escrow_app

KEYS = "billing:agent:billing-secret|other:agent:other-secret"
PING = {"jsonrpc": "2.0", "id": 1, "method": "ping"}


@pytest_asyncio.fixture
async def escrow(tmp_path, monkeypatch):
    db.DB_PATH = tmp_path / "sidecar.db"
    db._conn = None
    db.init_db()
    monkeypatch.setenv("ESCROW_KEYS", KEYS)
    monkeypatch.setenv("ESCROW_AGENT_SIGNATURES", "required")
    monkeypatch.setenv("ESCROW_HOLD_MODE", "async")
    yield ASGITransport(app=escrow_app)
    db._conn = None


@pytest.fixture
def env(tmp_path, escrow):
    path = tmp_path / "billing.key"
    checkpoint.keygen(path)
    keyid = agent_identity.register((tmp_path / "billing.key.pub").read_text(), "billing")
    return {
        "ESCROW_URL": "http://localhost",
        "ESCROW_AGENT_KEY": "billing-secret",
        "ESCROW_AGENT_SIGNING_KEY": str(path),
        "ESCROW_AGENT_KEYID": keyid,
    }


def _agent(env, transport):
    sidecar = signer.build_app(signer.load_config(env), transport=transport)
    return AsyncClient(transport=ASGITransport(app=sidecar), base_url="http://127.0.0.1:4010")


async def test_an_agent_that_cannot_sign_gets_through_the_signer(escrow, env):
    async with AsyncClient(transport=escrow, base_url="http://localhost") as direct:
        refused = await direct.post("/mcp", json=PING, headers={"Authorization": "Bearer billing-secret"})
    assert refused.status_code == 401
    async with _agent(env, escrow) as agent:
        r = await agent.post("/mcp", json=PING)
        again = await agent.post("/mcp", json=PING)  # each request gets its own signature
    assert r.status_code == 200 and "result" in r.json()
    assert again.status_code == 200
    assert not db.get_audit_log(event_type="agent.signature_rejected")[1:]  # only the direct call


async def test_a_risky_call_through_the_signer_is_still_held(escrow, env):
    call = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "delete_user", "arguments": {"id": 7}},
    }
    async with _agent(env, escrow) as agent:
        r = await agent.post("/mcp", json=call)
    assert r.json()["result"]["structuredContent"]["status"] == "PENDING"
    pending = db.get_pending_actions()
    assert len(pending) == 1 and pending[0]["submitted_by"] == "billing"


async def test_the_proxys_refusal_reaches_the_agent(escrow, env):
    """The signer's key belongs to billing; with another agent's API key the proxy says no."""
    async with _agent({**env, "ESCROW_AGENT_KEY": "other-secret"}, escrow) as agent:
        r = await agent.post("/mcp", json=PING)
    assert r.status_code == 401 and "different agent" in r.json()["detail"]


async def test_the_agents_own_authorization_header_is_never_forwarded(env):
    seen = {}

    def proxy(request: httpx.Request) -> httpx.Response:
        seen.update(request.headers)
        seen["body"] = request.content
        return httpx.Response(200, json={"ok": True}, headers={"mcp-session-id": "s-1", "x-internal": "no"})

    async with _agent(env, httpx.MockTransport(proxy)) as agent:
        r = await agent.post(
            "/mcp",
            content=b'{"a": 1}',
            headers={"Authorization": "Bearer something-else", "Cookie": "c=1", "mcp-session-id": "s-0"},
        )
    assert seen["authorization"] == "Bearer billing-secret"
    assert "cookie" not in seen and seen["mcp-session-id"] == "s-0"
    assert seen["body"] == b'{"a": 1}' and seen["content-digest"] == agent_identity.content_digest(b'{"a": 1}')
    assert f'keyid="{env["ESCROW_AGENT_KEYID"]}"' in seen["signature-input"]
    assert r.headers["mcp-session-id"] == "s-1" and "x-internal" not in r.headers


async def test_a_progress_stream_is_passed_back_as_it_is(env):
    stream = b'event: message\ndata: {"progress": 1}\n\nevent: message\ndata: {"result": {}}\n\n'

    def proxy(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=stream, headers={"content-type": "text/event-stream"})

    async with _agent(env, httpx.MockTransport(proxy)) as agent:
        r = await agent.post("/mcp", json=PING, headers={"Accept": "application/json, text/event-stream"})
    assert r.headers["content-type"].startswith("text/event-stream") and r.content == stream


async def test_a_proxy_that_cannot_be_reached_is_an_error_not_a_crash(env):
    def proxy(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    async with _agent(env, httpx.MockTransport(proxy)) as agent:
        r = await agent.post("/mcp", json=PING)
    assert r.status_code == 502 and "could not reach the proxy" in r.json()["error"]["message"]
    assert "billing-secret" not in r.text


async def test_the_local_token_keeps_other_programs_out(escrow, env):
    async with _agent({**env, "SIGNER_LOCAL_TOKEN": "only-my-agent"}, escrow) as agent:
        assert (await agent.post("/mcp", json=PING)).status_code == 401
        assert (await agent.post("/mcp", json=PING, headers={"Authorization": "Bearer wrong"})).status_code == 401
        ok = await agent.post("/mcp", json=PING, headers={"Authorization": "Bearer only-my-agent"})
    assert ok.status_code == 200 and "result" in ok.json()


async def test_health_shows_no_secret(env):
    async with _agent(env, httpx.MockTransport(lambda r: httpx.Response(200))) as agent:
        body = (await agent.get("/health")).text
    assert env["ESCROW_AGENT_KEYID"] in body and "billing-secret" not in body and "PRIVATE" not in body


@pytest.mark.parametrize(
    "change, why",
    [
        ({"ESCROW_URL": ""}, "ESCROW_URL is not set"),
        ({"ESCROW_URL": "ftp://escrow.example.com"}, "http or https"),
        ({"ESCROW_URL": "http://escrow.example.com"}, "plain http to another machine"),
        ({"ESCROW_AGENT_KEY": ""}, "ESCROW_AGENT_KEY is not set"),
        ({"ESCROW_AGENT_KEYID": ""}, "both needed"),
        ({"ESCROW_AGENT_KEYID": "<b>"}, "not a key id"),
        ({"ESCROW_AGENT_SIGNING_KEY": "/nonexistent/key"}, "cannot read the signing key"),
    ],
)
def test_a_signer_that_is_not_set_up_refuses_to_start(env, change, why):
    with pytest.raises(signer.SignerConfigError, match=why):
        signer.load_config({**env, **change})


def test_the_signing_key_must_be_an_ed25519_private_key(env, tmp_path):
    public = tmp_path / "billing.key.pub"
    with pytest.raises(signer.SignerConfigError, match="not a private key"):
        signer.load_config({**env, "ESCROW_AGENT_SIGNING_KEY": str(public)})


def test_https_to_another_machine_is_accepted_and_the_path_is_mcp(env):
    config = signer.load_config({**env, "ESCROW_URL": "https://escrow.example.com/"})
    assert (config.url, config.authority, config.path) == (
        "https://escrow.example.com/mcp",
        "escrow.example.com",
        "/mcp",
    )


def test_it_listens_on_this_machine_only():
    assert signer.LISTEN_HOST == "127.0.0.1"


def test_main_reports_a_missing_setting_and_exits(monkeypatch, capsys):
    for name in ("ESCROW_URL", "ESCROW_AGENT_KEY", "ESCROW_AGENT_SIGNING_KEY", "ESCROW_AGENT_KEYID"):
        monkeypatch.delenv(name, raising=False)
    assert signer.main() == 1
    assert "cannot start" in capsys.readouterr().err
