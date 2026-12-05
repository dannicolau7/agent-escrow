"""Registering and revoking agent signing keys from the dashboard (admin only)."""

import json

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from proxy import agent_identity, checkpoint, db
from proxy.main import app

KEYS = "billing:agent:billing-secret|rita:approver:rita-secret|vik:viewer:vik-secret|root:admin:root-secret"
ADMIN = {"X-Api-Key": "root-secret"}
PING = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode()


@pytest_asyncio.fixture
async def client(tmp_path, monkeypatch):
    db.DB_PATH = tmp_path / "keys.db"
    db._conn = None
    db.init_db()
    monkeypatch.setenv("ESCROW_KEYS", KEYS)
    monkeypatch.setenv("ESCROW_AGENT_SIGNATURES", "required")
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    db._conn = None


@pytest.fixture
def pair(tmp_path):
    path = tmp_path / "billing.key"
    checkpoint.keygen(path)
    return path.read_bytes(), (tmp_path / "billing.key.pub").read_text()


async def _ping(client, private, keyid):
    headers = agent_identity.sign_request(private, keyid, "POST", "test", "/mcp", PING)
    headers |= {"Authorization": "Bearer billing-secret", "Content-Type": "application/json"}
    return await client.post("/mcp", content=PING, headers=headers)


@pytest.mark.asyncio
async def test_admin_registers_a_key_and_the_agent_can_then_sign(client, pair):
    private, public = pair
    r = await client.post("/api/agent-keys", json={"agent": "billing", "public_key": public}, headers=ADMIN)
    assert r.status_code == 201, r.text
    keyid = r.json()["keyid"]
    assert keyid == checkpoint.fingerprint(public)
    assert (await _ping(client, private, keyid)).status_code == 200

    row = db.get_audit_log(event_type="agent_key.registered")[0]
    assert row["actor"] == "root" and row["detail"] == {"keyid": keyid, "label": "billing"}


@pytest.mark.asyncio
async def test_revoking_takes_effect_on_the_next_request(client, pair):
    private, public = pair
    keyid = (
        await client.post("/api/agent-keys", json={"agent": "billing", "public_key": public}, headers=ADMIN)
    ).json()["keyid"]
    assert (await _ping(client, private, keyid)).status_code == 200
    r = await client.post(f"/api/agent-keys/{keyid}/revoke", json={"reason": "laptop lost"}, headers=ADMIN)
    assert r.status_code == 200, r.text
    assert (await _ping(client, private, keyid)).status_code == 401

    row = db.get_audit_log(event_type="agent_key.revoked")[0]
    assert row["actor"] == "root" and row["detail"] == {"keyid": keyid, "reason": "laptop lost"}
    seen = (await client.get("/api/agent-identity", headers=ADMIN)).json()
    assert seen["keys"][0]["revoked_reason"] == "laptop lost"
    # A revoked key cannot be revoked twice, and cannot be registered again.
    again = await client.post(f"/api/agent-keys/{keyid}/revoke", json={"reason": "again"}, headers=ADMIN)
    assert again.status_code == 404
    back = await client.post("/api/agent-keys", json={"agent": "billing", "public_key": public}, headers=ADMIN)
    assert back.status_code == 400 and "already registered" in back.json()["detail"]
    assert (await _ping(client, private, keyid)).status_code == 401


@pytest.mark.asyncio
@pytest.mark.parametrize("who", [None, "billing-secret", "vik-secret", "rita-secret"])
async def test_only_an_admin_can_register_or_revoke(client, pair, who):
    _, public = pair
    keyid = agent_identity.register(public, "billing")
    headers = {"X-Api-Key": who} if who else {}
    expected = 403 if who else 401
    r = await client.post("/api/agent-keys", json={"agent": "billing", "public_key": public}, headers=headers)
    assert r.status_code == expected
    r = await client.post(f"/api/agent-keys/{keyid}/revoke", json={"reason": "x"}, headers=headers)
    assert r.status_code == expected
    assert db.get_agent_key(keyid)["revoked_at"] is None
    assert not db.get_audit_log(event_type="agent_key.revoked")


@pytest.mark.asyncio
async def test_a_private_key_is_refused_and_not_stored_or_echoed(client, pair):
    private, _ = pair
    r = await client.post("/api/agent-keys", json={"agent": "billing", "public_key": private.decode()}, headers=ADMIN)
    assert r.status_code == 400
    assert "private key" in r.json()["detail"].lower()
    assert private.decode().splitlines()[1] not in r.text
    assert db.list_agent_keys() == []
    assert private.decode().splitlines()[1] not in json.dumps(db.get_audit_log())


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "agent, key, why",
    [
        ("nobody", None, "No agent API key has that label"),
        ("rita", None, "No agent API key has that label"),  # a reviewer is not an agent
        ("billing", "not a key", "not a public key"),
        ("billing", "-----BEGIN PUBLIC KEY-----\n" + "A" * 5000, "not a public key"),
        ("billing", "", "not a public key"),
    ],
)
async def test_bad_registrations_are_refused(client, pair, agent, key, why):
    _, public = pair
    r = await client.post(
        "/api/agent-keys", json={"agent": agent, "public_key": public if key is None else key}, headers=ADMIN
    )
    assert r.status_code == 400 and why in r.json()["detail"], r.text
    assert db.list_agent_keys() == []


@pytest.mark.asyncio
async def test_only_ed25519_keys_are_accepted(client):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    pem = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    r = await client.post("/api/agent-keys", json={"agent": "billing", "public_key": pem}, headers=ADMIN)
    assert r.status_code == 400 and "Ed25519" in r.json()["detail"]


@pytest.mark.asyncio
async def test_revoke_needs_a_reason_and_a_known_key(client, pair):
    _, public = pair
    keyid = agent_identity.register(public, "billing")
    r = await client.post(f"/api/agent-keys/{keyid}/revoke", json={"reason": "  "}, headers=ADMIN)
    assert r.status_code == 400
    assert db.get_agent_key(keyid)["revoked_at"] is None
    r = await client.post("/api/agent-keys/<script>alert(1)<%2Fscript>/revoke", json={"reason": "x"}, headers=ADMIN)
    assert r.status_code == 404 and "<script>" not in r.text


@pytest.mark.asyncio
async def test_overview_says_who_can_manage_and_lists_agent_labels_only(client):
    seen = (await client.get("/api/agent-identity", headers=ADMIN)).json()
    assert seen["can_manage"] is True and seen["agents"] == ["billing"]
    seen = (await client.get("/api/agent-identity", headers={"X-Api-Key": "vik-secret"})).json()
    assert seen["can_manage"] is False
    assert "secret" not in json.dumps(seen)
