"""What an agent may send, and what is kept about it.

Two levers an agent had, measured against a running proxy before this: a 4 MB
`params.requestState` was accepted, written into the action row *and* into the
hash-chained `audit_log` detail, which is never deleted; and 300 junk reads
became 301 pending rows at ~96 holds/s, growing `/api/pending` to 139 KB.
There was no body-size limit and no 413 anywhere in the proxy.

Covered here:

 - a body over ESCROW_MAX_BODY_BYTES is refused with HTTP 413 before it is
   parsed, classified, held, stored or audited, with or without a
   `Content-Length` to declare it, on POST and on DELETE
 - the limit is configurable, and a nonsense value falls back to the default
 - a body within the limit reaches the signature check byte for byte
 - a large `inputResponses`/`requestState` is recorded as a bounded summary
   (digest of the exact value, its size, its top-level keys), while the full
   value still reaches the upstream unchanged once a human approves it
"""

from __future__ import annotations

import asyncio
import hashlib
import json

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

import proxy.forwarder as forwarder_module
from conftest import wait_until_held
from proxy import db, proxy_engine, settings
from proxy.main import app
from proxy.proxy_engine import EXECUTION_WAITERS, resolve_waiter

LIMIT = settings.DEFAULT_MAX_BODY_BYTES


@pytest_asyncio.fixture
async def client(tmp_path):
    db.DB_PATH = tmp_path / "limits.db"
    db._conn = None
    EXECUTION_WAITERS.clear()
    db.init_db()
    forwarder_module._test_transport = None
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    EXECUTION_WAITERS.clear()
    forwarder_module._test_transport = None
    db._conn = None


def _call(name: str, args: dict | None = None, **params: object) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": args or {}, **params},
    }


def _canonical_digest(value: object) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


async def _resolve_held(status: str = "APPROVED", reason: str = "") -> dict:
    await wait_until_held()
    row = db.get_pending_actions()[0]
    db.update_action_status(row["id"], status, reason, resolved_by="tester")
    resolve_waiter(row["id"], status, reason)
    return row


# --- 1. The body size limit ------------------------------------------------------------


async def test_a_body_over_the_limit_is_refused_with_413(client):
    body = _call("get_user", {"blob": "x" * (LIMIT + 1024)})
    r = await client.post("/mcp", json=body)
    assert r.status_code == 413
    assert "too large" in r.json()["error"]["message"]
    # Refused before anything acted on it: nothing held, nothing ran, nothing
    # classified — and the audit entry records the refusal, not the body.
    assert db.get_pending_actions() == []
    rows = db.get_audit_log(event_type="rpc.too_large")
    assert len(rows) == 1
    assert rows[0]["detail"]["limit_bytes"] == LIMIT
    assert len(json.dumps(rows[0]["detail"])) < 200
    assert db.get_audit_log(event_type="action.auto_approved") == []


async def test_a_body_with_no_content_length_is_still_capped(client):
    """A chunked body cannot be judged up front, so it is cut off as it arrives."""
    raw = json.dumps(_call("get_user", {"blob": "x" * (LIMIT + 1024)})).encode()

    async def chunks():
        for start in range(0, len(raw), 65536):
            yield raw[start : start + 65536]

    request = client.build_request("POST", "/mcp", content=chunks())
    assert "content-length" not in request.headers
    r = await client.send(request)
    assert r.status_code == 413
    assert db.get_pending_actions() == []


async def test_a_body_at_the_limit_is_accepted(client):
    """The limit is a limit, not a margin: the biggest allowed body still works."""
    body = _call("get_user", {"blob": "x"})
    padding = LIMIT - len(json.dumps(body).encode())
    body["params"]["arguments"]["blob"] = "x" * (padding + 1)
    raw = json.dumps(body).encode()
    assert len(raw) == LIMIT
    r = await client.post("/mcp", content=raw, headers={"content-type": "application/json"})
    assert r.status_code == 200
    assert "result" in r.json()


@pytest.mark.parametrize("size", [2048, 65536])
async def test_the_limit_is_configurable(client, monkeypatch, size):
    monkeypatch.setenv("ESCROW_MAX_BODY_BYTES", str(size))
    small = await client.post("/mcp", json=_call("get_user", {"blob": "x" * 100}))
    assert small.status_code == 200
    big = await client.post("/mcp", json=_call("get_user", {"blob": "x" * (size + 100)}))
    assert big.status_code == 413
    assert f"{size} bytes" in big.json()["error"]["message"]


async def test_delete_over_the_limit_is_refused_too(client, monkeypatch):
    monkeypatch.setenv("ESCROW_MAX_BODY_BYTES", "2048")
    r = await client.request(
        "DELETE", "/mcp", content=b"x" * 4096, headers={"mcp-session-id": "s1", "content-type": "application/json"}
    )
    assert r.status_code == 413
    assert len(db.get_audit_log(event_type="rpc.too_large")) == 1


def test_a_nonsense_or_tiny_limit_falls_back_to_the_default(monkeypatch):
    """A configuration mistake must not wedge every request or remove the cap."""
    for value in ("", "none", "-1", "0", "512", "4.5"):
        monkeypatch.setenv("ESCROW_MAX_BODY_BYTES", value)
        assert settings.max_body_bytes() == settings.DEFAULT_MAX_BODY_BYTES, value
    monkeypatch.setenv("ESCROW_MAX_BODY_BYTES", "1024")
    assert settings.max_body_bytes() == 1024
    monkeypatch.delenv("ESCROW_MAX_BODY_BYTES")
    assert settings.max_body_bytes() == settings.DEFAULT_MAX_BODY_BYTES == 4 * 1024 * 1024


async def test_a_body_within_the_limit_arrives_byte_for_byte(client, monkeypatch):
    """The signature check reads the raw body (invariant 11), so reading it in
    chunks must not change a byte of it — whitespace and key order included."""
    seen: list[bytes] = []
    monkeypatch.setattr("proxy.main._check_agent_signature", lambda request, raw: seen.append(raw))
    raw = b'{"jsonrpc":"2.0", "id":1,\n  "method":"tools/call",\t"params":{"name":"get_user"}}'
    r = await client.post("/mcp", content=raw, headers={"content-type": "application/json"})
    assert r.status_code == 200
    assert seen == [raw]


# --- 2. What is stored and audited about agent-chosen extra input -----------------------


async def test_a_small_request_state_is_stored_in_full(client):
    task = asyncio.ensure_future(
        client.post("/mcp", json=_call("delete_user", {"id": 1}, requestState="opaque", inputResponses=[{"v": "yes"}]))
    )
    row = await _resolve_held("REJECTED", "no")
    assert row["extra_inputs"]["requestState"] == "opaque"
    assert row["extra_inputs"]["inputResponses"] == [{"v": "yes"}]
    await task


async def test_a_large_request_state_is_stored_and_audited_as_a_bounded_summary(client):
    state = {"junk": "y" * 200_000, "token": "t"}
    task = asyncio.ensure_future(client.post("/mcp", json=_call("delete_user", {"id": 1}, requestState=state)))
    row = await _resolve_held("REJECTED", "no")
    await task

    stored = row["extra_inputs"]["requestState"]
    assert stored["elided"] is True
    assert stored["type"] == "dict"
    assert stored["bytes"] == len(json.dumps(state, sort_keys=True, separators=(",", ":")).encode())
    # The digest covers the whole value, so an approval is an approval of one
    # exact input even though the input itself is not kept.
    assert stored["sha256"] == _canonical_digest(state)
    assert stored["sha256"] != _canonical_digest({"junk": "y" * 200_000, "token": "other"})
    assert stored["keys"] == ["junk", "token"]

    # The audit log is the row that can never be deleted: it must be small.
    created = db.get_audit_log(event_type="action.created")[0]
    assert created["detail"]["extra_inputs"]["requestState"]["sha256"] == stored["sha256"]
    assert len(json.dumps(created["detail"])) < 2000


async def test_a_summary_of_a_huge_object_is_itself_bounded(client):
    """The keys of an agent-chosen object are agent-chosen: cap them as well."""
    state = {f"k{i:06d}" * 40: i for i in range(5000)}
    task = asyncio.ensure_future(client.post("/mcp", json=_call("delete_user", {"id": 1}, requestState=state)))
    row = await _resolve_held("REJECTED", "no")
    await task

    stored = row["extra_inputs"]["requestState"]
    assert stored["key_count"] == 5000
    assert len(stored["keys"]) == proxy_engine._MAX_SUMMARY_KEYS
    assert all(len(key) <= proxy_engine._MAX_SUMMARY_KEY_CHARS for key in stored["keys"])
    assert len(json.dumps(stored)) < 4000


async def test_a_large_list_of_input_responses_is_summarised_too(client):
    answers = [{"value": "y" * 1000} for _ in range(100)]
    task = asyncio.ensure_future(client.post("/mcp", json=_call("delete_user", {"id": 1}, inputResponses=answers)))
    row = await _resolve_held("REJECTED", "no")
    await task
    stored = row["extra_inputs"]["inputResponses"]
    assert (stored["type"], stored["items"]) == ("list", 100)
    assert stored["sha256"] == _canonical_digest(answers)


async def test_a_call_with_a_large_request_state_is_still_held_not_auto_approved(client):
    """Summarising what is recorded must not change the fail-closed decision."""
    task = asyncio.ensure_future(client.post("/mcp", json=_call("get_user", {"id": 1}, requestState="z" * 100_000)))
    await _resolve_held("REJECTED", "no")
    await task


async def test_the_full_value_still_reaches_the_upstream_unchanged(client, monkeypatch):
    """Only what is *recorded* is shortened.  What runs is what the agent sent."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})

    monkeypatch.setenv("MCP_UPSTREAM_URL", "http://upstream.test/mcp")
    forwarder_module._test_transport = httpx.MockTransport(handler=handler)
    state = {"junk": "y" * 200_000, "token": "t"}
    task = asyncio.ensure_future(client.post("/mcp", json=_call("delete_user", {"id": 1}, requestState=state)))
    await _resolve_held("APPROVED")
    r = await task

    assert r.status_code == 200
    assert json.loads(seen[0].content)["params"]["requestState"] == state
