"""A held call must not stay approvable once the agent that asked for it has stopped waiting.

Three ways an agent stops waiting, all in wait mode:
  1. it closes the connection (plain JSON clients too, not only SSE clients);
  2. it sends notifications/cancelled for its own held call and keeps the connection open,
     which is what the official SDK does on a timeout;
  3. it leaves after approval, while the tool is running upstream.  Then the call cannot be
     taken back, but its outcome must still be stored and audited.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

import proxy.forwarder as forwarder_module
from conftest import wait_until_held
from proxy import db, proxy_engine
from proxy.main import app
from proxy.proxy_engine import EXECUTION_WAITERS

KEYS = "bot-a:agent:ka|bot-b:agent:kb|alice:approver:kap"
A = {"X-Api-Key": "ka"}
B = {"X-Api-Key": "kb"}
REVIEWER = {"X-Api-Key": "kap"}


class Upstream:
    """Stands in for the real MCP server: records what it was sent, and can be made slow."""

    def __init__(self):
        self.seen: list[dict] = []
        self.release = asyncio.Event()
        self.release.set()
        self.started = asyncio.Event()

    async def handle(self, request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        self.seen.append(payload)
        if "id" not in payload:
            return httpx.Response(202)
        self.started.set()
        await self.release.wait()
        result = {"content": [{"type": "text", "text": "upstream did it"}]}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": result})

    def methods(self) -> list[str]:
        return [p["method"] for p in self.seen]


@pytest_asyncio.fixture
async def upstream(tmp_path, monkeypatch):
    db.DB_PATH = tmp_path / "withdraw.db"
    db._conn = None
    EXECUTION_WAITERS.clear()
    db.init_db()
    monkeypatch.setenv("MCP_UPSTREAM_URL", "http://up/mcp")
    monkeypatch.setenv("ESCROW_KEYS", KEYS)
    up = Upstream()
    forwarder_module._test_transport = httpx.MockTransport(up.handle)
    yield up
    up.release.set()
    await proxy_engine.interrupt_running()
    forwarder_module._test_transport = None
    EXECUTION_WAITERS.clear()
    db._conn = None


@pytest_asyncio.fixture
async def client(upstream):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac


def _call(name, rid=1):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": name, "arguments": {}}}


def _cancel(request_id):
    return {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": request_id}}


def _events(action_id):
    return [e["event_type"] for e in reversed(db.get_audit_log(action_id=action_id))]


async def _until(condition, seconds: float = 5.0):
    waited = 0.0
    while not condition():
        assert waited < seconds, "condition was not met in time"
        await asyncio.sleep(0.01)
        waited += 0.01


class RawRequest:
    """One POST /mcp sent straight to the ASGI app, so the test decides when the client leaves.

    httpx's ASGITransport cannot do this: cancelling its request cancels the handler itself,
    which is not what a real server does when a socket closes.
    """

    def __init__(self, payload: dict, headers: dict):
        self.body = json.dumps(payload).encode()
        self.headers = {"content-type": "application/json", **{k.lower(): v for k, v in headers.items()}}
        self.sent: list[dict] = []
        self._body_given = False
        self._gone = asyncio.Event()
        self.task = asyncio.ensure_future(self._run())

    async def _run(self):
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/mcp",
            "raw_path": b"/mcp",
            "query_string": b"",
            "root_path": "",
            "headers": [(k.encode(), v.encode()) for k, v in self.headers.items()],
            "client": ("127.0.0.1", 50000),
            "server": ("test", 80),
        }
        await app(scope, self._receive, self._send)

    async def _receive(self):
        if not self._body_given:
            self._body_given = True
            return {"type": "http.request", "body": self.body, "more_body": False}
        await self._gone.wait()
        return {"type": "http.disconnect"}

    async def _send(self, message):
        self.sent.append(message)

    def disconnect(self):
        self._gone.set()


# --- 1. the client disconnects ---------------------------------------------------


async def test_plain_json_client_disconnect_rejects_the_held_call(upstream):
    request = RawRequest(_call("delete_user"), {**A, "accept": "application/json"})
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]

    request.disconnect()
    await asyncio.wait_for(request.task, 5)

    row = db.get_action(action_id)
    assert row["status"] == "REJECTED" and row["resolved_by"] == "system"
    assert "disconnected" in row["rejection_reason"]
    assert _events(action_id) == ["action.created", "action.cancelled"]
    assert action_id not in EXECUTION_WAITERS

    # A late approval finds nothing to approve, and nothing runs.
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as reviewer:
        late = await reviewer.post(
            "/api/resolve", json={"action_id": action_id, "decision": "APPROVED"}, headers=REVIEWER
        )
    assert late.status_code == 404
    assert upstream.seen == []
    assert db.verify_audit_chain()["ok"]


async def test_plain_json_client_that_stays_still_gets_the_result(upstream, client):
    """The disconnect watch must not get in the way of a normal approval."""
    request = RawRequest(_call("delete_user"), {**A, "accept": "application/json"})
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]
    await client.post("/api/resolve", json={"action_id": action_id, "decision": "APPROVED"}, headers=REVIEWER)
    await _until(lambda: any(m["type"] == "http.response.body" for m in request.sent))
    body = b"".join(m.get("body", b"") for m in request.sent if m["type"] == "http.response.body")
    assert json.loads(body)["result"]["content"][0]["text"] == "upstream did it"
    request.disconnect()
    await asyncio.wait_for(request.task, 5)
    assert db.get_action(action_id)["status"] == "APPROVED"


# --- 2. the agent sends notifications/cancelled -------------------------------------


async def test_agent_cancel_withdraws_its_own_held_call(upstream, client):
    held = asyncio.create_task(client.post("/mcp", json=_call("delete_user", rid=7), headers=A))
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]

    note = await client.post("/mcp", json=_cancel(7), headers=A)
    assert note.status_code == 202

    row = db.get_action(action_id)
    assert row["status"] == "REJECTED" and row["resolved_by"] == "system"
    assert row["rejection_reason"] == "Agent cancelled the call before review."
    assert _events(action_id) == ["action.created", "action.cancelled"]
    cancelled = db.get_audit_log(action_id=action_id, event_type="action.cancelled")[0]
    assert cancelled["actor"] == "bot-a" and cancelled["detail"]["why"] == "agent_cancelled"

    # The waiting request ends, and says the call did not run.
    answer = (await asyncio.wait_for(held, 5)).json()
    assert "withdrawn" in answer["error"]["message"].lower()

    late = await client.post("/api/resolve", json={"action_id": action_id, "decision": "APPROVED"}, headers=REVIEWER)
    assert late.status_code == 404
    # The upstream never saw request 7, so it is not told about the cancel either.
    assert upstream.seen == []
    assert db.verify_audit_chain()["ok"]


async def test_agent_cancel_with_matching_session(upstream, client):
    session = {**A, "Mcp-Session-Id": "sess-1"}
    held = asyncio.create_task(client.post("/mcp", json=_call("delete_user", rid="req-9"), headers=session))
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]

    # Same key, other session: not this agent's call.
    await client.post("/mcp", json=_cancel("req-9"), headers={**A, "Mcp-Session-Id": "sess-2"})
    # Same key, no session at all: not a match either.
    await client.post("/mcp", json=_cancel("req-9"), headers=A)
    assert db.get_action(action_id)["status"] == "PENDING"

    await client.post("/mcp", json=_cancel("req-9"), headers=session)
    assert db.get_action(action_id)["status"] == "REJECTED"
    await asyncio.wait_for(held, 5)
    # The two that did not match went upstream as before; the one that did was kept here.
    assert upstream.methods() == ["notifications/cancelled", "notifications/cancelled"]


async def test_one_agent_cannot_cancel_another_agents_call(upstream, client):
    held = asyncio.create_task(client.post("/mcp", json=_call("delete_user", rid=7), headers=A))
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]

    note = await client.post("/mcp", json=_cancel(7), headers=B)
    assert note.status_code == 202
    assert db.get_action(action_id)["status"] == "PENDING"
    assert _events(action_id) == ["action.created"]

    # Still reviewable, and it still runs for the agent that is waiting.
    ok = await client.post("/api/resolve", json={"action_id": action_id, "decision": "APPROVED"}, headers=REVIEWER)
    assert ok.status_code == 200
    assert (await asyncio.wait_for(held, 5)).json()["result"]["content"][0]["text"] == "upstream did it"


async def test_cancel_needs_an_agent_key(upstream, client):
    held = asyncio.create_task(client.post("/mcp", json=_call("delete_user", rid=7), headers=A))
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]

    assert (await client.post("/mcp", json=_cancel(7))).status_code == 401
    assert (await client.post("/mcp", json=_cancel(7), headers=REVIEWER)).status_code == 403
    assert db.get_action(action_id)["status"] == "PENDING"

    await client.post("/mcp", json=_cancel(7), headers=A)
    await asyncio.wait_for(held, 5)


async def test_cancel_for_another_id_or_an_odd_id_is_forwarded_and_withdraws_nothing(upstream, client):
    held = asyncio.create_task(client.post("/mcp", json=_call("delete_user", rid=7), headers=A))
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]

    for request_id in (8, "other", None, True, 7.5, [7], {"id": 7}):
        note = await client.post("/mcp", json=_cancel(request_id), headers=A)
        assert note.status_code == 202
    bad = {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": [7]}
    assert (await client.post("/mcp", json=bad, headers=A)).status_code == 202

    assert db.get_action(action_id)["status"] == "PENDING"
    assert upstream.methods() == ["notifications/cancelled"] * 8

    await client.post("/mcp", json=_cancel(7), headers=A)
    await asyncio.wait_for(held, 5)


async def test_cancel_after_approval_goes_upstream_and_does_not_reject(upstream, client):
    """The database decides: once a reviewer has approved, the agent's cancel cannot undo it.
    The call is with the upstream by then, so the upstream is the one to tell."""
    upstream.release.clear()
    held = asyncio.create_task(client.post("/mcp", json=_call("delete_user", rid=7), headers=A))
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]
    await client.post("/api/resolve", json={"action_id": action_id, "decision": "APPROVED"}, headers=REVIEWER)
    await asyncio.wait_for(upstream.started.wait(), 5)

    await client.post("/mcp", json=_cancel(7), headers=A)
    assert db.get_action(action_id)["status"] == "APPROVED"
    assert upstream.methods() == ["tools/call", "notifications/cancelled"]

    upstream.release.set()
    assert "result" in (await asyncio.wait_for(held, 5)).json()
    assert db.get_action(action_id)["execution_status"] == "SUCCEEDED"


async def test_cancel_does_not_touch_an_async_mode_action(upstream, client, monkeypatch):
    monkeypatch.setenv("ESCROW_HOLD_MODE", "async")
    r = await client.post("/mcp", json=_call("delete_user", rid=7), headers=A)
    action_id = r.json()["result"]["structuredContent"]["action_id"]

    await client.post("/mcp", json=_cancel(7), headers=A)
    assert db.get_action(action_id)["status"] == "PENDING"


async def test_sse_stream_ends_when_the_agent_cancels(upstream, client):
    """The SDK keeps the response stream of the held call open after it gives up."""
    headers = {**A, "Accept": "application/json, text/event-stream"}
    held = asyncio.create_task(client.post("/mcp", json=_call("delete_user", rid=7), headers=headers))
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]

    await client.post("/mcp", json=_cancel(7), headers=A)
    stream = await asyncio.wait_for(held, 5)
    last = json.loads(stream.text.strip().split("data: ")[-1])
    assert last["id"] == 7 and "withdrawn" in last["error"]["message"].lower()
    assert db.get_action(action_id)["status"] == "REJECTED"
    assert upstream.seen == []


# --- 3. the agent leaves while the approved call is running --------------------------


async def test_disconnect_while_the_tool_runs_still_records_the_outcome(upstream, client):
    upstream.release.clear()
    request = RawRequest(_call("delete_user"), {**A, "accept": "application/json"})
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]
    await client.post("/api/resolve", json={"action_id": action_id, "decision": "APPROVED"}, headers=REVIEWER)
    await asyncio.wait_for(upstream.started.wait(), 5)

    request.disconnect()
    await asyncio.wait_for(request.task, 5)
    row = db.get_action(action_id)
    assert row["status"] == "APPROVED"  # approved calls are never turned into rejections

    upstream.release.set()
    await _until(lambda: db.get_action(action_id)["execution_status"] is not None)
    row = db.get_action(action_id)
    assert row["execution_status"] == "SUCCEEDED" and row["executed_at"]
    assert _events(action_id) == ["action.created", "action.approved", "action.executed"]
    executed = db.get_audit_log(action_id=action_id, event_type="action.executed")[0]
    assert executed["detail"]["result_delivered"] is False
    assert len(upstream.seen) == 1  # sent once, not again
    assert db.verify_audit_chain()["ok"]


async def test_sse_disconnect_while_the_tool_runs_still_records_the_outcome(upstream, client):
    upstream.release.clear()
    request = RawRequest(_call("delete_user"), {**A, "accept": "application/json, text/event-stream"})
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]
    await client.post("/api/resolve", json={"action_id": action_id, "decision": "APPROVED"}, headers=REVIEWER)
    await asyncio.wait_for(upstream.started.wait(), 5)

    request.disconnect()
    await asyncio.wait_for(request.task, 5)
    upstream.release.set()
    await _until(lambda: db.get_action(action_id)["execution_status"] is not None)
    assert db.get_action(action_id)["execution_status"] == "SUCCEEDED"
    assert _events(action_id) == ["action.created", "action.approved", "action.executed"]


async def test_auto_approved_call_is_audited_when_the_agent_leaves(upstream):
    upstream.release.clear()
    request = RawRequest(_call("get_user"), {**A, "accept": "application/json"})
    await asyncio.wait_for(upstream.started.wait(), 5)
    request.disconnect()
    await asyncio.wait_for(request.task, 5)
    upstream.release.set()
    await _until(lambda: db.get_audit_log(event_type="action.executed"))
    assert db.get_audit_log(event_type="action.executed")[0]["detail"]["result_delivered"] is False


async def test_call_interrupted_by_shutdown_is_recorded_as_unknown(upstream, client):
    """If the proxy itself stops while the tool runs, nobody knows how it ended.  The record
    must say so: an approved action with no outcome looks like one that never ran."""
    upstream.release.clear()
    held = asyncio.create_task(client.post("/mcp", json=_call("delete_user"), headers=A))
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]
    await client.post("/api/resolve", json={"action_id": action_id, "decision": "APPROVED"}, headers=REVIEWER)
    await asyncio.wait_for(upstream.started.wait(), 5)

    await proxy_engine.interrupt_running()  # what the server does at shutdown
    await asyncio.gather(held, return_exceptions=True)

    row = db.get_action(action_id)
    assert row["status"] == "APPROVED" and row["execution_status"] == "UNKNOWN" and row["executed_at"]
    assert "not known" in row["execution_result"]
    assert _events(action_id) == ["action.created", "action.approved", "action.execution_interrupted"]
    assert db.verify_audit_chain()["ok"]


async def test_async_mode_reports_an_interrupted_call_as_unknown(upstream, client, monkeypatch):
    monkeypatch.setenv("ESCROW_HOLD_MODE", "async")
    upstream.release.clear()
    r = await client.post("/mcp", json=_call("delete_user"), headers=A)
    action_id = r.json()["result"]["structuredContent"]["action_id"]
    await client.post("/api/resolve", json={"action_id": action_id, "decision": "APPROVED"}, headers=REVIEWER)
    await asyncio.wait_for(upstream.started.wait(), 5)
    await proxy_engine.interrupt_running()

    ask = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "escrow_get_result", "arguments": {"action_id": action_id}},
    }
    out = (await client.post("/mcp", json=ask, headers=A)).json()["result"]
    assert out["isError"] is True
    assert out["structuredContent"] == {"status": "APPROVED", "action_id": action_id, "execution": "UNKNOWN"}
    assert "not known" in out["content"][0]["text"]


async def test_approval_in_the_instant_the_agent_leaves_is_recorded_as_not_sent(upstream):
    """Regression: the reviewer's approval and the agent's disconnect land together.

    The database already says APPROVED, so the call cannot be rejected, and it is not sent
    with nobody waiting.  That used to leave APPROVED with no outcome and no audit row,
    the same record as a call that ran and was never written down.
    """
    call = asyncio.ensure_future(proxy_engine.process_mcp_call(_call("delete_user"), submitted_by="bot-a"))
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]

    # No await between the three steps: the waiter is woken and cancelled before it runs.
    assert db.update_action_status(action_id, "APPROVED", None, resolved_by="alice")
    proxy_engine.resolve_waiter(action_id, "APPROVED")
    call.cancel()
    await asyncio.wait({call})
    assert call.cancelled()

    row = db.get_action(action_id) or {}
    assert row["status"] == "APPROVED"  # the database decided; it is not rewritten
    assert row["execution_status"] == "FAILED"
    assert "did not run" in row["execution_result"]
    assert _events(action_id)[-1] == "action.not_sent"
    assert upstream.methods() == []  # and it really was not sent
    assert action_id not in EXECUTION_WAITERS
