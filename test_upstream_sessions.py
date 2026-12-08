"""Sessions, upstream errors, unknown outcomes and keys in logs.

Found in trials against real MCP servers:
 - DELETE /mcp (end of session) was refused, so stateful upstreams kept every session
 - upstream HTTP errors lost their meaning ("Session not found" became "Upstream HTTP error: 404")
 - a call that timed out after it was sent was recorded FAILED although the tool ran
 - the key in /api/events?api_key= reached the access log
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

import proxy.forwarder as forwarder_module
from conftest import wait_until_held
from proxy import db, logs, proxy_engine
from proxy.main import app
from proxy.proxy_engine import EXECUTION_WAITERS

ROOT = Path(__file__).parent
SESSION_GONE = {"jsonrpc": "2.0", "error": {"code": -32001, "message": "Session not found"}, "id": None}


@pytest_asyncio.fixture
async def client(tmp_path, monkeypatch):
    db.DB_PATH = tmp_path / "upstream_sessions.db"
    db._conn = None
    EXECUTION_WAITERS.clear()
    db.init_db()
    monkeypatch.setenv("MCP_UPSTREAM_URL", "http://up/mcp")
    forwarder_module._test_transport = None
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    forwarder_module._test_transport = None
    EXECUTION_WAITERS.clear()
    db._conn = None


def _upstream(handler) -> list[httpx.Request]:
    """Install a fake upstream and return the list its requests are collected in."""
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    forwarder_module._test_transport = httpx.MockTransport(record)
    return seen


def _rpc(method: str, params: dict | None = None, rid: int = 1) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}


def _call(name: str, args: dict | None = None, rid: int = 1) -> dict:
    return _rpc("tools/call", {"name": name, "arguments": args or {}}, rid)


async def _approve_when_held(client, **kw) -> str:
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]
    r = await client.post("/api/resolve", json={"action_id": action_id, "decision": "APPROVED"}, **kw)
    assert r.status_code == 200
    return action_id


# --- 1. DELETE /mcp ends the session upstream -------------------------------------


async def test_delete_is_forwarded_with_session_headers_and_upstream_token_only(client, monkeypatch):
    monkeypatch.setenv("ESCROW_KEYS", "billing-bot:agent:agent-secret")
    monkeypatch.setenv("MCP_UPSTREAM_TOKEN", "upstream-token")
    seen = _upstream(lambda r: httpx.Response(200, text="bye from upstream"))

    r = await client.request(
        "DELETE",
        "/mcp",
        headers={
            "Authorization": "Bearer agent-secret",
            "X-Api-Key": "agent-secret",
            "Cookie": "c=1",
            "Mcp-Session-Id": "sess-1",
            "Mcp-Protocol-Version": "2025-06-18",
        },
    )

    assert r.status_code == 200 and r.content == b""  # the upstream's body is not passed on
    assert len(seen) == 1 and seen[0].method == "DELETE" and str(seen[0].url) == "http://up/mcp"
    sent = seen[0].headers
    assert sent["mcp-session-id"] == "sess-1" and sent["mcp-protocol-version"] == "2025-06-18"
    assert sent["authorization"] == "Bearer upstream-token"
    assert "x-api-key" not in sent and "cookie" not in sent
    assert "agent-secret" not in repr(sent.raw)

    audit = db.get_audit_log(event_type="session.ended")
    assert len(audit) == 1 and audit[0]["actor"] == "billing-bot"
    assert audit[0]["detail"]["session_id"] == "sess-1"


async def test_delete_without_upstream_token_sends_no_authorization(client, monkeypatch):
    monkeypatch.setenv("ESCROW_KEYS", "billing-bot:agent:agent-secret")
    seen = _upstream(lambda r: httpx.Response(204))
    r = await client.request(
        "DELETE", "/mcp", headers={"Authorization": "Bearer agent-secret", "Mcp-Session-Id": "sess-1"}
    )
    assert r.status_code == 204
    assert "authorization" not in seen[0].headers


async def test_delete_needs_an_agent_key(client, monkeypatch):
    monkeypatch.setenv("ESCROW_KEYS", "billing-bot:agent:agent-secret|vera:viewer:viewer-secret|rita:approver:rs")
    seen = _upstream(lambda r: httpx.Response(200))
    session = {"Mcp-Session-Id": "sess-1"}

    assert (await client.request("DELETE", "/mcp", headers=session)).status_code == 401
    assert (await client.request("DELETE", "/mcp", headers={**session, "X-Api-Key": "wrong"})).status_code == 403
    for key in ("viewer-secret", "rs"):  # a reviewer is not an agent
        assert (await client.request("DELETE", "/mcp", headers={**session, "X-Api-Key": key})).status_code == 403
    # A key in the URL is not accepted here.
    assert (await client.request("DELETE", "/mcp?api_key=agent-secret", headers=session)).status_code == 401

    assert seen == []  # nothing reached the upstream
    assert not db.get_audit_log(event_type="session.ended")


@pytest.mark.parametrize("session_id", [None, "", "has space", "x" * 513, "café"])
async def test_delete_without_a_valid_session_id_is_refused(client, session_id):
    seen = _upstream(lambda r: httpx.Response(200))
    headers = {} if session_id is None else {"Mcp-Session-Id": session_id.encode("utf-8")}
    r = await client.request("DELETE", "/mcp", headers=headers)
    assert r.status_code == 400
    assert seen == []


@pytest.mark.parametrize(
    ("upstream_status", "expected"),
    [(404, 404), (405, 405), (500, 502), (401, 502), (302, 502)],
)
async def test_delete_upstream_refusal_is_reported_and_audited(client, upstream_status, expected):
    _upstream(lambda r: httpx.Response(upstream_status, text="<script>alert(1)</script> secret-upstream-text"))
    r = await client.request("DELETE", "/mcp", headers={"Mcp-Session-Id": "sess-1"})
    assert r.status_code == expected
    assert "secret-upstream-text" not in r.text and "<script>" not in r.text
    audit = db.get_audit_log(event_type="session.end_failed")
    assert len(audit) == 1 and audit[0]["detail"]["upstream_status"] == upstream_status
    assert not db.get_audit_log(event_type="session.ended")


async def test_delete_upstream_unreachable_or_slow(client):
    def boom(request):
        raise httpx.ConnectError("no route to http://internal-host:9/mcp")

    _upstream(boom)
    r = await client.request("DELETE", "/mcp", headers={"Mcp-Session-Id": "sess-1"})
    assert r.status_code == 502 and "internal-host" not in r.text

    def slow(request):
        raise httpx.ReadTimeout("slow")

    _upstream(slow)
    r = await client.request("DELETE", "/mcp", headers={"Mcp-Session-Id": "sess-1"})
    assert r.status_code == 504
    assert len(db.get_audit_log(event_type="session.end_failed")) == 2


async def test_delete_in_production_without_upstream_ends_nothing(client, monkeypatch):
    monkeypatch.delenv("MCP_UPSTREAM_URL")
    monkeypatch.setenv("ESCROW_MODE", "production")
    monkeypatch.setenv("ESCROW_KEYS", "billing-bot:agent:agent-secret")
    r = await client.request("DELETE", "/mcp", headers={"X-Api-Key": "agent-secret", "Mcp-Session-Id": "sess-1"})
    assert r.status_code == 502


async def test_unsigned_delete_is_refused_when_signatures_are_required(client, monkeypatch):
    monkeypatch.setenv("ESCROW_KEYS", "billing-bot:agent:agent-secret")
    monkeypatch.setenv("ESCROW_AGENT_SIGNATURES", "required")
    seen = _upstream(lambda r: httpx.Response(200))
    r = await client.request("DELETE", "/mcp", headers={"X-Api-Key": "agent-secret", "Mcp-Session-Id": "sess-1"})
    assert r.status_code == 401
    assert seen == []
    assert db.get_audit_log(event_type="agent.signature_rejected")


async def test_cors_preflight_allows_delete(client):
    r = await client.options(
        "/mcp", headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "DELETE"}
    )
    assert "DELETE" in r.headers.get("access-control-allow-methods", "")


# --- 2. Upstream HTTP errors keep their meaning ------------------------------------


async def test_upstream_404_for_a_session_reaches_the_client_as_404(client):
    _upstream(lambda r: httpx.Response(404, json=SESSION_GONE))
    r = await client.post("/mcp", json=_rpc("tools/list", rid=7), headers={"Mcp-Session-Id": "gone"})
    assert r.status_code == 404
    assert r.json() == {"jsonrpc": "2.0", "id": 7, "error": {"code": -32001, "message": "Session not found"}}


async def test_upstream_404_for_a_session_without_a_json_rpc_body_is_still_404(client):
    _upstream(lambda r: httpx.Response(404, text="<html>Not Found secret-upstream-text</html>"))
    r = await client.post("/mcp", json=_rpc("tools/list"), headers={"Mcp-Session-Id": "gone"})
    assert r.status_code == 404
    assert r.json()["error"] == {"code": -32002, "message": "Upstream HTTP error: 404"}
    assert "secret-upstream-text" not in r.text


async def test_upstream_404_without_a_session_is_not_a_session_signal(client):
    # A wrong MCP_UPSTREAM_URL also answers 404; a client must not start re-initializing for that.
    _upstream(lambda r: httpx.Response(404, text="Not Found"))
    r = await client.post("/mcp", json=_rpc("tools/list"))
    assert r.status_code == 200
    assert r.json()["error"] == {"code": -32002, "message": "Upstream HTTP error: 404"}


async def test_other_upstream_errors_keep_the_json_rpc_message(client):
    message = "Bad Request: Unsupported protocol version: 1999-01-01"
    _upstream(
        lambda r: httpx.Response(
            400, json={"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": message}}
        )
    )
    r = await client.post("/mcp", json=_rpc("tools/list", rid=3), headers={"Mcp-Session-Id": "s"})
    assert r.status_code == 200
    assert r.json() == {"jsonrpc": "2.0", "id": 3, "error": {"code": -32000, "message": message}}


async def test_upstream_error_in_an_sse_body_is_kept(client):
    sse = f"event: message\ndata: {json.dumps(SESSION_GONE)}\n\n"
    _upstream(lambda r: httpx.Response(400, text=sse, headers={"content-type": "text/event-stream"}))
    r = await client.post("/mcp", json=_rpc("ping"))
    assert r.json()["error"] == {"code": -32001, "message": "Session not found"}


@pytest.mark.parametrize(
    "body",
    [
        "<html><script>alert(1)</script> secret-upstream-text</html>",
        "Traceback (most recent call last): secret-upstream-text",
        json.dumps(["secret-upstream-text"]),
        json.dumps({"detail": "secret-upstream-text"}),
        json.dumps(
            {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "secret-upstream-text"}]}}
        ),
        json.dumps({"jsonrpc": "2.0", "id": 1, "error": "secret-upstream-text"}),
        json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": "secret-upstream-text", "message": "x"}}),
        json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": True, "message": "secret-upstream-text"}}),
        json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": {"x": "secret-upstream-text"}}}),
        # A "result" next to an error must never be taken for the tool's answer.
        json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}, "error": {"code": -1, "message": "secret-upstream-text"}}),
        json.dumps({"error": {"code": -1, "message": "secret-upstream-text " + "x" * 70000}}),
    ],
)
async def test_upstream_error_bodies_that_are_not_json_rpc_errors_are_dropped(client, body):
    _upstream(lambda r: httpx.Response(500, text=body, headers={"content-type": "application/json"}))
    r = await client.post("/mcp", json=_call("get_user"))
    assert r.status_code == 200
    assert r.json() == {"jsonrpc": "2.0", "id": 1, "error": {"code": -32002, "message": "Upstream HTTP error: 500"}}
    assert "secret-upstream-text" not in r.text


async def test_upstream_error_message_is_cut_and_cleaned_and_extra_fields_dropped(client):
    error = {"code": -32000, "message": "bad\x1b[31m\nthing " + "x" * 2000, "data": {"stack": "secret-upstream-text"}}
    _upstream(lambda r: httpx.Response(400, json={"jsonrpc": "2.0", "id": 99, "error": error, "extra": "secret"}))
    r = await client.post("/mcp", json=_rpc("tools/list", rid=5))
    body = r.json()
    assert set(body) == {"jsonrpc", "id", "error"} and body["id"] == 5
    assert set(body["error"]) == {"code", "message"}
    assert len(body["error"]["message"]) <= 501
    assert "\x1b" not in body["error"]["message"] and "\n" not in body["error"]["message"]
    assert "secret" not in r.text


async def test_tools_call_on_a_gone_session_gets_404_and_is_recorded_failed(client):
    _upstream(lambda r: httpx.Response(404, json=SESSION_GONE))
    # Auto-approved call
    r = await client.post("/mcp", json=_call("get_user"), headers={"Mcp-Session-Id": "gone"})
    assert r.status_code == 404 and r.json()["error"]["message"] == "Session not found"

    # Held call, approved after the session ended
    task = asyncio.create_task(client.post("/mcp", json=_call("delete_user"), headers={"Mcp-Session-Id": "gone"}))
    action_id = await _approve_when_held(client)
    r = await task
    assert r.status_code == 404 and r.json()["error"]["message"] == "Session not found"
    row = db.get_action(action_id)
    assert row["execution_status"] == "FAILED" and "Session not found" in row["execution_result"]


async def test_a_rejected_call_is_still_http_200(client):
    seen = _upstream(lambda r: httpx.Response(404, json=SESSION_GONE))
    task = asyncio.create_task(client.post("/mcp", json=_call("delete_user"), headers={"Mcp-Session-Id": "gone"}))
    await wait_until_held()
    action_id = db.get_pending_actions()[0]["id"]
    await client.post("/api/resolve", json={"action_id": action_id, "decision": "REJECTED", "reason": "no"})
    r = await task
    assert r.status_code == 200 and "error" in r.json()
    assert seen == []


# --- 3. A timeout after the call was sent is an unknown outcome --------------------


def _read_timeout(request):
    raise httpx.ReadTimeout("no answer")


async def test_timeout_after_send_is_recorded_unknown_not_failed(client, monkeypatch):
    monkeypatch.setenv("MCP_UPSTREAM_TIMEOUT", "7")
    seen = _upstream(_read_timeout)
    task = asyncio.create_task(client.post("/mcp", json=_call("delete_user", {"id": 1}, rid=4)))
    action_id = await _approve_when_held(client)
    body = (await task).json()

    assert len(seen) == 1  # sent once, never retried
    error = body["error"]
    assert error["code"] == -32001
    assert "Outcome unknown" in error["message"] and "may have run" in error["message"]
    assert "7 seconds" in error["message"] and "Do not retry blindly" in error["message"]
    assert error["data"] == {"escrow_execution": "UNKNOWN", "action_id": action_id}

    row = db.get_action(action_id)
    assert row["status"] == "APPROVED" and row["execution_status"] == "UNKNOWN"
    audit = db.get_audit_log(event_type="action.execution_unknown")
    assert len(audit) == 1 and audit[0]["action_id"] == action_id
    assert not db.get_audit_log(event_type="action.execution_failed")
    assert not db.get_audit_log(event_type="action.executed")

    # Dashboard API and metrics
    history = (await client.get("/api/history?limit=5")).json()
    assert history[0]["id"] == action_id and history[0]["execution_status"] == "UNKNOWN"
    assert 'escrow_executions_total{result="UNKNOWN"} 1' in (await client.get("/metrics")).text


async def test_auto_approved_timeout_is_audited_unknown(client):
    _upstream(_read_timeout)
    body = (await client.post("/mcp", json=_call("get_user"))).json()
    assert "Outcome unknown" in body["error"]["message"]
    assert db.get_audit_log(event_type="action.execution_unknown")
    assert not db.get_audit_log(event_type="action.execution_failed")


@pytest.mark.parametrize("exc", [httpx.ConnectTimeout, httpx.PoolTimeout, httpx.ConnectError])
async def test_a_call_that_was_never_sent_is_failed_not_unknown(client, exc):
    def never_sent(request):
        raise exc("could not connect")

    _upstream(never_sent)
    task = asyncio.create_task(client.post("/mcp", json=_call("delete_user")))
    action_id = await _approve_when_held(client)
    body = (await task).json()
    assert "Outcome unknown" not in body["error"]["message"] and "data" not in body["error"]
    assert db.get_action(action_id)["execution_status"] == "FAILED"
    assert db.get_audit_log(event_type="action.execution_failed")
    assert not db.get_audit_log(event_type="action.execution_unknown")


async def test_an_upstream_error_answer_is_failed_not_unknown(client):
    _upstream(lambda r: httpx.Response(500))
    task = asyncio.create_task(client.post("/mcp", json=_call("delete_user")))
    action_id = await _approve_when_held(client)
    await task
    assert db.get_action(action_id)["execution_status"] == "FAILED"


async def test_async_mode_reports_unknown_through_escrow_get_result(client, monkeypatch):
    monkeypatch.setenv("ESCROW_HOLD_MODE", "async")
    seen = _upstream(_read_timeout)
    r = await client.post("/mcp", json=_call("delete_user", {"id": 1}))
    action_id = r.json()["result"]["structuredContent"]["action_id"]
    await client.post("/api/resolve", json={"action_id": action_id, "decision": "APPROVED"})
    for _ in range(200):
        if db.get_action(action_id).get("execution_status"):
            break
        await asyncio.sleep(0.01)
    assert db.get_action(action_id)["execution_status"] == "UNKNOWN"

    out = (await client.post("/mcp", json=_call("escrow_get_result", {"action_id": action_id}, rid=9))).json()
    result = out["result"]
    assert result["isError"] is True
    assert result["structuredContent"]["status"] == "APPROVED"
    assert result["structuredContent"]["execution"] == "UNKNOWN"
    text = result["content"][0]["text"]
    assert "Outcome unknown" in text and "may have run" in text and "Do not retry blindly" in text
    assert "failed" not in text.lower()
    assert len(seen) == 1  # asking for the result never sends the call again


# --- 4. No API key in logs ---------------------------------------------------------


def _access_record(path: str) -> logging.LogRecord:
    # The record uvicorn's access logger builds for one request.
    return logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:5", "GET", path, "1.1", 200),
        None,
    )


@pytest.mark.parametrize(
    "path",
    [
        "/api/events?api_key=k-viewer-secret",
        "/api/events?x=1&api_key=k-viewer-secret&y=2",
        "/mcp?API_KEY=k-viewer-secret",
        "/api/events?token=k-viewer-secret",
        "/api/events?access_token=k-viewer-secret",
        # The server decodes the name, so an encoded name carries a working key too.
        "/api/events?api%5Fkey=k-viewer-secret",
        "/api/events?%61pi_key=k-viewer-secret",
        "/api/events?x=1&API%5fKEY=k-viewer-secret&y=2",
        # A key may hold quotes; all of it goes, not just the part before the quote.
        "/api/events?api_key=k-vie'wer\"-secret&z=3",
        "/api/events?api_key=k-vie%27wer-secret",
    ],
)
def test_access_log_filter_removes_keys_from_urls(path):
    record = _access_record(path)
    assert logs.RedactQuerySecrets().filter(record) is True  # the line is kept, without the key
    line = record.getMessage()
    assert "k-viewer-secret" not in line and "wer" not in line
    assert line.endswith(' HTTP/1.1" 200')
    assert "[redacted]" in line and path.split("?")[0] in line
    if "y=2" in path:
        assert "x=1" in line and "y=2" in line


def test_access_log_filter_leaves_other_lines_alone():
    record = _access_record("/api/history?limit=20")
    logs.RedactQuerySecrets().filter(record)
    assert record.getMessage() == '127.0.0.1:5 - "GET /api/history?limit=20 HTTP/1.1" 200'


def test_setup_installs_the_filter_on_uvicorns_access_log(monkeypatch):
    access = logging.getLogger("uvicorn.access")
    monkeypatch.setattr(access, "filters", [])
    monkeypatch.setattr(logs, "_configured", False)
    logs.setup()
    logs.setup()
    assert [type(f) for f in access.filters] == [logs.RedactQuerySecrets]


def test_start_commands_turn_the_access_log_off_and_keep_graceful_shutdown():
    cmd = next(line for line in (ROOT / "Dockerfile").read_text().splitlines() if line.startswith("CMD"))
    assert '"--no-access-log"' in cmd and '"--timeout-graceful-shutdown", "5"' in cmd
    main = (ROOT / "proxy" / "__main__.py").read_text()
    assert "access_log=False" in main and "timeout_graceful_shutdown=5" in main
    # Every uvicorn command in the docs that starts the proxy has both flags.
    for doc in ("README.md", "DEPLOY.md"):
        for line in (ROOT / doc).read_text().splitlines():
            if "uvicorn proxy.main:app" in line:
                assert "--no-access-log" in line and "--timeout-graceful-shutdown" in line, f"{doc}: {line}"


# --- UNKNOWN has two causes, and the agent is told which ---------------------
# Regression: merging "withdraw a held call when the agent is gone" (interrupted
# while out, outcome unknown) with this branch (upstream timed out, outcome
# unknown) left the first cause's message answering for both, so an agent whose
# call timed out was told the proxy had been interrupted.


def _unknown_row(action_id: str, execution_result: dict) -> dict:
    return {
        "id": action_id,
        "status": "APPROVED",
        "submitted_by": "agent-a",
        "execution_status": "UNKNOWN",
        "execution_result": json.dumps(execution_result),
    }


@pytest.mark.parametrize(
    "stored, says, never_says",
    [
        (
            {"error": proxy_engine._INTERRUPTED_TEXT, "interrupted": True},
            "proxy was interrupted",
            "did not answer in time",
        ),
        (
            # Rows written before the marker existed carry only the text.
            {"error": proxy_engine._INTERRUPTED_TEXT},
            "proxy was interrupted",
            "did not answer in time",
        ),
        (
            {"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": "Upstream timed out"}},
            "did not answer in time",
            "proxy was interrupted",
        ),
    ],
)
def test_an_unknown_outcome_names_its_own_cause(monkeypatch, stored, says, never_says):
    monkeypatch.setattr(proxy_engine.db, "get_action", lambda _id: _unknown_row("act_x", stored))

    out = proxy_engine.get_result(7, "act_x", "agent-a", "agent")["result"]
    text = out["content"][0]["text"]

    assert out["isError"] is True
    assert out["structuredContent"]["execution"] == "UNKNOWN"
    assert says in text
    assert never_says not in text
