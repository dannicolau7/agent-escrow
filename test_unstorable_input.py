"""Text and numbers that cannot be stored or sent on are refused at the door.

Python's JSON parser accepts half of a UTF-16 surrogate pair, NaN, Infinity and numbers that
overflow. Once stored, one such value made /api/pending, /api/history and /api/audit answer
500 for every reviewer. These tests pin both halves of the fix: /mcp refuses the body before
anything happens, and the reviewer API survives a bad row that is already in a database.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

import proxy.forwarder as forwarder_module
from conftest import wait_until_held
from proxy import agent_identity, checkpoint, db, events, notifications, safe_json
from proxy.main import app
from proxy.proxy_engine import EXECUTION_WAITERS

KEYS = "billing:agent:billing-secret|vera:viewer:vera-secret|ops:admin:ops-secret"
AGENT = {"Authorization": "Bearer billing-secret", "Content-Type": "application/json"}
VIEWER = {"X-Api-Key": "vera-secret"}
ADMIN = {"X-Api-Key": "ops-secret"}
REVIEWER_PATHS = ("/api/pending", "/api/history", "/api/audit", "/api/audit?limit=1000")


@pytest_asyncio.fixture
async def client(tmp_path, monkeypatch):
    db.DB_PATH = tmp_path / "unstorable.db"
    db._conn = None
    EXECUTION_WAITERS.clear()
    db.init_db()
    monkeypatch.setenv("ESCROW_KEYS", KEYS)
    monkeypatch.setenv("MCP_UPSTREAM_URL", "http://fake-upstream/mcp")
    sent: list[bytes] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        sent.append(request.content)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})

    forwarder_module._test_transport = httpx.MockTransport(upstream)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        ac.sent = sent  # type: ignore[attr-defined]
        yield ac
    forwarder_module._test_transport = None
    EXECUTION_WAITERS.clear()
    db._conn = None


def _call(name: str, arguments: str, rid: str = "7") -> bytes:
    """A tools/call body written by hand, so escapes and bare words reach the proxy as sent."""
    return f'{{"jsonrpc":"2.0","id":{rid},"method":"tools/call","params":{{"name":"{name}","arguments":{arguments}}}}}'.encode()


def _nested(opener: str, depth: int) -> str:
    """JSON text of lists or objects nested `depth` levels deep."""
    if opener == "[":
        return "[" * depth + "]" * depth
    return '{"a":' * depth + "1" + "}" * depth


BAD_BODIES = {
    "surrogate in a held call": (_call("delete_record", r'{"id":"\ud800"}'), -32600),
    "surrogate in an auto-approved read": (_call("get_user", r'{"id":"\udfff"}'), -32600),
    "surrogate in an unknown tool": (_call("echo", r'{"message":"a\ud83dz"}'), -32600),
    "surrogate in the tool name": (_call(r"get_\ud800", "{}"), -32600),
    "surrogate in an argument name": (_call("get_user", r'{"\ud800":1}'), -32600),
    "surrogate in the request id": (_call("get_user", "{}", rid=r'"\ud800"'), -32600),
    "surrogate in the method": (rb'{"jsonrpc":"2.0","id":1,"method":"\ud800"}', -32600),
    "surrogate in a passthrough method": (
        rb'{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///\ud800"}}',
        -32600,
    ),
    "surrogate sent as raw bytes": (_call("get_user", '{"id":"X"}').replace(b"X", b"\xed\xa0\x80"), -32600),
    "NaN": (_call("get_user", '{"a":NaN}'), -32700),
    "Infinity": (_call("get_user", '{"a":Infinity}'), -32700),
    "-Infinity in a held call": (_call("delete_record", '{"a":-Infinity}'), -32700),
    "a number that overflows": (_call("get_user", '{"a":1e400}'), -32600),
    "a negative number that overflows": (_call("delete_record", '{"a":[{"b":-1E+999}]}'), -32600),
    # Valid JSON, but once stored every reviewer response that included the row ran out of stack.
    "lists nested 1500 deep in a held call": (_call("delete_record", _nested("[", 1500)), -32600),
    "objects nested 1500 deep in an auto-approved read": (_call("get_user", _nested("{", 1500)), -32600),
    "nesting one level past the limit": (
        # The request, params and arguments are three levels of their own.
        _call("get_user", '{"a":' + _nested("[", safe_json.MAX_DEPTH - 2) + "}"),
        -32600,
    ),
}


@pytest.mark.parametrize("name", BAD_BODIES)
async def test_the_body_is_refused_before_anything_happens(client, name):
    body, code = BAD_BODIES[name]
    r = await client.post("/mcp", content=body, headers=AGENT)
    assert r.status_code == 200, r.text
    assert r.json()["error"]["code"] == code, r.text
    assert "result" not in r.json()

    assert client.sent == [], "the body was forwarded"
    assert db.get_pending_actions() == [] and db.get_resolved_history() == [], "the call was stored"
    # Audited as a refusal, with the reason and nothing from the body.
    rows = db.get_audit_log()
    assert [row["event_type"] for row in rows] == ["rpc.refused"]
    assert rows[0]["actor"] == "billing"
    assert set(rows[0]["detail"]) == {"reason"}
    assert rows[0]["detail"]["reason"] in (
        "lone_surrogate",
        "non_finite_literal",
        "number_overflow",
        "too_deeply_nested",
    )

    for path in REVIEWER_PATHS:
        assert (await client.get(path, headers=VIEWER)).status_code == 200, path
    for fmt in ("csv", "jsonl"):
        assert (await client.get(f"/api/audit/export?format={fmt}", headers=ADMIN)).status_code == 200
    assert db.verify_audit_chain()["ok"] is True


async def test_the_refusal_names_the_request_when_its_id_is_usable(client):
    r = await client.post("/mcp", content=_call("delete_record", r'{"id":"\ud800"}', rid="41"), headers=AGENT)
    assert r.json()["id"] == 41
    r = await client.post("/mcp", content=_call("get_user", '{"a":1e999}', rid='"abc"'), headers=AGENT)
    assert r.json()["id"] == "abc"
    # An id that is itself the problem is not echoed.
    r = await client.post("/mcp", content=_call("get_user", "{}", rid=r'"\udc00"'), headers=AGENT)
    assert r.json()["id"] is None
    r = await client.post("/mcp", content=_call("get_user", "{}", rid="1e400"), headers=AGENT)
    assert r.json()["id"] is None and r.json()["error"]["code"] == -32600


async def test_one_bad_request_does_not_hide_a_held_call_from_the_reviewer(client):
    held = asyncio.create_task(client.post("/mcp", content=_call("delete_record", '{"id":9}'), headers=AGENT))
    await wait_until_held()
    r = await client.post("/mcp", content=_call("delete_record", r'{"id":"\ud800"}'), headers=AGENT)
    assert r.json()["error"]["code"] == -32600
    pending = await client.get("/api/pending", headers=VIEWER)
    assert pending.status_code == 200 and [row["raw_arguments"] for row in pending.json()] == [{"id": 9}]
    held.cancel()
    with pytest.raises(asyncio.CancelledError):
        await held


async def test_ordinary_text_and_numbers_still_pass(client):
    # A complete surrogate pair is one ordinary character; large and small numbers are fine.
    body = _call("get_user", r'{"note":"ok 😀 café \u0000","big":1e308,"small":-2.5e-300,"n":12345678901234567890}')
    r = await client.post("/mcp", content=body, headers=AGENT)
    assert "result" in r.json(), r.text
    assert len(client.sent) == 1
    forwarded = json.loads(client.sent[0])["params"]["arguments"]
    assert forwarded == {"note": "ok \U0001f600 café \x00", "big": 1e308, "small": -2.5e-300, "n": 12345678901234567890}
    assert (await client.get("/api/audit", headers=VIEWER)).status_code == 200


async def test_nesting_up_to_the_limit_still_passes(client):
    # The request, params and arguments are three levels; this is exactly MAX_DEPTH.
    body = _call("get_user", '{"a":' + _nested("[", safe_json.MAX_DEPTH - 3) + "}")
    r = await client.post("/mcp", content=body, headers=AGENT)
    assert "result" in r.json(), r.text
    assert len(client.sent) == 1
    for path in REVIEWER_PATHS:
        assert (await client.get(path, headers=VIEWER)).status_code == 200, path


async def test_a_body_too_deep_to_parse_at_all_is_a_parse_error(client):
    r = await client.post("/mcp", content=_call("delete_record", _nested("[", 200_000)), headers=AGENT)
    assert r.status_code == 200 and r.json()["error"]["code"] == -32700
    assert client.sent == [] and db.get_pending_actions() == []


async def test_plain_garbage_is_still_a_parse_error_and_is_not_audited(client):
    r = await client.post("/mcp", content=b"{not json", headers=AGENT)
    assert r.json() == {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
    assert db.get_audit_log() == []


async def test_a_bad_body_does_not_get_past_the_key_check(client):
    body = _call("delete_record", r'{"id":"\ud800"}')
    assert (await client.post("/mcp", content=body)).status_code == 401
    assert (await client.post("/mcp", content=body, headers={"X-Api-Key": "vera-secret"})).status_code == 403
    assert db.get_audit_log(event_type="rpc.refused") == []


# --- agent signatures: the check on the raw body still comes first (invariant 11) ---


@pytest.fixture
def signing_key(tmp_path, client, monkeypatch):
    monkeypatch.setenv("ESCROW_AGENT_SIGNATURES", "required")
    path = tmp_path / "billing.key"
    checkpoint.keygen(path)
    keyid = agent_identity.register((tmp_path / "billing.key.pub").read_text(), "billing")
    return path.read_bytes(), keyid


@pytest.mark.parametrize("name", ["surrogate in a held call", "NaN", "a number that overflows"])
async def test_an_unsigned_bad_body_fails_the_signature_check_first(client, signing_key, name):
    body, _ = BAD_BODIES[name]
    r = await client.post("/mcp", content=body, headers=AGENT)
    assert r.status_code == 401 and "signature" in r.json()["detail"].lower()
    assert db.get_audit_log()[0]["event_type"] == "agent.signature_rejected"
    assert db.get_audit_log(event_type="rpc.refused") == []
    assert client.sent == [] and db.get_pending_actions() == []


@pytest.mark.parametrize("name", ["surrogate in a held call", "NaN", "a number that overflows"])
async def test_a_signed_bad_body_is_checked_then_refused(client, signing_key, name):
    private, keyid = signing_key
    body, code = BAD_BODIES[name]
    headers = {**AGENT, **agent_identity.sign_request(private, keyid, "POST", "test", "/mcp", body)}
    r = await client.post("/mcp", content=body, headers=headers)
    assert r.status_code == 200 and r.json()["error"]["code"] == code
    assert db.get_audit_log(event_type="agent.signature_rejected") == []
    assert client.sent == [] and db.get_pending_actions() == []
    # The signature was really checked and its one-time number spent: a replay is refused.
    again = await client.post("/mcp", content=body, headers=headers)
    assert again.status_code == 401


# --- a bad row that is already in the database ---


def _store_bad_rows() -> None:
    """Write rows as an older version would have: values that cannot go into a UTF-8 response.

    Only the JSON columns can hold them (SQLite itself refuses half a surrogate pair as text).
    """
    bad = {"message": "half \ud800 pair", "n": float("nan"), "big": [float("inf"), -float("inf")], "\udc00": 1}
    for action_id in ("act_bad_pending", "act_bad_done"):
        db.insert_action(
            action_id=action_id,
            rpc_id="3",
            tool_name="echo",
            category="UNKNOWN",
            risk_level="MEDIUM",
            reason="because",
            args=bad,
            submitted_by="billing",
            rpc_payload={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "echo", "arguments": bad},
            },
        )
    db.update_action_status("act_bad_done", "REJECTED", "no", resolved_by="rita")
    db.record_execution("act_bad_done", "FAILED", {"error": "x \ud800", "n": float("nan")})
    db.insert_action(
        action_id="act_fine",
        rpc_id="4",
        tool_name="delete_record",
        category="DESTRUCTIVE",
        risk_level="HIGH",
        reason="please review me",
        args={"id": 9},
        submitted_by="billing",
    )
    db.insert_audit_log("action.auto_approved", actor="billing", detail={"arguments": bad, "tool_name": "x\ud800"})


async def test_the_reviewer_api_survives_a_bad_row_already_stored(client):
    _store_bad_rows()

    pending = await client.get("/api/pending", headers=VIEWER)
    assert pending.status_code == 200, pending.text
    by_id = {row["id"]: row for row in pending.json()}
    assert by_id["act_fine"]["raw_arguments"] == {"id": 9}  # the innocent row is still listed
    shown = by_id["act_bad_pending"]
    assert shown["raw_arguments"] == {
        "message": "half \ufffd pair",
        "n": "NaN",
        "big": ["Infinity", "-Infinity"],
        "\ufffd": 1,
    }

    history = await client.get("/api/history", headers=VIEWER)
    assert history.status_code == 200, history.text
    assert history.json()[0]["id"] == "act_bad_done"

    for path in ("/api/audit", "/api/audit?event_type=action.auto_approved", "/api/agent-identity", "/metrics"):
        r = await client.get(path, headers=VIEWER)
        assert r.status_code == 200, (path, r.text)
    audit = (await client.get("/api/audit?event_type=action.auto_approved", headers=VIEWER)).json()
    assert audit[0]["detail"]["tool_name"] == "x\ufffd" and audit[0]["detail"]["arguments"]["n"] == "NaN"

    for fmt in ("csv", "jsonl"):
        export = await client.get(f"/api/audit/export?format={fmt}", headers=ADMIN)
        assert export.status_code == 200, export.text
        assert "action.auto_approved" in export.text
    # Showing a row cleaned up changes nothing that is stored or hashed.
    assert (await client.get("/api/audit/verify", headers=ADMIN)).json()["ok"] is True
    assert "\\ud800" in db.get_action("act_bad_pending")["raw_arguments"]


@pytest.mark.parametrize("opener", ["[", "{"])
async def test_the_reviewer_api_survives_a_deeply_nested_row_already_stored(client, opener):
    # A row an older version accepted: valid JSON, nested deeper than a response can be built from.
    deep = json.loads(_nested(opener, 3000))
    for action_id in ("act_deep_pending", "act_deep_done"):
        db.insert_action(
            action_id=action_id,
            rpc_id="3",
            tool_name="delete_record",
            category="DESTRUCTIVE",
            risk_level="HIGH",
            reason="because",
            args={"x": deep},
            submitted_by="billing",
        )
    db.update_action_status("act_deep_done", "REJECTED", "no", resolved_by="rita")
    db.insert_action(
        action_id="act_fine",
        rpc_id="4",
        tool_name="delete_record",
        category="DESTRUCTIVE",
        risk_level="HIGH",
        reason="please review me",
        args={"id": 9},
        submitted_by="billing",
    )
    db.insert_audit_log("action.auto_approved", actor="billing", detail={"arguments": {"x": deep}})

    pending = await client.get("/api/pending", headers=VIEWER)
    assert pending.status_code == 200, pending.text
    by_id = {row["id"]: row for row in pending.json()}
    assert by_id["act_fine"]["raw_arguments"] == {"id": 9}  # the innocent row is still listed
    assert "[nested too deeply to show]" in json.dumps(by_id["act_deep_pending"]["raw_arguments"])
    for path in ("/api/history", "/api/audit", "/api/audit?limit=1000"):
        r = await client.get(path, headers=VIEWER)
        assert r.status_code == 200, (path, r.text[:200])
    for fmt in ("csv", "jsonl"):
        assert (await client.get(f"/api/audit/export?format={fmt}", headers=ADMIN)).status_code == 200
    assert (await client.get("/api/audit/verify", headers=ADMIN)).json()["ok"] is True


def test_clean_shows_everything_a_request_within_the_limit_can_hold():
    deepest = json.loads(_nested("[", safe_json.MAX_DEPTH))
    row = [{"detail": {"arguments": {"x": deepest}}}]
    assert safe_json.clean(row) == row
    assert not safe_json.too_deep(deepest) and safe_json.too_deep([deepest])
    assert not safe_json.too_deep({"a": [1, "x", None, {"b": 2.5}]})


async def test_a_bad_row_is_still_not_readable_without_a_reviewer_key(client):
    _store_bad_rows()
    for path in REVIEWER_PATHS:
        assert (await client.get(path)).status_code == 401
        assert (await client.get(path, headers={"X-Api-Key": "billing-secret"})).status_code == 403
    assert (await client.get("/api/audit/export", headers=VIEWER)).status_code == 403


def test_clean_leaves_good_data_alone():
    good = {"a": "ok \U0001f600", "b": [1, 2.5, None, True], "c": {"d": -0.0}}
    assert safe_json.clean(good) == good
    assert safe_json.encodable(good)
    assert not safe_json.encodable({"a": "\ud800"}) and not safe_json.encodable([float("nan")])


# --- the forwarder, the live event stream and notifications ---


async def test_the_forwarder_does_not_blame_the_upstream_for_a_request_it_never_sent(client):
    # Reached only by a request stored before the door check existed.
    for arguments in ({"a": float("inf")}, {"a": float("nan")}, {"a": "\ud800"}):
        payload = {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "get_sum", "arguments": arguments},
        }
        result = await forwarder_module.forward_full(payload, {})
        assert result.body["error"]["code"] == -32600, result.body
        assert "Nothing was forwarded" in result.body["error"]["message"]
    assert client.sent == []


@pytest.mark.parametrize(
    "reply",
    [
        rb'{"jsonrpc":"2.0","id":7,"result":{"text":"\ud800"}}',
        b"<html>nope</html>",
        b'{"jsonrpc":"2.0","id":7,"result":{"v":%s}}' % _nested("[", 3000).encode(),
        b'{"jsonrpc":"2.0","id":7,"result":{"v":%s}}' % _nested("[", 200_000).encode(),
    ],
    ids=["half a surrogate pair", "not JSON", "nested 3000 deep", "too deep to parse"],
)
async def test_an_upstream_reply_that_cannot_be_passed_on_is_an_invalid_response(client, reply):
    forwarder_module._test_transport = httpx.MockTransport(
        lambda request: httpx.Response(200, content=reply, headers={"content-type": "application/json"})
    )
    r = await client.post("/mcp", content=_call("get_user", "{}"), headers=AGENT)
    assert r.status_code == 200 and r.json()["error"]["code"] == -32004
    for path in REVIEWER_PATHS:
        assert (await client.get(path, headers=VIEWER)).status_code == 200, path


async def test_the_event_stream_and_notifications_cope_with_bad_text(monkeypatch):
    stream = events.subscribe()
    waiting = asyncio.ensure_future(anext(stream))
    await asyncio.sleep(0)
    events.broadcast("action_added", {"action_id": "act_1", "tool_name": "echo_\ud800", "n": float("nan")})
    chunk = await asyncio.wait_for(waiting, 2)
    chunk.encode("utf-8")  # what the response does with it
    event = json.loads(chunk.removeprefix("data: "), parse_constant=pytest.fail)  # strict, as a browser is
    assert event["tool_name"] == "echo_\ufffd" and event["n"] == "NaN"
    await stream.aclose()

    posted = []
    monkeypatch.setattr(
        notifications, "_test_transport", httpx.MockTransport(lambda req: posted.append(req) or httpx.Response(200))
    )
    for name in ("SLACK_WEBHOOK_URL", "NOTIFICATION_WEBHOOK_URL"):
        monkeypatch.setenv(name, "http://hooks.test/x")
    monkeypatch.setenv("PAGERDUTY_ROUTING_KEY", "rk")
    # Must not raise, whatever the text is.
    await notifications.notify_action_added(
        action_id="act_1", tool_name="echo_\ud800", risk_level="HIGH", category="UNKNOWN", reason="why \udfff"
    )
    await notifications.notify_action_resolved(
        action_id="act_1", tool_name="echo_\ud800", status="TIMEOUT", resolved_by="system"
    )


async def test_a_reviewers_reason_that_cannot_be_stored_is_refused_and_the_call_stays_held(client):
    held = asyncio.create_task(client.post("/mcp", content=_call("delete_record", '{"id":9}'), headers=AGENT))
    await wait_until_held()
    [row] = (await client.get("/api/pending", headers=VIEWER)).json()
    admin = {"Authorization": "Bearer ops-secret", "Content-Type": "application/json"}
    body = '{"action_id":"' + row["id"] + '","decision":"REJECTED","rejection_reason":"no \\ud800"}'
    r = await client.post("/api/resolve", content=body.encode(), headers=admin)
    assert r.status_code == 422
    r = await client.post("/api/resolve", content=b'{"action_id":"\\ud800","decision":"APPROVED"}', headers=admin)
    assert r.status_code == 422
    # Nothing was decided, and every reviewer list still answers.
    assert [p["id"] for p in (await client.get("/api/pending", headers=VIEWER)).json()] == [row["id"]]
    assert (await client.get("/api/audit", headers=VIEWER)).status_code == 200
    held.cancel()
    with pytest.raises(asyncio.CancelledError):
        await held
