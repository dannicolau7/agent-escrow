"""ESCROW_REJECTION_STYLE: how a held call that will not run is reported to the agent."""

from __future__ import annotations

import asyncio

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

import proxy.forwarder as forwarder_module
from conftest import wait_until_held
from proxy import db, settings
from proxy.main import app
from proxy.proxy_engine import EXECUTION_WAITERS, process_mcp_call


@pytest_asyncio.fixture
async def client(tmp_path):
    db.DB_PATH = tmp_path / "style.db"
    db._conn = None
    EXECUTION_WAITERS.clear()
    db.init_db()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    EXECUTION_WAITERS.clear()
    db._conn = None


def _call(tool: str, args: dict | None = None) -> dict:
    return {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": tool, "arguments": args or {}}}


async def _held_then(client, decision: str, reason: str | None = None) -> tuple[dict, str]:
    task = asyncio.create_task(client.post("/mcp", json=_call("delete_record", {"id": 9})))
    await wait_until_held()
    action_id = (await client.get("/api/pending")).json()[0]["id"]
    r = await client.post(
        "/api/resolve", json={"action_id": action_id, "decision": decision, "rejection_reason": reason}
    )
    assert r.status_code == 200
    return (await task).json(), action_id


async def test_by_default_a_rejection_is_still_a_json_rpc_error(client, monkeypatch):
    monkeypatch.delenv("ESCROW_REJECTION_STYLE", raising=False)
    reply, _ = await _held_then(client, "REJECTED", "not today")
    assert "result" not in reply
    assert reply["error"]["code"] == -32000 and "not today" in reply["error"]["message"]


async def test_as_a_tool_result_the_agent_can_read_the_reason(client, monkeypatch):
    monkeypatch.setenv("ESCROW_REJECTION_STYLE", "tool_result")
    reply, action_id = await _held_then(client, "REJECTED", "not today")
    assert "error" not in reply and reply["id"] == 5
    result = reply["result"]
    assert result["isError"] is True  # never mistakable for the tool's own output
    assert result["content"] == [{"type": "text", "text": "REJECTED by reviewer: not today. The action did not run."}]
    assert result["structuredContent"] == {"status": "REJECTED", "action_id": action_id, "reason": "not today"}


async def test_a_rejected_call_never_reaches_the_upstream_in_either_style(client, monkeypatch):
    sent = []

    async def spy(*args, **kwargs):
        sent.append(args)
        raise AssertionError("a rejected call was forwarded")

    monkeypatch.setattr(forwarder_module, "forward_full", spy)
    monkeypatch.setattr("proxy.proxy_engine.forward_full", spy)
    for style in ("error", "tool_result"):
        monkeypatch.setenv("ESCROW_REJECTION_STYLE", style)
        _, action_id = await _held_then(client, "REJECTED", "no")
        row = db.get_action(action_id)
        assert row["status"] == "REJECTED" and not row.get("execution_status")
    assert sent == []


async def test_the_style_does_not_change_an_approved_call(client, monkeypatch):
    monkeypatch.setenv("ESCROW_REJECTION_STYLE", "tool_result")
    reply, _ = await _held_then(client, "APPROVED")
    assert "error" not in reply and reply["result"].get("isError") is not True


async def test_a_rejection_without_a_reason_says_so(client, monkeypatch):
    monkeypatch.setenv("ESCROW_REJECTION_STYLE", "tool_result")
    reply, _ = await _held_then(client, "REJECTED")
    assert reply["result"]["structuredContent"]["reason"] == "No reason provided."
    assert reply["result"]["isError"] is True


async def test_a_timeout_follows_the_style(client, monkeypatch):
    monkeypatch.delenv("ESCROW_REJECTION_STYLE", raising=False)
    reply = await process_mcp_call(_call("delete_record"), timeout=0.1)
    assert "Timeout" in reply["error"]["message"]

    monkeypatch.setenv("ESCROW_REJECTION_STYLE", "tool_result")
    reply = await process_mcp_call(_call("delete_record"), timeout=0.1)
    result = reply["result"]
    assert result["isError"] is True
    assert "NOT APPROVED IN TIME" in result["content"][0]["text"] and "did not run" in result["content"][0]["text"]
    assert result["structuredContent"]["status"] == "REJECTED"
    assert db.get_action(result["structuredContent"]["action_id"])["status"] == "REJECTED"
    assert not EXECUTION_WAITERS


def test_an_unknown_style_refuses_to_start(monkeypatch):
    monkeypatch.setenv("ESCROW_REJECTION_STYLE", "silent")
    with pytest.raises(settings.ConfigError, match="ESCROW_REJECTION_STYLE"):
        settings.validate_startup()
    # And if it were ever read anyway, it falls back to the old behaviour, never to success.
    assert settings.rejection_style() == "error"


@pytest.mark.parametrize("value, expected", [("", "error"), ("ERROR", "error"), (" Tool_Result ", "tool_result")])
def test_reading_the_style(monkeypatch, value, expected):
    monkeypatch.setenv("ESCROW_REJECTION_STYLE", value)
    assert settings.rejection_style() == expected
