"""The official MCP client checks a tool's structuredContent against the outputSchema that
tools/list advertised, and raises when it does not fit.  These tests run that real client
against a real proxy and an upstream whose tools declare a strict schema (required fields,
additionalProperties: false).

Before the fix, in async mode the "held for review" answer made the client raise for such a
tool: the agent never saw the action_id, yet the action stayed pending and approvable.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

import httpx2
import pytest
from mcp import ClientSession, MCPError
from mcp.client.streamable_http import streamable_http_client

from test_e2e import Stack

pytestmark = pytest.mark.e2e

KEYS = "bot:agent:k-agent|other:agent:k-other|alice:approver:k-approver|ops:admin:k-admin|graf:viewer:k-viewer"
META = "agentescrow/action"


@pytest.fixture
def stack(tmp_path, request):
    s = Stack(tmp_path)
    s.start_upstream()
    s.start_proxy(ESCROW_KEYS=KEYS, **request.param)
    yield s
    s.stop()


@asynccontextmanager
async def _session(stack: Stack, key: str = "k-agent"):
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}) as http,
        streamable_http_client(f"{stack.url}/mcp", http_client=http) as streams,
        ClientSession(streams[0], streams[1]) as session,
    ):
        await session.initialize()
        yield session


async def _resolve(stack: Stack, action_id: str, decision: str, reason: str | None = None) -> None:
    r = await asyncio.to_thread(
        stack.api,
        "POST",
        "/api/resolve",
        "k-approver",
        json={"action_id": action_id, "decision": decision, "rejection_reason": reason},
    )
    assert r.status_code == 200, r.text


async def _poll(session: ClientSession, action_id: str):
    """Ask escrow_get_result until the action is no longer pending or running."""
    for _ in range(100):
        out = await session.call_tool("escrow_get_result", {"action_id": action_id})
        state = (out.meta or {})[META]
        if state["status"] != "PENDING" and state.get("execution") != "RUNNING":
            return out
        await asyncio.sleep(0.05)
    raise AssertionError("the action never finished")


@pytest.mark.parametrize("stack", [{"ESCROW_HOLD_MODE": "async"}], indirect=True)
async def test_async_held_answer_is_accepted_for_a_tool_with_a_strict_output_schema(stack):
    # The upstream really does declare the strict schema.
    upstream = {t["name"]: t for t in _upstream_tools(stack)}
    assert upstream["refund_payment"]["outputSchema"]["additionalProperties"] is False

    async with _session(stack) as session:
        tools = {t.name: t for t in (await session.list_tools()).tools}
        assert "escrow_get_result" in tools
        # Async mode advertises no output schema, because the first answer is the notice.
        assert all(t.output_schema is None for t in tools.values())

        held = await session.call_tool("refund_payment", {"amount": 40})  # raised RuntimeError before
        assert held.is_error is False
        assert "HELD FOR HUMAN REVIEW" in held.content[0].text and "has NOT run yet" in held.content[0].text
        action_id = held.meta[META]["action_id"]
        assert held.meta[META] == {"status": "PENDING", "action_id": action_id, "tool_name": "refund_payment"}
        assert held.structured_content == held.meta[META]
        assert action_id in held.content[0].text
        assert [a["id"] for a in stack.wait_pending()] == [action_id]

        pending = await session.call_tool("escrow_get_result", {"action_id": action_id})
        assert pending.is_error is False and pending.meta[META]["status"] == "PENDING"

        await _resolve(stack, action_id, "APPROVED")
        done = await _poll(session, action_id)
        assert done.is_error is False
        assert "fake upstream ran refund_payment" in done.content[0].text
        # The tool's own output, untouched: it still fits the upstream's strict schema.
        assert done.structured_content == {"refund_id": "rf_1", "amount": 40}
        assert done.meta[META] == {
            "status": "APPROVED",
            "action_id": action_id,
            "execution": "SUCCEEDED",
            "approved_by": "alice",
        }

        # A call that is not held still returns the upstream's structured output.
        safe = await session.call_tool("get_invoice", {"id": "inv_9"})
        assert safe.is_error is False
        assert safe.structured_content == {"invoice_id": "inv_9", "total": 12.5}


@pytest.mark.parametrize("stack", [{"ESCROW_HOLD_MODE": "async"}], indirect=True)
async def test_async_rejection_and_another_agents_action_through_the_real_client(stack):
    async with _session(stack) as session:
        held = await session.call_tool("refund_payment", {"amount": 9000})
        action_id = held.meta[META]["action_id"]

        # Another agent cannot read it: to them the id does not exist.
        async with _session(stack, "k-other") as other:
            with pytest.raises(MCPError, match="Unknown action_id"):
                await other.call_tool("escrow_get_result", {"action_id": action_id})

        await _resolve(stack, action_id, "REJECTED", "too much")
        out = await _poll(session, action_id)
        assert out.is_error is True
        assert "REJECTED by reviewer: too much" in out.content[0].text
        assert out.meta[META] == {"status": "REJECTED", "action_id": action_id, "reason": "too much"}

    # Nothing reached the upstream tool.
    history = stack.api("GET", "/api/history?limit=10", "k-viewer").json()
    assert [(a["tool_name"], a["status"], a["execution_status"]) for a in history] == [
        ("refund_payment", "REJECTED", None)
    ]


@pytest.mark.parametrize("stack", [{}, {"ESCROW_REJECTION_STYLE": "tool_result"}], indirect=True)
async def test_wait_mode_keeps_the_schema_and_the_result_fits_it(stack):
    async with _session(stack) as session:
        tools = {t.name: t for t in (await session.list_tools()).tools}
        assert "escrow_get_result" not in tools
        assert tools["refund_payment"].output_schema["required"] == ["refund_id", "amount"]

        async def decide(decision: str, reason: str | None = None):
            rows = await asyncio.to_thread(stack.wait_pending)
            await _resolve(stack, rows[0]["id"], decision, reason)

        # Approved: the client checks the result against the strict schema and accepts it.
        reviewer = asyncio.create_task(decide("APPROVED"))
        done = await session.call_tool("refund_payment", {"amount": 40})
        await reviewer
        assert done.is_error is False
        assert done.structured_content == {"refund_id": "rf_1", "amount": 40}

        # Rejected: an error, in either style; never something that passes for the tool's output.
        reviewer = asyncio.create_task(decide("REJECTED", "not today"))
        try:
            refused = await session.call_tool("refund_payment", {"amount": 41})
        except MCPError as exc:
            assert "not today" in str(exc)
        else:
            assert refused.is_error is True and "not today" in refused.content[0].text
        await reviewer


def _upstream_tools(stack: Stack) -> list[dict]:
    import json

    import httpx

    r = httpx.post(
        f"{stack.upstream_url}/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        timeout=10.0,
    )
    data = next(line[5:] for line in r.text.splitlines() if line.startswith("data:"))
    return json.loads(data)["result"]["tools"]
