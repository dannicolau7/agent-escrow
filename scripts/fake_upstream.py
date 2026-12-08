"""A small fake MCP server (Streamable HTTP) for local development and tests.

Run:  python scripts/fake_upstream.py            # http://127.0.0.1:4101/mcp
It answers initialize / tools/list / tools/call over SSE, issues a session id,
and echoes what it received so you can see exactly what the proxy forwarded.
Set FAKE_UPSTREAM_FAIL=1 to make every tools/call return isError.
DELETE /mcp ends a session; later requests with that session id get 404.
Set FAKE_UPSTREAM_DELAY=2 to make every tools/call take that many seconds.
"""

from __future__ import annotations

import asyncio
import json
import os
import uuid

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import Response

TOOLS = [
    {"name": "get_user", "description": "Read a user", "inputSchema": {"type": "object"}},
    {"name": "list_orders", "description": "List orders", "inputSchema": {"type": "object"}},
    {"name": "delete_user", "description": "Delete a user", "inputSchema": {"type": "object"}},
    {"name": "transfer_funds", "description": "Move money", "inputSchema": {"type": "object"}},
    {"name": "send_email", "description": "Send an email", "inputSchema": {"type": "object"}},
    # Two tools with a strict output schema (required fields, nothing extra allowed), like the
    # ones MCP server frameworks generate.  Clients check structuredContent against it.
    {
        "name": "refund_payment",
        "description": "Refund a payment",
        "inputSchema": {"type": "object"},
        "outputSchema": {
            "type": "object",
            "properties": {"refund_id": {"type": "string"}, "amount": {"type": "number"}},
            "required": ["refund_id", "amount"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_invoice",
        "description": "Read an invoice",
        "inputSchema": {"type": "object"},
        "outputSchema": {
            "type": "object",
            "properties": {"invoice_id": {"type": "string"}, "total": {"type": "number"}},
            "required": ["invoice_id", "total"],
            "additionalProperties": False,
        },
    },
]


def _structured(name: str, args: dict) -> dict | None:
    """structuredContent for the tools that declare an outputSchema."""
    if name == "refund_payment":
        return {"refund_id": "rf_1", "amount": args.get("amount", 0)}
    if name == "get_invoice":
        return {"invoice_id": str(args.get("id", "inv_1")), "total": 12.5}
    return None


app = FastAPI(title="fake MCP upstream")
# Last request seen, for tests: GET /_last
_last: dict = {}
# Sessions a client ended with DELETE, and tool calls that ran to the end: GET /_state
_ended: set[str] = set()
_completed: list[str] = []
# Every method received, in order, for tests: GET /_methods
_methods: list = []


def _sse(message: dict, session_id: str) -> Response:
    body = f"event: message\ndata: {json.dumps(message)}\n\n"
    return Response(body, media_type="text/event-stream", headers={"mcp-session-id": session_id})


@app.get("/_last")
async def last():
    return _last


@app.get("/_methods")
async def methods():
    return _methods


@app.get("/_state")
async def state():
    return {"ended": sorted(_ended), "completed": _completed}


@app.delete("/mcp")
async def end_session(request: Request):
    """End a session, as a stateful MCP server does."""
    session_id = request.headers.get("mcp-session-id")
    _last.clear()
    _last.update(
        http_method="DELETE",
        authorization=request.headers.get("authorization"),
        x_api_key=request.headers.get("x-api-key"),
        mcp_session_id=session_id,
    )
    if not session_id:
        return Response(status_code=400)
    if session_id in _ended:
        return Response(status_code=404)
    _ended.add(session_id)
    return Response(status_code=200)


@app.post("/mcp")
async def mcp(request: Request):
    payload = await request.json()
    if request.headers.get("mcp-session-id") in _ended:
        # What a real server answers for a session that is gone.
        gone = {"jsonrpc": "2.0", "error": {"code": -32001, "message": "Session not found"}, "id": None}
        return Response(json.dumps(gone), status_code=404, media_type="application/json")
    session_id = request.headers.get("mcp-session-id") or f"sess-{uuid.uuid4().hex[:8]}"
    _methods.append(payload.get("method"))
    _last.clear()
    _last.update(
        payload=payload,
        authorization=request.headers.get("authorization"),
        x_api_key=request.headers.get("x-api-key"),
        mcp_session_id=request.headers.get("mcp-session-id"),
        accept=request.headers.get("accept"),
    )

    if "id" not in payload:  # notification
        return Response(status_code=202)

    method = payload.get("method")
    rpc_id = payload["id"]
    if method == "initialize":
        result = {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake-upstream", "version": "1.0"},
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        name = payload.get("params", {}).get("name")
        args = payload.get("params", {}).get("arguments", {})
        failed = os.environ.get("FAKE_UPSTREAM_FAIL") == "1"
        await asyncio.sleep(float(os.environ.get("FAKE_UPSTREAM_DELAY", "0")))
        # A slow tool, for timeout tests: {"sleep_seconds": 2}
        delay = args.get("sleep_seconds") if isinstance(args, dict) else None
        if isinstance(delay, int | float) and not isinstance(delay, bool):
            await asyncio.sleep(min(delay, 10))
        _completed.append(str(name))
        result = {
            "content": [
                {
                    "type": "text",
                    "text": f"fake upstream {'FAILED' if failed else 'ran'} {name} with {json.dumps(args)}",
                }
            ],
            "isError": failed,
        }
        structured = _structured(name, args)
        if structured is not None and not failed:
            result["structuredContent"] = structured
    elif method == "ping":
        result = {}
    else:
        return _sse(
            {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"unknown method {method}"}},
            session_id,
        )
    return _sse({"jsonrpc": "2.0", "id": rpc_id, "result": result}, session_id)


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("FAKE_UPSTREAM_PORT", "4101")), log_level="warning")
