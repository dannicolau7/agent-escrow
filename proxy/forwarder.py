"""Forward JSON-RPC messages to the upstream MCP server (Streamable HTTP).

- Sends `Accept: application/json, text/event-stream` as the MCP spec requires
  and understands both plain JSON and SSE-framed responses.
- Passes the MCP session headers (`Mcp-Session-Id`, `Mcp-Protocol-Version`)
  through in both directions so sessions created by `initialize` keep working.
- Never forwards the caller's own credentials (their escrow key).  Upstream
  auth comes from MCP_UPSTREAM_TOKEN instead.
- MCP 2026-07-28's mirrored headers (`Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`)
  are minted from the body being sent, never copied from the agent's request.
- Without MCP_UPSTREAM_URL it returns a mock result, but only in dev mode.
- An upstream HTTP error keeps the upstream's JSON-RPC error (code and message
  only).  Any other error body is dropped: upstream text is untrusted.
- A timeout after the request was sent is an unknown outcome, not a failure:
  the tool may have run.
- `end_session` forwards a client's DELETE so the upstream can free the session.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any

import httpx

from . import mirrored_headers, safe_json, settings

# Injected by tests to avoid real network I/O.
_test_transport: Any = None

# Request headers copied from the agent to the upstream (lower-case).  MCP
# 2026-07-28's mirrored headers (`mcp-method`, `mcp-name`, `mcp-param-*`) are
# deliberately absent: they are minted from the body being sent instead
# (`mirrored_headers.for_upstream`), never copied from the agent's request.
_PASSTHROUGH_REQUEST_HEADERS = ("mcp-session-id", "mcp-protocol-version", "last-event-id")
# Response headers copied from the upstream back to the agent.
_PASSTHROUGH_RESPONSE_HEADERS = ("mcp-session-id",)


# Limits on what is kept from an upstream error body.
_MAX_ERROR_BODY_BYTES = 65536
_MAX_ERROR_MESSAGE_CHARS = 500

# HTTP status the MCP spec gives a meaning the client must see: 404 on a request
# that carried a session id means "this session is gone, initialize again".
SESSION_GONE_STATUS = 404


@dataclass
class ForwardResult:
    body: dict | None  # None for 202/notification acks
    status_code: int = 200  # the status to answer the client with
    headers: dict[str, str] = field(default_factory=dict)
    # True when the request was sent but no answer came back in time, so
    # nobody knows whether the upstream acted on it.
    outcome_unknown: bool = False

    @property
    def ok(self) -> bool:
        return self.body is not None and "error" not in self.body


def _error(rpc_id: Any, code: int, message: str) -> ForwardResult:
    return ForwardResult({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}})


def _upstream_timeout() -> float:
    try:
        return float(os.environ.get("MCP_UPSTREAM_TIMEOUT", "30"))
    except ValueError:
        return 30.0


def _clean_text(text: str) -> str:
    """Upstream text is untrusted: keep printable characters only, and not too many."""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text)
    if len(cleaned) > _MAX_ERROR_MESSAGE_CHARS:
        cleaned = cleaned[:_MAX_ERROR_MESSAGE_CHARS] + "…"
    return cleaned


def _upstream_rpc_error(resp: httpx.Response, rpc_id: Any) -> dict | None:
    """The JSON-RPC error in an upstream HTTP error response, or None.

    Only the error's code and message are kept, and the id is ours.  A body
    that is not a JSON-RPC error (an HTML error page, a stack trace, a
    "result") is never passed on.
    """
    if not resp.content or len(resp.content) > _MAX_ERROR_BODY_BYTES:
        return None
    try:
        if "text/event-stream" in resp.headers.get("content-type", ""):
            body = _parse_sse(resp.text, rpc_id)
        else:
            body = resp.json()
    except ValueError:
        return None
    if not isinstance(body, dict) or "result" in body:
        return None
    error = body.get("error")
    if not isinstance(error, dict):
        return None
    code, message = error.get("code"), error.get("message")
    if not isinstance(code, int) or isinstance(code, bool) or not isinstance(message, str) or not message.strip():
        return None
    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": _clean_text(message)}}


def _http_error(resp: httpx.Response, rpc_id: Any, had_session: bool) -> ForwardResult:
    """Turn an upstream HTTP error into the answer for the client."""
    body = _upstream_rpc_error(resp, rpc_id)
    if body is None:
        body = _error(rpc_id, -32002, f"Upstream HTTP error: {resp.status_code}").body
    # Every other upstream error status stays a JSON-RPC error in an HTTP 200 answer.
    gone = resp.status_code == SESSION_GONE_STATUS and had_session
    return ForwardResult(body, status_code=SESSION_GONE_STATUS if gone else 200)


def _parse_sse(text: str, rpc_id: Any) -> dict | None:
    """Return the JSON-RPC response for `rpc_id` from an SSE body.

    The stream may carry server→client requests/notifications before the
    response; we pick the message whose id matches (or the last response).
    """
    messages: list[dict] = []
    data_lines: list[str] = []
    for line in [*text.splitlines(), ""]:
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
        elif line == "" and data_lines:
            try:
                msg = json.loads("\n".join(data_lines))
                if isinstance(msg, dict):
                    messages.append(msg)
            except (json.JSONDecodeError, RecursionError):  # RecursionError: nested absurdly deep
                pass
            data_lines = []
    responses = [m for m in messages if "result" in m or "error" in m]
    for m in responses:
        if m.get("id") == rpc_id:
            return m
    return responses[-1] if responses else None


async def forward_full(payload: dict, headers: dict | None = None) -> ForwardResult:
    upstream_url = os.environ.get("MCP_UPSTREAM_URL")
    rpc_id = payload.get("id")
    is_notification = "id" not in payload

    if not upstream_url:
        if not settings.is_dev():
            return _error(rpc_id, -32003, "No upstream MCP server configured (MCP_UPSTREAM_URL).")
        if is_notification:
            return ForwardResult(None, status_code=202)
        params = payload.get("params") or {}
        tool_name = params.get("name", "unknown") if isinstance(params, dict) else "unknown"
        return ForwardResult(
            {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {"content": [{"type": "text", "text": f"[mock upstream] executed {tool_name}"}]},
            }
        )

    lower = {k.lower(): v for k, v in (headers or {}).items()}
    out_headers: dict = {
        "accept": "application/json, text/event-stream",
        "content-type": "application/json",
    }
    for key in _PASSTHROUGH_REQUEST_HEADERS:
        if key in lower:
            out_headers[key] = lower[key]
    # Mirrored headers that match the body we are about to send, so the upstream
    # cannot see a header/body disagreement of our making.
    out_headers.update(mirrored_headers.for_upstream(payload, lower.items()))
    token = os.environ.get("MCP_UPSTREAM_TOKEN")
    if token:
        out_headers["authorization"] = f"Bearer {token}"

    client_kwargs: dict = {}
    if _test_transport is not None:
        client_kwargs["transport"] = _test_transport

    timeout = _upstream_timeout()

    # Encode the request here, outside the block below, so that a request we cannot encode is
    # never reported as a bad reply from the upstream. /mcp refuses such bodies at the door;
    # this is for a request stored before that check existed.
    try:
        content = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except ValueError:
        return _error(
            rpc_id, -32600, "The request holds text or a number that cannot be sent on. Nothing was forwarded."
        )

    try:
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.post(upstream_url, content=content, headers=out_headers, timeout=timeout)
            if resp.status_code >= 400:
                return _http_error(resp, rpc_id, had_session="mcp-session-id" in out_headers)
            resp.raise_for_status()
            back = {k: resp.headers[k] for k in _PASSTHROUGH_RESPONSE_HEADERS if k in resp.headers}

            if resp.status_code == 202 or not resp.content:
                return ForwardResult(None, status_code=202, headers=back)

            ctype = resp.headers.get("content-type", "")
            if "text/event-stream" in ctype:
                body = _parse_sse(resp.text, rpc_id)
            else:
                body = resp.json()
            # A reply we could not pass on or store (half a surrogate pair, NaN, nesting deep
            # enough to exhaust the stack) is invalid too.
            if not isinstance(body, dict) or safe_json.too_deep(body) or not safe_json.encodable(body):
                return _error(rpc_id, -32004, "Upstream MCP server returned an invalid response.")
            return ForwardResult(body, headers=back)
    except (httpx.ConnectTimeout, httpx.PoolTimeout):
        # Nothing was sent, so nothing ran.
        return _error(rpc_id, -32001, "Upstream MCP server timed out before the request was sent.")
    except httpx.TimeoutException:
        # The request went out and no answer came back in time.  The upstream
        # may still have acted on it, so this is not reported as a failure.
        result = _error(
            rpc_id,
            -32001,
            f"Upstream MCP server timed out: the request was sent but no answer came within {timeout:g} seconds. "
            "Outcome unknown: the call may have run. Do not retry blindly; check first.",
        )
        result.outcome_unknown = True
        return result
    except httpx.HTTPStatusError as exc:
        return _error(rpc_id, -32002, f"Upstream HTTP error: {exc.response.status_code}")
    except httpx.RequestError as exc:
        return _error(rpc_id, -32003, f"Could not reach upstream MCP server: {exc}")
    except (ValueError, RecursionError):
        return _error(rpc_id, -32004, "Upstream MCP server returned an invalid response.")


@dataclass
class EndSessionResult:
    status_code: int  # the status to answer the client with
    upstream_status: int | None  # what the upstream said, None if it never answered
    detail: str


async def end_session(headers: dict | None) -> EndSessionResult:
    """Forward a client's DELETE (end of session) to the upstream.

    Only the session headers and MCP_UPSTREAM_TOKEN are sent, never the
    caller's own credentials.  Nothing from the upstream's answer is passed
    on except its status: 2xx, 404 (no such session) and 405 (the upstream
    does not let clients end sessions) keep their meaning; anything else is
    a 502.
    """
    upstream_url = os.environ.get("MCP_UPSTREAM_URL")
    if not upstream_url:
        if settings.is_dev():
            return EndSessionResult(200, None, "No upstream configured (dev mode); nothing to end.")
        return EndSessionResult(502, None, "No upstream MCP server configured (MCP_UPSTREAM_URL).")

    lower = {k.lower(): v for k, v in (headers or {}).items()}
    out_headers = {k: lower[k] for k in ("mcp-session-id", "mcp-protocol-version") if k in lower}
    token = os.environ.get("MCP_UPSTREAM_TOKEN")
    if token:
        out_headers["authorization"] = f"Bearer {token}"

    client_kwargs: dict = {}
    if _test_transport is not None:
        client_kwargs["transport"] = _test_transport

    try:
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.delete(upstream_url, headers=out_headers, timeout=_upstream_timeout())
    except httpx.TimeoutException:
        return EndSessionResult(504, None, "Upstream MCP server timed out; the session may or may not have ended.")
    except httpx.RequestError:
        return EndSessionResult(502, None, "Could not reach upstream MCP server.")

    status = resp.status_code
    if 200 <= status < 300:
        return EndSessionResult(status if status in (200, 202, 204) else 200, status, "Session ended.")
    if status == 404:
        return EndSessionResult(404, status, "Session not found upstream.")
    if status == 405:
        return EndSessionResult(405, status, "The upstream MCP server does not let clients end sessions.")
    return EndSessionResult(502, status, f"Upstream HTTP error: {status}")


async def forward(payload: dict, headers: dict | None = None) -> dict:
    """Body-only wrapper kept for existing callers and tests."""
    result = await forward_full(payload, headers)
    return result.body if result.body is not None else {"jsonrpc": "2.0", "id": payload.get("id"), "result": {}}
