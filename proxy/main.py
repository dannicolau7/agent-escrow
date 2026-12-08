from __future__ import annotations

import asyncio
import contextlib
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import agent_identity, db, logs, mirrored_headers, safe_json, settings
from .auth import api_key_middleware, require_agent
from .config import classify_tool_call, load_policy, policy_source
from .events import broadcast
from .forwarder import end_session, forward_full
from .logs import log
from .notifications import notify_agent_signature, schedule
from .proxy_engine import (
    RESULT_TOOL,
    RESULT_TOOL_DEFINITION,
    expire_async_holds,
    get_result,
    interrupt_running,
    process_mcp_call,
    withdraw_cancelled,
)
from .routes_ui import router as ui_router

# MCP methods that are passed straight through without escrow.  These are the
# handshake, discovery and read-only methods of the MCP spec.  Anything else
# except "tools/call" (escrowed) and the notifications listed below is refused, so
# a new or made-up method can't be used to slip past the escrow.
PASSTHROUGH_METHODS = {
    "initialize",
    "ping",
    "tools/list",
    "resources/list",
    "resources/templates/list",
    "resources/read",
    "prompts/list",
    "prompts/get",
    "completion/complete",
}
# `server/discover` (MCP 2026-07-28's handshake-less discovery) is deliberately NOT
# here.  A modern client sends it, is refused, and falls back to the 2025
# `initialize` handshake, which this proxy supports end to end.  That fallback is
# safe and the only tested path: allowing `server/discover` would tell clients to
# use a protocol era whose sessions, hold modes and MRTR retries are unresolved
# (see ROADMAP.md, "Protocol 2026-07-28").  Don't add it without that work.
# Notifications a client may send, per the MCP spec. A bare "notifications/" prefix is not
# enough: an upstream could act on an invented method that happens to start with it.
PASSTHROUGH_NOTIFICATIONS = {
    "notifications/initialized",
    "notifications/cancelled",
    "notifications/progress",
    "notifications/roots/list_changed",
}
# Passthrough methods worth an audit entry (they return data to the agent).
_AUDITED_PASSTHROUGH = {"resources/read", "prompts/get"}


@asynccontextmanager
async def lifespan(app: FastAPI):
    logs.setup()
    settings.validate_startup()
    db.init_db()
    load_policy()
    stale = db.reject_stale_pending("Server restarted; action could not be held.")
    for action_id in stale:
        broadcast("action_resolved", {"action_id": action_id, "status": "REJECTED"})
    policy = policy_source()
    db.insert_audit_log(
        "server.started",
        detail={
            "stale_purged": len(stale),
            "mode": settings.mode(),
            "policy_path": policy.get("path"),
            "policy_sha256": policy.get("sha256"),
        },
    )
    log.info(
        "server.started",
        extra={
            "mode": settings.mode(),
            "stale_purged": len(stale),
            "hold_mode": settings.hold_mode(),
            "policy_path": policy.get("path"),
        },
    )
    sweeper = asyncio.create_task(_sweep_expired_holds())
    yield
    sweeper.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await sweeper
    # An approved call that is still running upstream gets its "interrupted" record now.
    await interrupt_running()


async def _sweep_expired_holds(interval: float = 15.0) -> None:
    """Async-mode actions have no waiting request to time them out."""
    while True:
        await asyncio.sleep(interval)
        try:
            expire_async_holds()
        except Exception:
            log.exception("sweeper.failed")


app = FastAPI(
    title="Agent Escrow Proxy",
    description="Intercepts mutating tool calls and holds them for human review.",
    version="1.1.0",
    lifespan=lifespan,
)

# Order matters: Starlette runs the LAST-added middleware first.  Auth is
# added first and CORS second so CORS wraps everything, answers preflight
# requests, and adds its headers to 401/403 responses too.
app.middleware("http")(api_key_middleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins(),
    allow_credentials=False,  # auth uses headers, never cookies
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "X-Api-Key", "Content-Type", "Mcp-Session-Id", "Mcp-Protocol-Version"],
    expose_headers=["Mcp-Session-Id"],
)
app.include_router(ui_router)

_WEB_OUT = Path(__file__).parent.parent / "web" / "out"
_WEB_DIR = _WEB_OUT if _WEB_OUT.exists() else Path(__file__).parent.parent / "web"
app.mount("/ui", StaticFiles(directory=str(_WEB_DIR), html=True), name="ui")


@app.get("/", include_in_schema=False)
async def root():
    return RedirectResponse(url="/ui/")


@app.get("/health", tags=["meta"])
async def health():
    return {"status": "ok"}


def _rpc_error(rpc_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}


async def _read_body(request: Request) -> bytes | None:
    """The raw request body, or None when it is over ESCROW_MAX_BODY_BYTES.

    Read in chunks and abandoned as soon as the limit is passed, so an oversized
    body is never parsed, classified, held, stored or audited — and never held in
    memory whole either.  `Content-Length`, when the client declares one, settles
    it before a byte is read.  A body within the limit is returned exactly as it
    arrived, so the signature check still sees the raw bytes (invariant 11).
    """
    limit = settings.max_body_bytes()
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        return None
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _refuse_too_large(request: Request) -> JSONResponse:
    """HTTP 413 for a body over the limit, audited, with no body content in it."""
    actor = getattr(request.state, "key_label", None)
    limit = settings.max_body_bytes()
    declared = request.headers.get("content-length", "")
    db.insert_audit_log(
        "rpc.too_large",
        actor=actor,
        ip_address=request.client.host if request.client else None,
        detail={"limit_bytes": limit, "content_length": declared or None, "http_method": request.method},
    )
    log.warning("rpc.too_large", extra={"actor": actor, "limit_bytes": limit, "content_length": declared or None})
    return JSONResponse(
        status_code=413,
        content=_rpc_error(None, -32600, f"Request body too large: the limit is {limit} bytes."),
    )


def _check_mirrored_headers(request: Request, payload: dict, rpc_id, actor: str | None) -> JSONResponse | None:
    """Refuse a request whose mirrored MCP headers disagree with its body.

    MCP 2026-07-28 makes a client copy `method`, the tool/resource name and
    annotated arguments into headers.  A disagreement means one component in the
    chain (a load balancer, a WAF) can be routing on something the upstream will
    not execute, so the specification requires 400 + JSON-RPC -32020.  Requests
    with no mirrored header — every 2025-era client — are untouched.

    Returns the refusal to send, or None to go on.  Nothing an agent sends raises.
    """
    try:
        mirrored_headers.validate(request.headers.items(), payload)
        return None
    except mirrored_headers.HeaderMismatch as problem:
        reason, header = str(problem), problem.header
    except Exception:
        log.exception("mcp.header_check_failed")
        reason, header = "Header mismatch: the mirrored headers could not be checked", "unknown"
    client_ip = request.client.host if request.client else None
    db.insert_audit_log(
        "rpc.header_mismatch",
        actor=actor,
        ip_address=client_ip,
        detail={"header": header, "reason": reason, "method": payload.get("method")},
    )
    # The header name and the method only: a mirrored value is a tool argument.
    log.warning("rpc.header_mismatch", extra={"actor": actor, "header": header, "method": payload.get("method")})
    return JSONResponse(
        status_code=400,
        content={
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {"code": mirrored_headers.HEADER_MISMATCH, "message": reason},
        },
    )


def _check_agent_signature(request: Request, raw: bytes) -> JSONResponse | None:
    """Check the request's signature. Returns the refusal to send, or None to go on.

    Runs before the body is looked at: an unsigned or forged request never reaches the
    classifier, the queue or the upstream.
    """
    mode = settings.agent_signature_mode()
    if mode == "off":
        return None
    actor = getattr(request.state, "key_label", None) or "unknown"
    authority = settings.public_authority() or request.headers.get("host", "")
    problem = agent_identity.verify(
        request.method, authority, request.url.path, raw, request.headers, actor, int(time.time())
    )
    if problem is None:
        return None
    enforced = mode == "required"
    keyid = agent_identity.claimed_keyid(request.headers)
    db.insert_audit_log(
        "agent.signature_rejected" if enforced else "agent.signature_warning",
        actor=actor,
        ip_address=request.client.host if request.client else None,
        detail={"reason": problem, "keyid": keyid, "enforced": enforced},
    )
    log.warning(
        "agent.signature_failed", extra={"actor": actor, "keyid": keyid, "reason": problem, "enforced": enforced}
    )
    broadcast("agent_signature_failed", {"enforced": enforced})
    schedule(notify_agent_signature(reason=problem, actor=actor, keyid=keyid, enforced=enforced))
    if not enforced:
        return None
    return JSONResponse(status_code=401, content={"detail": f"Agent signature check failed: {problem}."})


@app.post("/mcp", dependencies=[Depends(require_agent)])
async def handle_mcp(request: Request):
    raw = await _read_body(request)
    if raw is None:
        return _refuse_too_large(request)
    refusal = _check_agent_signature(request, raw)
    if refusal is not None:
        return refusal
    try:
        # Refuses text and numbers that cannot be stored or sent on (see safe_json), here at
        # the door: before the call is classified, stored, audited or forwarded.
        payload = safe_json.parse_request(raw)
    except safe_json.RefusedBody as refused:
        if refused.reason is not None:
            actor = getattr(request.state, "key_label", None)
            # The reason only. Nothing from the body goes into the audit log or the log line.
            db.insert_audit_log(
                "rpc.refused",
                actor=actor,
                ip_address=request.client.host if request.client else None,
                detail={"reason": refused.reason},
            )
            log.warning("rpc.refused", extra={"reason": refused.reason, "actor": actor})
        return _rpc_error(refused.rpc_id, refused.code, refused.message)

    if not isinstance(payload, dict):
        return _rpc_error(None, -32600, "Invalid Request: expected an object")

    rpc_id = payload.get("id")
    method = payload.get("method")
    if not isinstance(method, str):
        return _rpc_error(rpc_id, -32600, "Invalid Request: method must be a string")

    submitter = getattr(request.state, "key_label", None)
    client_ip = request.client.host if request.client else None

    # After the signature check (which must see the raw body first, invariant 11)
    # and the parse, before anything acts on the call.
    refusal = _check_mirrored_headers(request, payload, rpc_id, submitter)
    if refusal is not None:
        return refusal

    if method != "tools/call":
        if not (method in PASSTHROUGH_METHODS or method in PASSTHROUGH_NOTIFICATIONS):
            db.insert_audit_log("rpc.refused", actor=submitter, ip_address=client_ip, detail={"method": method})
            log.warning("rpc.refused", extra={"method": method, "actor": submitter})
            return _rpc_error(rpc_id, -32601, f"Method not allowed through escrow: {method}")

        if method == "notifications/cancelled":
            # An agent that gives up on its own held call withdraws it.  The upstream never
            # saw that request, so there is nothing to tell it.
            note = payload.get("params")
            request_id = note.get("requestId") if isinstance(note, dict) else None
            if withdraw_cancelled(submitter, request.headers.get("mcp-session-id"), request_id, client_ip):
                return Response(status_code=202)

        if method in _AUDITED_PASSTHROUGH:
            db.insert_audit_log(
                "rpc.forwarded",
                actor=submitter,
                ip_address=client_ip,
                detail={"method": method, "params": payload.get("params")},
            )
        result = await forward_full(payload, dict(request.headers))
        if result.body is None:
            return Response(status_code=202, headers=result.headers)
        body = result.body
        if method == "tools/list" and settings.hold_mode() == "async":
            body = _with_result_tool(body)
        return JSONResponse(body, status_code=result.status_code, headers=result.headers)

    params = payload.get("params")
    if not isinstance(params, dict):
        return _rpc_error(rpc_id, -32602, "Invalid params: expected an object")

    if not isinstance(params.get("name"), str) or not params["name"]:
        return _rpc_error(rpc_id, -32602, "Invalid params: name must be a non-empty string")

    args = params.get("arguments")
    if args is not None and not isinstance(args, dict):
        return _rpc_error(rpc_id, -32602, "Invalid params: arguments must be an object")

    if params["name"] == RESULT_TOOL:
        return get_result(rpc_id, (args or {}).get("action_id"), submitter, getattr(request.state, "role", ""))

    outcome: dict = {}
    call = process_mcp_call(
        payload,
        forward_headers=dict(request.headers),
        submitted_by=submitter,
        ip_address=client_ip,
        outcome=outcome,
    )

    # Wait mode + a client that accepts SSE + a call that will be held:
    # stream heartbeats so the client knows we're alive while a human decides.
    if (
        settings.hold_mode() == "wait"
        and "text/event-stream" in request.headers.get("accept", "")
        and classify_tool_call(params["name"], args)["action"] == "HOLD"
    ):
        meta = params.get("_meta")
        token = meta.get("progressToken") if isinstance(meta, dict) else None
        return StreamingResponse(
            _stream_until_decided(call, token),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    return await _answer_unless_client_gone(request, call, outcome)


async def _client_gone(request: Request) -> None:
    """Return once the client has closed the connection."""
    while True:
        message = await request.receive()
        if message["type"] == "http.disconnect":
            return


async def _answer_unless_client_gone(request: Request, call, outcome: dict | None = None):
    """Plain-JSON answer to a tool call, given up as soon as the client disconnects.

    Cancelling the call rejects it if it is still on hold, exactly as on the SSE path.  A
    call that is already with the upstream is not stopped; its outcome is still recorded.
    """
    task = asyncio.ensure_future(call)
    gone = asyncio.ensure_future(_client_gone(request))
    try:
        await asyncio.wait({task, gone}, return_when=asyncio.FIRST_COMPLETED)
        if not task.done():
            task.cancel()
            await asyncio.wait({task})
        if task.cancelled():
            return Response(status_code=204)  # nobody is there to read it
        # 404 from the upstream on a call with a session id: the session is gone and
        # the client must see the status to know it has to initialize again.
        return JSONResponse(task.result(), status_code=(outcome or {}).get("http_status", 200))
    finally:
        gone.cancel()
        if not task.done():
            task.cancel()


# A session id is an opaque token of visible ASCII (MCP spec).  The length cap is ours.
_MAX_SESSION_ID_CHARS = 512


@app.delete("/mcp", dependencies=[Depends(require_agent)])
async def end_mcp_session(request: Request):
    """End an MCP session: forward the client's DELETE to the upstream.

    Without this a stateful upstream keeps every session (and whatever it
    started for it) until its own timeout.  Only the session headers and
    MCP_UPSTREAM_TOKEN go upstream; nothing from the upstream's answer comes
    back except its status.
    """
    raw = await _read_body(request)
    if raw is None:
        return _refuse_too_large(request)
    refusal = _check_agent_signature(request, raw)
    if refusal is not None:
        return refusal

    session_id = request.headers.get("mcp-session-id", "")
    if (
        not session_id
        or len(session_id) > _MAX_SESSION_ID_CHARS
        or not all(0x21 <= ord(ch) <= 0x7E for ch in session_id)
    ):
        return JSONResponse(status_code=400, content={"detail": "DELETE /mcp needs a valid Mcp-Session-Id header."})

    actor = getattr(request.state, "key_label", None)
    client_ip = request.client.host if request.client else None
    result = await end_session(dict(request.headers))
    ended = 200 <= result.status_code < 300
    db.insert_audit_log(
        "session.ended" if ended else "session.end_failed",
        actor=actor,
        ip_address=client_ip,
        detail={"session_id": session_id, "upstream_status": result.upstream_status, "status": result.status_code},
    )
    log.info(
        "session.ended" if ended else "session.end_failed",
        extra={"actor": actor, "upstream_status": result.upstream_status, "status": result.status_code},
    )
    if ended:
        return Response(status_code=result.status_code)
    return JSONResponse(status_code=result.status_code, content={"detail": result.detail})


def _with_result_tool(body: dict) -> dict:
    """Rewrite tools/list for async mode.

    Adds escrow_get_result, and removes every tool's outputSchema.  In async mode the
    first answer to a held call is the "held for review" notice, not the tool's output,
    so it cannot match the tool's schema.  Clients that check results against the
    advertised schema (the official MCP SDKs do) would raise and the agent would never
    get the action_id.  Results themselves are not changed: structuredContent still
    comes back exactly as the upstream sent it.
    """
    result = body.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        return body
    tools = [
        {k: v for k, v in t.items() if k != "outputSchema"} if isinstance(t, dict) else t
        for t in result["tools"]
        if not (isinstance(t, dict) and t.get("name") == RESULT_TOOL)
    ]
    return {**body, "result": {**result, "tools": [*tools, RESULT_TOOL_DEFINITION]}}


async def _stream_until_decided(call, progress_token):
    """SSE body for a held call: heartbeats, then the final JSON-RPC response.

    With a progressToken (MCP `_meta.progressToken`) the heartbeats are
    `notifications/progress` messages, which MCP clients can use to reset
    their request timeout.  Without one they are SSE comments that only keep
    proxies and load balancers from closing the connection.  If the client
    disconnects, the held call is cancelled and its action rejected.  The
    stream also ends when the agent withdraws the call with
    notifications/cancelled; the final message then says it did not run.
    """
    task = asyncio.ensure_future(call)
    beats = 0
    try:
        while True:
            done, _ = await asyncio.wait({task}, timeout=settings.heartbeat_seconds())
            if done:
                break
            beats += 1
            if progress_token is not None:
                note = {
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {
                        "progressToken": progress_token,
                        "progress": beats,
                        "message": "Waiting for human review",
                    },
                }
                yield f"event: message\ndata: {json.dumps(note)}\n\n"
            else:
                yield ": waiting for human review\n\n"
        yield f"event: message\ndata: {json.dumps(task.result())}\n\n"
    finally:
        if not task.done():
            task.cancel()
