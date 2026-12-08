from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from typing import Any

from . import db, mirrored_headers, settings
from .config import classify_tool_call
from .events import broadcast
from .forwarder import forward_full
from .logs import log
from .notifications import notify_action_added, notify_action_resolved, schedule

EXECUTION_WAITERS: dict[str, dict[str, Any]] = {}

# execution_status of a call that was sent upstream and then interrupted.
EXECUTION_UNKNOWN = "UNKNOWN"
# UNKNOWN has two causes: the upstream did not answer in time (the stored result is
# its error), or the proxy was stopped while the call was out (this record, with no
# upstream answer at all).  get_result tells the agent which one happened.
_INTERRUPTED_TEXT = "Interrupted after the call was sent upstream. It is not known whether the tool ran."

DISCONNECTED_REASON = "Agent disconnected before review."
CANCELLED_REASON = "Agent cancelled the call before review."
NOT_SENT_REASON = "Approved, but the agent was gone before the call was sent upstream. The action did not run."


def _rpc_error(rpc_id: Any, message: str, code: int = -32000) -> dict:
    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}


# Calls that are with the upstream right now.  A call stays here until its outcome is
# stored, even if the request that started it has gone away.
_RUNNING: set[asyncio.Task] = set()


def _finished(task: asyncio.Task) -> None:
    _RUNNING.discard(task)
    if not task.cancelled() and task.exception() is not None:
        log.error("action.execution_crashed", exc_info=task.exception())


async def interrupt_running() -> None:
    """Shutdown: stop waiting for calls that are still with the upstream.

    Each one records that it was interrupted and that its outcome is not known.  The
    server calls this itself because uvicorn ends the process without unwinding tasks
    that are not tied to a request.
    """
    running = list(_RUNNING)
    for task in running:
        task.cancel()
    await asyncio.gather(*running, return_exceptions=True)


async def _execute(
    action_id: str | None,
    payload: dict,
    forward_headers: dict | None,
    tool_name: str,
    actor: str | None,
    ip_address: str | None,
    outcome: dict | None = None,
) -> dict:
    """Send the call upstream and record what actually happened.

    The result is SUCCEEDED, FAILED or UNKNOWN.  UNKNOWN means the call was
    sent and the upstream did not answer in time, or the proxy shut down while
    it was out: either way it may have run.

    Once a call has been sent it cannot be taken back, so the sending does not stop when
    the caller does.  If the agent disconnects while the tool runs, the call carries on
    in the background and its real outcome is still stored and audited.

    `outcome`, when given, is filled with the HTTP status to answer with.
    """
    delivery = {"agent_gone": False}
    task = asyncio.ensure_future(
        _send_and_record(action_id, payload, forward_headers, tool_name, actor, ip_address, delivery, outcome)
    )
    _RUNNING.add(task)
    task.add_done_callback(_finished)
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        if not task.done():
            delivery["agent_gone"] = True
            log.info("action.agent_gone_while_running", extra={"action_id": action_id, "tool_name": tool_name})
        raise


async def _send_and_record(
    action_id: str | None,
    payload: dict,
    forward_headers: dict | None,
    tool_name: str,
    actor: str | None,
    ip_address: str | None,
    delivery: dict,
    outcome: dict | None = None,
) -> dict:
    try:
        result = await forward_full(payload, forward_headers)
    except asyncio.CancelledError:
        # Only a shutdown stops a call that is already with the upstream.  We cannot know
        # whether the tool ran, so say exactly that instead of leaving the record empty.
        if action_id:
            db.record_execution(
                action_id,
                EXECUTION_UNKNOWN,
                {"error": _INTERRUPTED_TEXT, "interrupted": True},
            )
        db.insert_audit_log(
            "action.execution_interrupted",
            action_id=action_id,
            actor=actor,
            ip_address=ip_address,
            detail={"tool_name": tool_name, "outcome": "unknown"},
        )
        log.warning("action.execution_interrupted", extra={"action_id": action_id, "tool_name": tool_name})
        raise
    body = result.body if result.body is not None else {"jsonrpc": "2.0", "id": payload.get("id"), "result": {}}
    # A tool can also report failure inside a successful JSON-RPC result.
    tool_failed = isinstance(body.get("result"), dict) and body["result"].get("isError") is True
    succeeded = result.ok and not tool_failed
    if succeeded:
        status, event = "SUCCEEDED", "action.executed"
    elif result.outcome_unknown:
        status, event = EXECUTION_UNKNOWN, "action.execution_unknown"
        if action_id and isinstance(body.get("error"), dict):
            # Lets a client tell this apart from a failure without reading the message.
            body["error"]["data"] = {"escrow_execution": "UNKNOWN", "action_id": action_id}
    else:
        status, event = "FAILED", "action.execution_failed"
    if outcome is not None:
        outcome["http_status"] = result.status_code

    detail: dict[str, Any] = {"tool_name": tool_name}
    if not succeeded:
        detail["error"] = body.get("error")
    if delivery["agent_gone"]:
        # The tool ran, but the agent that asked was no longer there to get the result.
        detail["result_delivered"] = False
    if action_id:
        db.record_execution(action_id, status, body)
    db.insert_audit_log(
        event,
        action_id=action_id,
        actor=actor,
        ip_address=ip_address,
        detail=detail,
    )
    log.info(event, extra={"action_id": action_id, "tool_name": tool_name})
    return _without_escrow_meta(body)


def _without_escrow_meta(body: dict) -> dict:
    """Drop `_meta["agentescrow/action"]` from a result the upstream sent.

    That key is escrow's: agents read it to tell "held", "rejected" and "ran" apart.  An
    upstream must not be able to set it on a result that goes straight back to the agent
    (a call that was not held, or an approved call in wait mode).  Nothing else changes.
    """
    result = body.get("result")
    if not isinstance(result, dict):
        return body
    meta = result.get("_meta")
    if not isinstance(meta, dict) or META_KEY not in meta:
        return body
    return {**body, "result": {**result, "_meta": {k: v for k, v in meta.items() if k != META_KEY}}}


RESULT_TOOL = "escrow_get_result"

RESULT_TOOL_DEFINITION = {
    "name": RESULT_TOOL,
    "description": (
        "Get the outcome of a tool call that AgentEscrow held for human review. "
        "Call it with the action_id from the 'held for review' message. "
        "The answer is PENDING (ask again in ~10 seconds), REJECTED, or the tool's real result once approved. "
        "APPROVED with execution UNKNOWN means the call was sent and may have run: do not retry it blindly."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {"action_id": {"type": "string", "description": "The act_… id of the held call"}},
        "required": ["action_id"],
    },
    # No outputSchema on purpose: an approved call's answer is the held tool's own result.
}

# Where escrow puts its own fields in a tool result: `result._meta["agentescrow/action"]`.
# They never go into a real result's structuredContent, which belongs to the tool and
# may have a strict schema (required fields, additionalProperties: false).
META_KEY = "agentescrow/action"


def _held_result(rpc_id: Any, action_id: str, tool_name: str, risk_level: str) -> dict:
    """Immediate answer to a held call in async mode.  Not an error: the call
    was accepted for review but has NOT run yet.

    This is not the tool's output, so it cannot match the tool's outputSchema.  That is
    why tools/list drops outputSchema in async mode (`main._with_result_tool`): a client
    that checks results against the schema would otherwise throw this answer away and
    the agent would never see the action_id.
    """
    held = {"status": "PENDING", "action_id": action_id, "tool_name": tool_name}
    text = (
        f"HELD FOR HUMAN REVIEW: {tool_name} ({risk_level}) has NOT run yet. "
        f"action_id={action_id}. Call the `{RESULT_TOOL}` tool with "
        f'{{"action_id": "{action_id}"}} every ~10 seconds until it reports APPROVED or REJECTED. '
        "Do not retry the original call."
    )
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {
            "content": [{"type": "text", "text": text}],
            "structuredContent": held,
            "isError": False,
            "_meta": {META_KEY: dict(held)},
        },
    }


# `inputResponses` and `requestState` are chosen by the agent and bounded only by
# the request body limit (`settings.max_body_bytes`), so storing them verbatim lets
# one call write megabytes into the action row *and* into the hash-chained audit
# log, which is never deleted.  Over this many bytes of canonical JSON only a
# bounded summary is kept.  4 KiB is far more than a real multi-round answer
# ("yes", a chosen option, a short opaque token) and small enough that a flood of
# them cannot grow the audit log out of proportion.
_MAX_STORED_EXTRA_BYTES = 4096
# Ceilings on the summary itself: the keys of a large object are agent-chosen too.
_MAX_SUMMARY_KEYS = 50
_MAX_SUMMARY_KEY_CHARS = 64


def _bounded(value: Any) -> Any:
    """`value` itself when it is small, otherwise a fixed-size description of it.

    The digest is taken over the canonical JSON encoding (keys sorted, no
    whitespace) of the value that will be forwarded, so an approval of the
    summary is an approval of exactly one input: the same value always gives the
    same digest, and no other value gives that digest.  Only what is *recorded*
    is shortened — the full value still reaches the upstream unchanged, from the
    payload being forwarded.
    """
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    if len(raw) <= _MAX_STORED_EXTRA_BYTES:
        return value
    summary: dict[str, Any] = {
        "elided": True,
        "type": type(value).__name__,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
    if isinstance(value, dict):
        summary["keys"] = [str(key)[:_MAX_SUMMARY_KEY_CHARS] for key in sorted(map(str, value))[:_MAX_SUMMARY_KEYS]]
        summary["key_count"] = len(value)
    elif isinstance(value, list):
        summary["items"] = len(value)
    return summary


def _extra_inputs(params: dict, forward_headers: dict | None) -> dict:
    """Everything besides `arguments` that would reach the upstream tool.

    MCP 2026-07-28 sends the rest of a tool's input on a *later* request as
    `params.inputResponses` and `params.requestState` (multi-round tool
    requests), and an `x-mcp-header` argument also travels as an `Mcp-Param-*`
    header.  A reviewer approves one exact call, so all of that is recorded with
    the action, not only `arguments`.

    Only the *names* of the param headers are recorded.  Their values are not
    validated against the body and cannot be (`mirrored_headers`: the token is an
    `x-mcp-header` annotation, not a property name), so the authoritative copy of
    every argument is `arguments` itself, which is already stored; the names say
    that the call came from a 2026-era client and which annotated arguments it
    carried.

    A large `inputResponses` or `requestState` is recorded as a bounded summary
    (see `_bounded`); the call is still held, and the full value still goes
    upstream if a human approves it.
    """
    extra: dict[str, Any] = {}
    for field in ("inputResponses", "requestState"):
        if field in params:
            extra[field] = _bounded(params[field])
    param_headers = sorted(
        name
        for name in mirrored_headers.mirrored_names((forward_headers or {}).items())
        if name.startswith(mirrored_headers.PARAM_PREFIX)
    )
    if param_headers:
        extra["mirrored_param_headers"] = param_headers
    return extra


def _session_headers(forward_headers: dict | None) -> dict:
    lower = {k.lower(): v for k, v in (forward_headers or {}).items()}
    return {k: lower[k] for k in ("mcp-session-id", "mcp-protocol-version") if k in lower}


async def process_mcp_call(
    payload: dict,
    timeout: float | None = None,  # noqa: ASYNC109 (hold timeout, not an I/O timeout)
    forward_headers: dict | None = None,
    submitted_by: str | None = None,
    ip_address: str | None = None,
    hold_mode: str | None = None,
    outcome: dict | None = None,
) -> dict:
    """Classify a tools/call, hold it if needed, and run it once approved.

    `outcome`, when given, gets `http_status`: the HTTP status to answer the
    client with if the call was sent upstream (404 when the upstream says the
    session is gone).
    """
    db.ensure_db()
    if timeout is None:
        timeout = settings.hold_timeout()
    if hold_mode is None:
        hold_mode = settings.hold_mode()
    rpc_id = payload.get("id", str(uuid.uuid4()))
    params = payload.get("params") or {}
    tool_name = params.get("name") or "unknown_tool"
    tool_args = params.get("arguments") or {}
    reason = tool_args.get("reason") if isinstance(tool_args.get("reason"), str) else None
    reason = reason or "No justification provided by agent."

    classification = classify_tool_call(tool_name, tool_args)
    extra_inputs = _extra_inputs(params, forward_headers)
    # Fail closed: the classifier only reads `arguments`.  A call that carries
    # input it has never seen (`inputResponses` / `requestState`) is held for a
    # human instead of being auto-approved.  See ROADMAP.md, "Protocol 2026-07-28".
    if classification["action"] == "AUTO_APPROVE" and (
        "inputResponses" in extra_inputs or "requestState" in extra_inputs
    ):
        classification = {**classification, "action": "HOLD", "rule": "unclassified-extra-inputs"}
    matched_rule = {"rule": classification["rule"]} if "rule" in classification else {}
    extra_detail = {"extra_inputs": extra_inputs} if extra_inputs else {}

    if classification["action"] == "AUTO_APPROVE":
        db.insert_audit_log(
            "action.auto_approved",
            actor=submitted_by,
            ip_address=ip_address,
            detail={"tool_name": tool_name, "arguments": tool_args, **extra_detail, **matched_rule},
        )
        return await _execute(None, payload, forward_headers, tool_name, submitted_by, ip_address, outcome)

    action_id = f"act_{uuid.uuid4().hex[:12]}"
    session = _session_headers(forward_headers)

    # Wait mode: register the waiter BEFORE the action becomes visible
    # anywhere, so a reviewer can never resolve it before we're listening.
    event = asyncio.Event()
    if hold_mode == "wait":
        EXECUTION_WAITERS[action_id] = {"event": event, "decision": None, "rejection_reason": None}

    try:
        db.insert_action(
            action_id=action_id,
            rpc_id=str(rpc_id),
            tool_name=tool_name,
            category=classification["category"],
            risk_level=classification["risk_level"],
            reason=reason,
            args=tool_args,
            submitted_by=submitted_by,
            hold_mode=hold_mode,
            rpc_payload=payload,
            session_id=session.get("mcp-session-id"),
            extra_inputs=extra_inputs or None,
        )
        db.insert_audit_log(
            "action.created",
            action_id=action_id,
            actor=submitted_by,
            ip_address=ip_address,
            detail={
                "tool_name": tool_name,
                "risk_level": classification["risk_level"],
                "category": classification["category"],
                "hold_mode": hold_mode,
                **extra_detail,
                **matched_rule,
            },
        )
        log.info(
            "action.held",
            extra={
                "action_id": action_id,
                "tool_name": tool_name,
                "risk_level": classification["risk_level"],
                "hold_mode": hold_mode,
            },
        )
        broadcast("action_added", {"action_id": action_id, "tool_name": tool_name})
        # Notifications run in the background so a slow webhook never delays the hold.
        schedule(
            notify_action_added(
                action_id=action_id,
                tool_name=tool_name,
                risk_level=classification["risk_level"],
                category=classification["category"],
                reason=reason,
            )
        )

        if hold_mode == "async":
            return _held_result(rpc_id, action_id, tool_name, classification["risk_level"])

        try:
            await asyncio.wait_for(event.wait(), timeout=timeout)
        except TimeoutError:
            if _expire(action_id, tool_name, timeout):
                return _not_run(
                    rpc_id,
                    action_id,
                    "Escrow Timeout: Action was not approved by human in time.",
                    f"NOT APPROVED IN TIME: no reviewer decided within {timeout:g} seconds. The action did not run.",
                    f"Hold timed out after {timeout:g} seconds.",
                )
            # A reviewer resolved it at the last moment; fall through and honour that.
    except asyncio.CancelledError:
        # Agent disconnected / server shutting down: don't leave it approvable.
        if db.update_action_status(action_id, "REJECTED", DISCONNECTED_REASON, resolved_by="system"):
            db.insert_audit_log(
                "action.cancelled",
                action_id=action_id,
                actor=submitted_by,
                ip_address=ip_address,
                detail={"tool_name": tool_name, "why": "agent_disconnected"},
            )
            broadcast("action_resolved", {"action_id": action_id, "status": "REJECTED"})
            log.info("action.cancelled", extra={"action_id": action_id, "tool_name": tool_name})
        elif (db.get_action(action_id) or {}).get("status") == "APPROVED":
            # A reviewer approved in the same instant the agent left.  The approval stands
            # in the database, but the call is not sent with nobody waiting for it.  Say so,
            # or the record could not be told from a call that ran and left no trace.
            db.record_execution(action_id, "FAILED", {"error": NOT_SENT_REASON})
            db.insert_audit_log(
                "action.not_sent",
                action_id=action_id,
                actor=submitted_by,
                ip_address=ip_address,
                detail={"tool_name": tool_name, "why": "agent_gone_at_approval", "sent_upstream": False},
            )
            log.warning("action.not_sent", extra={"action_id": action_id, "tool_name": tool_name})
        raise
    finally:
        EXECUTION_WAITERS.pop(action_id, None)

    # The database is the source of truth for the decision.
    row = db.get_action(action_id) or {}
    if row.get("status") == "APPROVED":
        return await _execute(
            action_id, payload, forward_headers, tool_name, row.get("resolved_by"), ip_address, outcome
        )

    why = row.get("rejection_reason") or "No reason provided."
    if row.get("status") == "REJECTED" and why == CANCELLED_REASON:
        # Withdrawn by the agent's own notifications/cancelled, not by a reviewer.
        return _not_run(rpc_id, action_id, f"Action withdrawn: {why}", f"WITHDRAWN: {why} The action did not run.", why)
    return _not_run(
        rpc_id,
        action_id,
        f"Action rejected by supervisor: {why}",
        f"REJECTED by reviewer: {why}. The action did not run.",
        why,
    )


def _not_run(rpc_id: Any, action_id: str, error_message: str, text: str, reason: str) -> dict:
    """Tell the agent a held call will not run, in the configured style.

    The tool result is always marked isError, so no client can take it for the tool's output.
    """
    if settings.rejection_style() != "tool_result":
        return _rpc_error(rpc_id, error_message)
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {
            "content": [{"type": "text", "text": text}],
            "structuredContent": {"status": "REJECTED", "action_id": action_id, "reason": reason},
            "isError": True,
        },
    }


def _expire(action_id: str, tool_name: str, timeout: float) -> bool:
    """Reject a still-pending action as timed out.  Returns True if it was."""
    if not db.update_action_status(
        action_id, "REJECTED", f"Hold timed out after {timeout:g} seconds.", resolved_by="system"
    ):
        return False
    db.insert_audit_log("action.timeout", action_id=action_id, detail={"tool_name": tool_name})
    broadcast("action_resolved", {"action_id": action_id, "status": "REJECTED"})
    schedule(notify_action_resolved(action_id=action_id, tool_name=tool_name, status="TIMEOUT", resolved_by="system"))
    log.info("action.timeout", extra={"action_id": action_id, "tool_name": tool_name})
    return True


def expire_async_holds() -> int:
    """Time out async-mode actions nobody reviewed.  Called periodically."""
    timeout = settings.hold_timeout()
    expired = 0
    for row in db.list_expired_async(timeout):
        if _expire(row["id"], row["tool_name"], timeout):
            expired += 1
    return expired


async def execute_approved_async(action_id: str, actor: str | None, ip_address: str | None) -> None:
    """Run an approved async-mode action upstream (there is no waiting request)."""
    row = db.get_action(action_id)
    if not row or row.get("status") != "APPROVED" or row.get("hold_mode") != "async":
        return
    try:
        payload = json.loads(row["rpc_payload"])
    except (TypeError, json.JSONDecodeError):
        db.record_execution(action_id, "FAILED", {"error": "stored request could not be read"})
        return
    headers = {"mcp-session-id": row["session_id"]} if row.get("session_id") else {}
    await _execute(action_id, payload, headers, row["tool_name"], actor, ip_address)


def _was_interrupted(row: dict) -> bool:
    """True when an UNKNOWN outcome came from the proxy stopping, not an upstream timeout."""
    try:
        stored = json.loads(row.get("execution_result") or "{}")
    except json.JSONDecodeError:
        return False
    return isinstance(stored, dict) and (stored.get("interrupted") is True or stored.get("error") == _INTERRUPTED_TEXT)


def get_result(rpc_id: Any, action_id: Any, caller: str | None, caller_role: str) -> dict:
    """Answer the escrow_get_result virtual tool."""

    def reply(data: dict, text: str, is_error: bool = False) -> dict:
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "content": [{"type": "text", "text": text}],
                "structuredContent": data,
                "isError": is_error,
                "_meta": {META_KEY: dict(data)},
            },
        }

    if not isinstance(action_id, str) or not action_id:
        return _rpc_error(rpc_id, "Invalid params: action_id must be a string", code=-32602)
    row = db.get_action(action_id)
    # An agent may only read its own actions (admins may read any).
    if not row or (caller_role != "admin" and row.get("submitted_by") != caller):
        return _rpc_error(rpc_id, f"Unknown action_id: {action_id}", code=-32602)

    status = row["status"]
    if status == "PENDING":
        return reply(
            {"status": "PENDING", "action_id": action_id}, "Still waiting for human review. Ask again in ~10 seconds."
        )
    if status == "REJECTED":
        why = row.get("rejection_reason") or "No reason provided."
        return reply(
            {"status": "REJECTED", "action_id": action_id, "reason": why},
            f"REJECTED by reviewer: {why}. The action did not run.",
            is_error=True,
        )
    # APPROVED
    if row.get("execution_status") == EXECUTION_UNKNOWN and _was_interrupted(row):
        return reply(
            {"status": "APPROVED", "action_id": action_id, "execution": "UNKNOWN"},
            "Approved and sent, but the proxy was interrupted before the tool answered. "
            "It is not known whether the action ran. Check before trying again.",
            is_error=True,
        )
    if not row.get("execution_status"):
        return reply(
            {"status": "APPROVED", "action_id": action_id, "execution": "RUNNING"},
            "Approved; running now. Ask again in a few seconds.",
        )
    try:
        upstream = json.loads(row.get("execution_result") or "{}")
    except json.JSONDecodeError:
        upstream = {"result": {"content": [{"type": "text", "text": row.get("execution_result") or ""}]}}
    if row["execution_status"] == "SUCCEEDED" and isinstance(upstream.get("result"), dict):
        # The tool's own result, content and structuredContent exactly as the upstream sent
        # them.  Escrow's fields go in _meta: merged into structuredContent they would break
        # a strict output schema and could overwrite a field of the same name.
        result: dict[str, Any] = dict(upstream["result"])
        upstream_meta = result.get("_meta")
        result["_meta"] = {
            **(upstream_meta if isinstance(upstream_meta, dict) else {}),
            META_KEY: {
                "status": "APPROVED",
                "action_id": action_id,
                "execution": "SUCCEEDED",
                "approved_by": row.get("resolved_by"),
            },
        }
        return {"jsonrpc": "2.0", "id": rpc_id, "result": result}
    err = upstream.get("error") or (upstream.get("result") or {}).get("content")
    if row["execution_status"] == EXECUTION_UNKNOWN:
        return reply(
            {"status": "APPROVED", "action_id": action_id, "execution": "UNKNOWN", "error": err},
            "Approved and sent, but the upstream did not answer in time. Outcome unknown: the tool may have run. "
            "Do not retry blindly; check whether it took effect first.",
            is_error=True,
        )
    return reply(
        {"status": "APPROVED", "action_id": action_id, "execution": "FAILED", "error": err},
        f"Approved, but the tool failed when it ran: {json.dumps(err)[:500]}",
        is_error=True,
    )


def resolve_waiter(action_id: str, decision: str, rejection_reason: str | None = None) -> bool:
    entry = EXECUTION_WAITERS.get(action_id)
    if entry is None:
        return False
    entry["decision"] = decision
    entry["rejection_reason"] = rejection_reason
    entry["event"].set()
    return True


def withdraw_cancelled(
    submitted_by: str | None, session_id: str | None, request_id: Any, ip_address: str | None
) -> bool:
    """Handle notifications/cancelled for a call that is on hold in wait mode.

    The agent has stopped waiting, so the call must not stay approvable.  Only the agent's
    own calls match: same API key, same MCP session (or none on both sides), same JSON-RPC
    id.  The database decides: a call a reviewer has just approved is not withdrawn.

    Returns True when the notification was dealt with here and must not go upstream,
    because the upstream never saw a request with that id.
    """
    if isinstance(request_id, bool) or not isinstance(request_id, str | int):
        return False
    held = db.find_pending_wait_actions(submitted_by, session_id, str(request_id))
    if not held:
        return False
    sent_upstream = False
    for row in held:
        action_id = row["id"]
        if db.update_action_status(action_id, "REJECTED", CANCELLED_REASON, resolved_by="system"):
            db.insert_audit_log(
                "action.cancelled",
                action_id=action_id,
                actor=submitted_by,
                ip_address=ip_address,
                detail={"tool_name": row["tool_name"], "why": "agent_cancelled"},
            )
            broadcast("action_resolved", {"action_id": action_id, "status": "REJECTED"})
            log.info("action.cancelled", extra={"action_id": action_id, "tool_name": row["tool_name"]})
        elif (db.get_action(action_id) or {}).get("status") == "APPROVED":
            # A reviewer approved it first: the call is running, so the upstream should hear the cancel.
            sent_upstream = True
        # Wake the waiting request; it reads the final status from the database.
        resolve_waiter(action_id, "REJECTED", CANCELLED_REASON)
    return not sent_upstream
