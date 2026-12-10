"""End-to-end tests: a real proxy process (production mode) in front of the
fake MCP server in scripts/fake_upstream.py, both started as subprocesses.

These catch problems unit tests can't: startup config, middleware order,
real HTTP/SSE between processes, restarts.  Run with `make e2e`.
"""

from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import httpx2
import pytest
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client

pytestmark = pytest.mark.e2e

ROOT = Path(__file__).parent
KEYS = "bot:agent:k-agent|alice:approver:k-approver|ops:admin:k-admin|graf:viewer:k-viewer"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_http(url: str, proc: subprocess.Popen, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read().decode() if proc.stdout else ""
            raise RuntimeError(f"process exited early:\n{out}")
        try:
            httpx.get(url, timeout=0.5)
            return
        except httpx.HTTPError:
            time.sleep(0.1)
    raise RuntimeError(f"{url} never came up")


class Stack:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.up_port = _free_port()
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.upstream_url = f"http://127.0.0.1:{self.up_port}"
        self.db = tmp / "e2e.db"
        self.upstream: subprocess.Popen | None = None
        self.proxy: subprocess.Popen | None = None

    def _env(self, **extra) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("ESCROW_", "MCP_", "SLACK_", "PAGERDUTY_"))}
        env.update(
            ESCROW_MODE="production",
            ESCROW_KEYS=KEYS,
            ESCROW_AUDIT_KEY="e2e-audit-secret",
            ESCROW_HOLD_TIMEOUT="20",
            MCP_UPSTREAM_URL=f"{self.upstream_url}/mcp",
            MCP_UPSTREAM_TOKEN="upstream-token",
            DB_PATH=str(self.db),
            FAKE_UPSTREAM_PORT=str(self.up_port),
        )
        env.update(extra)
        return env

    def start_upstream(self) -> None:
        self.upstream = subprocess.Popen(
            [sys.executable, "scripts/fake_upstream.py"],
            cwd=ROOT,
            env=self._env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        _wait_http(f"{self.upstream_url}/_last", self.upstream)

    def start_proxy(self, access_log: bool = False, **extra) -> subprocess.Popen:
        self.proxy = subprocess.Popen(
            # Same flags as the Dockerfile CMD (access_log=True is for the test of the log filter only).
            [
                sys.executable,
                "-m",
                "uvicorn",
                "proxy.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--workers",
                "1",
                "--proxy-headers",
                *([] if access_log else ["--no-access-log"]),
                "--timeout-graceful-shutdown",
                "5",
            ],
            cwd=ROOT,
            env=self._env(**extra),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        _wait_http(f"{self.url}/health", self.proxy)
        return self.proxy

    def stop_proxy(self) -> None:
        if self.proxy and self.proxy.poll() is None:
            self.proxy.terminate()
            self.proxy.wait(15)

    def stop(self) -> None:
        self.stop_proxy()
        if self.upstream and self.upstream.poll() is None:
            self.upstream.terminate()
            self.upstream.wait(10)

    # --- helpers -----------------------------------------------------------
    def rpc(
        self, method: str, params: dict | None = None, rid: int = 1, key: str = "k-agent", headers=None, timeout=30.0
    ):
        h = {"authorization": f"Bearer {key}", **(headers or {})}
        return httpx.post(
            f"{self.url}/mcp",
            json={"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}},
            headers=h,
            timeout=timeout,
        )

    def api(self, method: str, path: str, key: str, **kw):
        return httpx.request(method, f"{self.url}{path}", headers={"x-api-key": key}, timeout=10.0, **kw)

    def wait_pending(self, n: int = 1) -> list:
        for _ in range(200):
            rows = self.api("GET", "/api/pending", "k-viewer").json()
            if len(rows) >= n:
                return rows
            time.sleep(0.05)
        raise AssertionError("nothing reached the pending queue")


@pytest.fixture
def stack(tmp_path):
    s = Stack(tmp_path)
    s.start_upstream()
    s.start_proxy()
    yield s
    s.stop()


def _call_in_background(stack: Stack, name: str, args: dict, rid: int = 2) -> tuple[threading.Thread, dict]:
    box: dict = {}

    def run():
        try:
            box["resp"] = stack.rpc("tools/call", {"name": name, "arguments": args}, rid=rid)
        except httpx.HTTPError as exc:  # e.g. the proxy restarting mid-hold
            box["error"] = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, box


# ---------------------------------------------------------------------------


def test_production_refuses_to_start_without_keys(tmp_path):
    s = Stack(tmp_path)
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "proxy.main:app", "--port", str(s.port)],
        cwd=ROOT,
        env=s._env(ESCROW_KEYS="", MCP_UPSTREAM_URL=""),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    out, _ = proc.communicate(timeout=20)
    assert proc.returncode != 0
    assert b"Refusing to start in production mode" in out


def test_session_handshake_passes_through(stack):
    r = stack.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
    assert r.status_code == 200
    assert r.json()["result"]["serverInfo"]["name"] == "fake-upstream"
    sid = r.headers.get("mcp-session-id")
    assert sid and sid.startswith("sess-")

    tools = stack.rpc("tools/list", headers={"mcp-session-id": sid}).json()
    assert {t["name"] for t in tools["result"]["tools"]} >= {"get_user", "delete_user"}
    last = httpx.get(f"{stack.upstream_url}/_last").json()
    assert last["mcp_session_id"] == sid
    assert "text/event-stream" in last["accept"]


def test_safe_read_runs_without_review(stack):
    r = stack.rpc("tools/call", {"name": "get_user", "arguments": {"id": 1}})
    assert "fake upstream ran get_user" in r.json()["result"]["content"][0]["text"]
    assert stack.api("GET", "/api/pending", "k-viewer").json() == []


def test_held_call_approved_runs_upstream_with_upstream_token(stack):
    t, box = _call_in_background(stack, "delete_user", {"id": 7, "reason": "e2e"})
    action = stack.wait_pending()[0]
    assert action["tool_name"] == "delete_user" and action["risk_level"] == "CRITICAL"

    # Nobody but an approver can decide
    for key in ("k-viewer", "k-agent"):
        r = stack.api("POST", "/api/resolve", key, json={"action_id": action["id"], "decision": "APPROVED"})
        assert r.status_code == 403

    r = stack.api("POST", "/api/resolve", "k-approver", json={"action_id": action["id"], "decision": "APPROVED"})
    assert r.status_code == 200 and r.json()["resolved_by"] == "alice"
    t.join(15)

    body = box["resp"].json()
    assert "fake upstream ran delete_user" in body["result"]["content"][0]["text"]
    last = httpx.get(f"{stack.upstream_url}/_last").json()
    assert last["authorization"] == "Bearer upstream-token"  # never the agent's key
    assert last["x_api_key"] is None

    row = stack.api("GET", "/api/history?limit=1", "k-viewer").json()[0]
    assert (row["status"], row["resolved_by"], row["execution_status"]) == ("APPROVED", "alice", "SUCCEEDED")


def test_held_call_rejected_never_reaches_upstream(stack):
    httpx.get(f"{stack.upstream_url}/_last")  # warm
    t, box = _call_in_background(stack, "transfer_funds", {"amount": 9000})
    action = stack.wait_pending()[0]
    stack.api(
        "POST",
        "/api/resolve",
        "k-approver",
        json={"action_id": action["id"], "decision": "REJECTED", "rejection_reason": "too large"},
    )
    t.join(15)
    assert "too large" in box["resp"].json()["error"]["message"]
    last = httpx.get(f"{stack.upstream_url}/_last").json()
    assert last.get("payload", {}).get("params", {}).get("name") != "transfer_funds"


def test_unknown_method_refused(stack):
    r = stack.rpc("tools/delete", {"name": "x"})
    assert r.json()["error"]["code"] == -32601


def test_auth_required_everywhere(stack):
    assert httpx.post(f"{stack.url}/mcp", json={}).status_code == 401
    assert httpx.get(f"{stack.url}/api/pending").status_code == 401
    assert httpx.get(f"{stack.url}/api/pending", headers={"x-api-key": "nope"}).status_code == 403
    assert httpx.get(f"{stack.url}/api/pending?api_key=k-viewer").status_code == 401
    assert stack.api("GET", "/api/audit/export", "k-viewer").status_code == 403


def test_audit_chain_and_metrics(stack):
    stack.rpc("tools/call", {"name": "get_user", "arguments": {}})
    verify = stack.api("GET", "/api/audit/verify", "k-admin").json()
    assert verify["ok"] is True and verify["checked"] >= 2
    metrics = stack.api("GET", "/metrics", "k-viewer").text
    assert "escrow_pending_count 0" in metrics


def test_restart_rejects_pending_and_agent_gets_error(stack):
    t, box = _call_in_background(stack, "delete_user", {"id": 9})
    action = stack.wait_pending()[0]
    stack.stop_proxy()
    t.join(15)
    resp = box.get("resp")
    # The agent must get an error, a dropped connection, or an empty error
    # response from the shutting-down server, never a success.
    if resp is not None and resp.status_code == 200 and resp.content:
        assert "result" not in resp.json()

    stack.start_proxy()
    assert stack.api("GET", "/api/pending", "k-viewer").json() == []
    row = next(r for r in stack.api("GET", "/api/history?limit=10", "k-viewer").json() if r["id"] == action["id"])
    assert row["status"] == "REJECTED"
    # A late approval of the stale action must not run anything
    r = stack.api("POST", "/api/resolve", "k-approver", json={"action_id": action["id"], "decision": "APPROVED"})
    assert r.status_code == 404


# --- Hold modes (client timeouts) ---------------------------------------------


def test_sse_client_disconnect_withdraws_action(stack):
    """A wait-mode client that gives up (timeout / Ctrl-C) must not leave an
    approvable action behind: approving it later would run a call nobody is
    waiting for."""
    with (
        httpx.Client(timeout=10) as c,
        c.stream(
            "POST",
            f"{stack.url}/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "delete_user", "arguments": {}},
            },
            headers={"authorization": "Bearer k-agent", "accept": "application/json, text/event-stream"},
        ) as r,
    ):
        assert r.headers["content-type"].startswith("text/event-stream")
        action = stack.wait_pending()[0]
    # connection closed here, before anyone decided
    for _ in range(100):
        row = stack.api("GET", "/api/history?limit=5", "k-viewer").json()
        if any(x["id"] == action["id"] for x in row):
            break
        time.sleep(0.05)
    row = next(x for x in stack.api("GET", "/api/history?limit=5", "k-viewer").json() if x["id"] == action["id"])
    assert row["status"] == "REJECTED" and "disconnected" in row["rejection_reason"]
    assert stack.api("GET", "/api/pending", "k-viewer").json() == []


def _history_row(stack: Stack, action_id: str, until=lambda row: True) -> dict:
    """The resolved action, waiting until it is there and `until` holds."""
    row: dict = {}
    for _ in range(200):
        rows = stack.api("GET", "/api/history?limit=10", "k-viewer").json()
        row = next((x for x in rows if x["id"] == action_id), {})
        if row and until(row):
            return row
        time.sleep(0.05)
    raise AssertionError(f"action {action_id} never reached the expected state: {row}")


def _audit_events(stack: Stack, action_id: str) -> list[str]:
    rows = stack.api("GET", f"/api/audit?action_id={action_id}", "k-viewer").json()
    return sorted(r["event_type"] for r in rows)


def _upstream_methods(stack: Stack) -> list[str]:
    return httpx.get(f"{stack.upstream_url}/_methods").json()


def test_plain_json_client_disconnect_withdraws_action(stack):
    """Same as the SSE test above for a client that only accepts JSON.  It used to stay
    PENDING, and a reviewer who approved it ran a call the agent had given up on."""
    with pytest.raises(httpx.ReadTimeout):
        stack.rpc(
            "tools/call",
            {"name": "delete_user", "arguments": {"id": 4}},
            headers={"accept": "application/json"},
            timeout=1.0,
        )
    action_id = stack.api("GET", "/api/audit?event_type=action.created", "k-viewer").json()[0]["action_id"]
    row = _history_row(stack, action_id)
    assert row["status"] == "REJECTED" and "disconnected" in row["rejection_reason"]
    assert stack.api("GET", "/api/pending", "k-viewer").json() == []
    assert _audit_events(stack, action_id) == ["action.cancelled", "action.created"]

    late = stack.api("POST", "/api/resolve", "k-approver", json={"action_id": action_id, "decision": "APPROVED"})
    assert late.status_code == 404
    assert "tools/call" not in _upstream_methods(stack)
    assert stack.api("GET", "/api/audit/verify", "k-admin").json()["ok"] is True


def test_agent_cancel_notification_withdraws_action(stack):
    """An agent that sends notifications/cancelled for its held call, and keeps the
    connection open, withdraws the call.  The upstream is not told: it never saw it."""
    t, box = _call_in_background(stack, "delete_user", {"id": 6}, rid=41)
    action = stack.wait_pending()[0]

    # Another agent's key is not an agent key here, so use a reviewer: it must be refused.
    wrong = httpx.post(
        f"{stack.url}/mcp",
        json={"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 41}},
        headers={"authorization": "Bearer k-approver"},
        timeout=10,
    )
    assert wrong.status_code == 403
    assert [a["id"] for a in stack.api("GET", "/api/pending", "k-viewer").json()] == [action["id"]]

    note = httpx.post(
        f"{stack.url}/mcp",
        json={"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 41}},
        headers={"authorization": "Bearer k-agent"},
        timeout=10,
    )
    assert note.status_code == 202
    t.join(10)
    assert "withdrawn" in box["resp"].json()["error"]["message"].lower()

    row = _history_row(stack, action["id"])
    assert row["status"] == "REJECTED" and "cancelled" in row["rejection_reason"]
    late = stack.api("POST", "/api/resolve", "k-approver", json={"action_id": action["id"], "decision": "APPROVED"})
    assert late.status_code == 404
    assert _upstream_methods(stack) == []


async def test_official_mcp_client_timeout_withdraws_action(stack):
    """The official SDK does not close the connection when its own timeout runs out.  It
    sends notifications/cancelled and carries on, so that is what must withdraw the call."""
    import httpx2
    from mcp import ClientSession, MCPError
    from mcp.client.streamable_http import streamable_http_client

    async with httpx2.AsyncClient(headers={"Authorization": "Bearer k-agent"}) as http:
        async with streamable_http_client(f"{stack.url}/mcp", http_client=http) as streams:
            async with ClientSession(streams[0], streams[1]) as session:
                await session.initialize()
                with pytest.raises(MCPError, match="timed out"):
                    await session.call_tool("delete_user", {"id": 8}, read_timeout_seconds=1)

                rows = []
                for _ in range(100):
                    rows = stack.api("GET", "/api/history?limit=5", "k-viewer").json()
                    if rows:
                        break
                    await asyncio.sleep(0.05)
                assert rows and rows[0]["status"] == "REJECTED" and "cancelled" in rows[0]["rejection_reason"]
                assert stack.api("GET", "/api/pending", "k-viewer").json() == []
                late = stack.api(
                    "POST", "/api/resolve", "k-approver", json={"action_id": rows[0]["id"], "decision": "APPROVED"}
                )
                assert late.status_code == 404
                # The session still works afterwards.
                safe = await session.call_tool("get_user", {"id": 1})
                assert "fake upstream ran get_user" in safe.content[0].text

    methods = _upstream_methods(stack)
    assert "notifications/cancelled" not in methods
    assert methods.count("tools/call") == 1  # only get_user


def test_disconnect_while_the_tool_runs_still_records_the_outcome(tmp_path):
    """Approved, sent upstream, then the agent hangs up.  The tool runs to the end and the
    record says how it went; it used to stay APPROVED with nothing after it."""
    s = Stack(tmp_path)
    s.upstream = subprocess.Popen(
        [sys.executable, "scripts/fake_upstream.py"],
        cwd=ROOT,
        env=s._env(FAKE_UPSTREAM_DELAY="2"),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    _wait_http(f"{s.upstream_url}/_last", s.upstream)
    s.start_proxy()
    try:
        box: dict = {}

        def agent():
            try:
                s.rpc("tools/call", {"name": "delete_user", "arguments": {"id": 2}}, timeout=1.5)
            except httpx.HTTPError as exc:
                box["error"] = exc

        t = threading.Thread(target=agent, daemon=True)
        t.start()
        action = s.wait_pending()[0]
        ok = s.api("POST", "/api/resolve", "k-approver", json={"action_id": action["id"], "decision": "APPROVED"})
        assert ok.status_code == 200
        t.join(10)
        assert isinstance(box.get("error"), httpx.ReadTimeout)  # the agent left while the tool was running

        row = _history_row(s, action["id"], until=lambda r: r["execution_status"])
        assert row["status"] == "APPROVED" and row["execution_status"] == "SUCCEEDED" and row["executed_at"]
        assert _audit_events(s, action["id"]) == ["action.approved", "action.created", "action.executed"]
        executed = s.api("GET", "/api/audit?event_type=action.executed", "k-viewer").json()[0]
        assert executed["detail"]["result_delivered"] is False
        assert _upstream_methods(s).count("tools/call") == 1
    finally:
        s.stop()


def test_shutdown_while_the_tool_runs_records_unknown_outcome(tmp_path):
    """The proxy is stopped while an approved call is with the upstream.  Nobody can know
    how it ended, and the record has to say that instead of saying nothing."""
    s = Stack(tmp_path)
    s.upstream = subprocess.Popen(
        [sys.executable, "scripts/fake_upstream.py"],
        cwd=ROOT,
        env=s._env(FAKE_UPSTREAM_DELAY="8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    _wait_http(f"{s.upstream_url}/_last", s.upstream)
    s.start_proxy()
    try:
        t, _box = _call_in_background(s, "delete_user", {"id": 2})
        action = s.wait_pending()[0]
        s.api("POST", "/api/resolve", "k-approver", json={"action_id": action["id"], "decision": "APPROVED"})
        for _ in range(100):
            if "tools/call" in _upstream_methods(s):
                break
            time.sleep(0.05)
        assert "tools/call" in _upstream_methods(s)
        s.stop_proxy()
        t.join(15)

        s.start_proxy()
        row = _history_row(s, action["id"])
        assert row["status"] == "APPROVED" and row["execution_status"] == "UNKNOWN" and row["executed_at"]
        assert _audit_events(s, action["id"]) == [
            "action.approved",
            "action.created",
            "action.execution_interrupted",
        ]
        assert s.api("GET", "/api/audit/verify", "k-admin").json()["ok"] is True
    finally:
        s.stop()


def test_async_mode_end_to_end(tmp_path):
    s = Stack(tmp_path)
    s.start_upstream()
    s.start_proxy(ESCROW_HOLD_MODE="async")
    try:
        tools = s.rpc("tools/list").json()["result"]["tools"]
        assert "escrow_get_result" in [t["name"] for t in tools]

        t0 = time.monotonic()
        held = s.rpc("tools/call", {"name": "delete_user", "arguments": {"id": 3}}).json()
        assert time.monotonic() - t0 < 2  # answered at once, no client timeout possible
        action_id = held["result"]["structuredContent"]["action_id"]

        def result():
            return s.rpc("tools/call", {"name": "escrow_get_result", "arguments": {"action_id": action_id}}).json()

        assert result()["result"]["structuredContent"]["status"] == "PENDING"
        s.api("POST", "/api/resolve", "k-approver", json={"action_id": action_id, "decision": "APPROVED"})
        for _ in range(100):
            out = result()
            if out["result"]["_meta"]["agentescrow/action"].get("execution") == "SUCCEEDED":
                break
            time.sleep(0.05)
        assert "fake upstream ran delete_user" in out["result"]["content"][0]["text"]
        last = httpx.get(f"{s.upstream_url}/_last").json()
        assert last["authorization"] == "Bearer upstream-token"
    finally:
        s.stop()


def test_text_that_cannot_be_stored_is_refused_and_never_blinds_the_reviewer(stack):
    """A lone surrogate, NaN or an overflowing number is refused at the door; and a bad row
    left in the database by an older version does not make the reviewer API answer 500."""
    import sqlite3

    def post(body: bytes) -> dict:
        r = httpx.post(f"{stack.url}/mcp", content=body, headers={"authorization": "Bearer k-agent"}, timeout=10.0)
        assert r.status_code == 200, r.text
        return r.json()

    call = b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"%s","arguments":%s}}'
    assert post(call % (b"transfer_funds", rb'{"to":"\ud800"}'))["error"]["code"] == -32600
    assert post(call % (b"get_user", rb'{"id":"\ud800"}'))["error"]["code"] == -32600
    assert post(call % (b"get_user", b'{"id":1e400}'))["error"]["code"] == -32600
    assert post(call % (b"get_user", b'{"id":NaN}'))["error"]["code"] == -32700

    assert httpx.get(f"{stack.upstream_url}/_last").json().get("payload", {}).get("method") != "tools/call"
    assert stack.api("GET", "/api/pending", "k-viewer").json() == []
    assert stack.api("GET", "/api/history", "k-viewer").json() == []
    audit = stack.api("GET", "/api/audit", "k-viewer")
    assert audit.status_code == 200
    refused = [row for row in audit.json() if row["event_type"] == "rpc.refused"]
    assert len(refused) == 4 and all(set(row["detail"]) == {"reason"} for row in refused)

    # A row as an older version stored it. On restart it is rejected as stale and lands in history.
    stack.stop_proxy()
    conn = sqlite3.connect(stack.db)
    conn.execute(
        "INSERT INTO pending_actions (id, rpc_id, tool_name, category, risk_level, reason, raw_arguments, status,"
        " submitted_by, created_at) VALUES ('act_old', '3', 'echo', 'UNKNOWN', 'MEDIUM', 'r', ?, 'PENDING', 'bot',"
        " '2026-01-01T00:00:00+00:00')",
        (r'{"message": "\ud800", "n": NaN}',),
    )
    conn.commit()
    conn.close()
    stack.start_proxy()
    history = stack.api("GET", "/api/history", "k-viewer")
    assert history.status_code == 200, history.text
    assert history.json()[0]["raw_arguments"] == {"message": "\ufffd", "n": "NaN"}
    for path in ("/api/pending", "/api/audit", "/api/audit/export", "/api/audit/export?format=jsonl"):
        assert stack.api("GET", path, "k-admin").status_code == 200, path


# --- Found in trials against real MCP servers ---------------------------------


def test_delete_ends_the_session_upstream(stack):
    session = stack.rpc("initialize").headers["mcp-session-id"]
    url, headers = f"{stack.url}/mcp", {"mcp-session-id": session}

    # Only an agent may end a session, and nothing reaches the upstream otherwise.
    assert httpx.delete(url, headers=headers).status_code == 401
    assert httpx.delete(url, headers={**headers, "x-api-key": "k-viewer"}).status_code == 403
    assert httpx.delete(url, headers={**headers, "x-api-key": "k-approver"}).status_code == 403
    assert httpx.get(f"{stack.upstream_url}/_state").json()["ended"] == []
    assert stack.rpc("ping", headers=headers).status_code == 200  # the session still works

    r = httpx.delete(url, headers={**headers, "authorization": "Bearer k-agent", "x-api-key": "k-agent"})
    assert r.status_code == 200
    assert httpx.get(f"{stack.upstream_url}/_state").json()["ended"] == [session]
    last = httpx.get(f"{stack.upstream_url}/_last").json()
    assert last["http_method"] == "DELETE" and last["mcp_session_id"] == session
    assert last["authorization"] == "Bearer upstream-token" and last["x_api_key"] is None

    # The session is gone: the client is told so with the upstream's status and error.
    r = stack.rpc("tools/list", headers=headers, rid=5)
    assert r.status_code == 404
    assert r.json() == {"jsonrpc": "2.0", "id": 5, "error": {"code": -32001, "message": "Session not found"}}
    assert httpx.delete(url, headers={**headers, "x-api-key": "k-agent"}).status_code == 404

    events = [row["event_type"] for row in stack.api("GET", "/api/audit", "k-viewer").json()]
    assert events.count("session.ended") == 1 and events.count("session.end_failed") == 1


async def test_the_official_client_on_2026_07_28_is_not_refused_for_its_param_headers(stack):
    """A conformant 2026-era client, driven by the official SDK pinned to that revision.

    The fake upstream annotates `get_user`'s `user_id` with `x-mcp-header:
    "User-Id"` and its nested `filter.path` with "Path", so the SDK mirrors them
    into `Mcp-Param-User-Id` and `Mcp-Param-Path` — tokens that are not argument
    names.  This exact call used to be answered HTTP 400 / -32020 ("header
    mirrors an argument the body does not contain"), which no conformant client
    can avoid.  It must now succeed, and the headers must reach the upstream
    unchanged, because the upstream is the component holding the `inputSchema`.
    """
    http = httpx2.AsyncClient(headers={"authorization": "Bearer k-agent"}, timeout=30.0)
    transport = streamable_http_client(f"{stack.url}/mcp", http_client=http)
    async with Client(server=transport, mode="2026-07-28", cache=None) as client:
        assert client.protocol_version == "2026-07-28"
        # The client needs the `inputSchema` to know which arguments to mirror.
        assert {"get_user", "delete_user"} <= {t.name for t in (await client.list_tools()).tools}
        result = await client.call_tool("get_user", {"user_id": "u1", "filter": {"path": "/etc"}})
    assert "fake upstream ran get_user" in result.content[0].text
    assert not result.is_error

    # The client sends other requests of its own (it refreshes the tool list), so
    # pick out the tools/call rather than trusting whichever was last.
    async with httpx.AsyncClient(timeout=10.0) as probe:
        upstream_saw = (await probe.get(f"{stack.upstream_url}/_requests")).json()
    seen_calls = [r for r in upstream_saw if r["payload"].get("method") == "tools/call"]
    assert len(seen_calls) == 1
    seen = seen_calls[0]["mirrored_headers"]
    assert seen["mcp-param-user-id"] == "u1"
    assert seen["mcp-param-path"] == "/etc"
    # And the two headers the proxy does validate are minted from the body it sent.
    assert seen["mcp-method"] == "tools/call"
    assert seen["mcp-name"] == "get_user"
    # Nothing was refused on the way.
    events = [row["event_type"] for row in stack.api("GET", "/api/audit", "k-viewer").json()]
    assert "rpc.header_mismatch" not in events

    # The bypass this validation exists for is still closed, for the same client's
    # transport: the body calls delete_user while the header says get_user.
    async with httpx.AsyncClient(timeout=10.0) as agent:
        bypass = await agent.post(
            f"{stack.url}/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "delete_user", "arguments": {}},
            },
            headers={
                "authorization": "Bearer k-agent",
                "mcp-protocol-version": "2026-07-28",
                "mcp-method": "tools/call",
                "mcp-name": "get_user",
            },
        )
    assert bypass.status_code == 400
    assert bypass.json()["error"]["code"] == -32020
    assert stack.api("GET", "/api/pending", "k-viewer").json() == []


def test_slow_tool_is_reported_as_outcome_unknown_and_did_run(tmp_path):
    s = Stack(tmp_path)
    s.start_upstream()
    s.start_proxy(MCP_UPSTREAM_TIMEOUT="1")
    try:
        t, box = _call_in_background(s, "delete_user", {"id": 4, "sleep_seconds": 2})
        action = s.wait_pending()[0]
        s.api("POST", "/api/resolve", "k-approver", json={"action_id": action["id"], "decision": "APPROVED"})
        t.join(15)
        error = box["resp"].json()["error"]
        assert "Outcome unknown" in error["message"] and "may have run" in error["message"]
        assert error["data"] == {"escrow_execution": "UNKNOWN", "action_id": action["id"]}

        row = next(r for r in s.api("GET", "/api/history?limit=10", "k-viewer").json() if r["id"] == action["id"])
        assert (row["status"], row["execution_status"]) == ("APPROVED", "UNKNOWN")
        events = [r["event_type"] for r in s.api("GET", f"/api/audit?action_id={action['id']}", "k-viewer").json()]
        assert "action.execution_unknown" in events and "action.execution_failed" not in events

        # The reason it must not be called a failure: the tool did finish on the upstream.
        for _ in range(100):
            if httpx.get(f"{s.upstream_url}/_state").json()["completed"] == ["delete_user"]:
                break
            time.sleep(0.05)
        assert httpx.get(f"{s.upstream_url}/_state").json()["completed"] == ["delete_user"]  # ran once, no retry
    finally:
        s.stop()


@pytest.mark.parametrize("access_log", [False, True])
def test_event_stream_key_is_not_written_to_the_logs(tmp_path, access_log):
    s = Stack(tmp_path)
    s.start_upstream()
    proxy = s.start_proxy(access_log=access_log)
    try:
        with httpx.stream("GET", f"{s.url}/api/events?api_key=k-viewer", timeout=5.0) as r:
            assert r.status_code == 200  # the key in the URL still works on this path
        assert httpx.get(f"{s.url}/api/events?api_key=wrong-key-value", timeout=5.0).status_code == 403
        # An encoded parameter name is decoded by the server, so this key works and must be hidden too.
        with httpx.stream("GET", f"{s.url}/api/events?api%5Fkey=k-viewer", timeout=5.0) as r:
            assert r.status_code == 200
        assert httpx.post(f"{s.url}/mcp?api_key=k-agent", json={}, timeout=5.0).status_code == 401
        s.rpc("tools/call", {"name": "get_user", "arguments": {}})
    finally:
        s.stop()
    assert proxy.stdout is not None
    output = proxy.stdout.read().decode()
    assert "server.started" in output  # we are reading the real log
    for key in ("k-viewer", "k-agent", "wrong-key-value", "upstream-token"):
        assert key not in output
    if access_log:
        assert "/api/events?api_key=[redacted]" in output
        assert "/api/events?api%5Fkey=[redacted]" in output
    else:
        assert "/api/events" not in output
