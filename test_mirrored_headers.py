"""MCP 2026-07-28 mirrored headers: the header must agree with the body, or the
request is refused.

An agent that sends `Mcp-Name: get_user` with a body that calls `delete_user`
cannot fool this proxy's classifier (it reads the body), but it can fool a load
balancer, WAF or router in the chain — which is the attack the specification
names.  Covered here:

 - every bypass shape (mismatched method/name, Base64 sentinel games, control
   characters, CR/LF, a header for an absent or wrongly-typed argument,
   duplicate headers, a very long value, a stale protocol version)
 - the false positives: a 2025-era call, a legitimate 2026-era call, a
   non-ASCII tool name correctly encoded, numerically equal integers
 - refusals are audited through db.insert_audit_log and nothing raises
 - the headers sent upstream are minted from the body, never copied
"""

from __future__ import annotations

import asyncio
import base64

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

import proxy.forwarder as forwarder_module
from proxy import db, mirrored_headers
from proxy.main import app
from proxy.proxy_engine import EXECUTION_WAITERS

VERSION = mirrored_headers.MIRROR_VERSION


@pytest_asyncio.fixture
async def client(tmp_path):
    db.DB_PATH = tmp_path / "mirrored.db"
    db._conn = None
    EXECUTION_WAITERS.clear()
    db.init_db()
    forwarder_module._test_transport = None
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    EXECUTION_WAITERS.clear()
    forwarder_module._test_transport = None
    db._conn = None


def _call(name: str, args: dict | None = None, rpc_id: int = 1) -> dict:
    return {"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}


def _encoded(value: str) -> str:
    return "=?base64?" + base64.b64encode(value.encode()).decode() + "?="


def _mirrored(**extra: str) -> dict[str, str]:
    return {"MCP-Protocol-Version": VERSION, **extra}


def _is_mismatch(response) -> bool:
    return response.status_code == 400 and response.json()["error"]["code"] == -32020


# --- 1. The bypass the specification names ---------------------------------------


async def test_name_header_disagreeing_with_body_is_refused(client):
    r = await client.post("/mcp", json=_call("delete_user", {"id": 1}), headers=_mirrored(**{"Mcp-Name": "get_user"}))
    assert _is_mismatch(r)
    assert "Mcp-Name" in r.json()["error"]["message"] or "mcp-name" in r.json()["error"]["message"]
    # Nothing was held and nothing ran.
    assert db.get_pending_actions() == []


async def test_refusal_is_audited(client):
    await client.post("/mcp", json=_call("delete_user"), headers=_mirrored(**{"Mcp-Name": "get_user"}))
    rows = db.get_audit_log(event_type="rpc.header_mismatch")
    assert len(rows) == 1


async def test_method_header_mismatch_is_refused(client):
    r = await client.post("/mcp", json=_call("get_user"), headers=_mirrored(**{"Mcp-Method": "tools/list"}))
    assert _is_mismatch(r)


async def test_method_value_case_difference_is_refused(client):
    """Method names are case-sensitive as header values."""
    r = await client.post("/mcp", json=_call("get_user"), headers=_mirrored(**{"Mcp-Method": "Tools/Call"}))
    assert _is_mismatch(r)


async def test_header_name_case_does_not_matter(client):
    r = await client.post("/mcp", json=_call("get_user"), headers=_mirrored(**{"MCP-METHOD": "tools/call"}))
    assert r.status_code == 200
    assert "result" in r.json()


# --- 2. The Base64 sentinel --------------------------------------------------------


async def test_name_that_differs_only_after_decoding_is_refused(client):
    r = await client.post("/mcp", json=_call("delete_user"), headers=_mirrored(**{"Mcp-Name": _encoded("get_user")}))
    assert _is_mismatch(r)


async def test_sentinel_that_is_not_base64_is_refused(client):
    r = await client.post("/mcp", json=_call("get_user"), headers=_mirrored(**{"Mcp-Name": "=?base64?not!b64?="}))
    assert _is_mismatch(r)


async def test_sentinel_that_is_not_utf8_is_refused(client):
    bad = base64.b64encode(b"\xff\xfe").decode()
    r = await client.post("/mcp", json=_call("get_user"), headers=_mirrored(**{"Mcp-Name": f"=?base64?{bad}?="}))
    assert _is_mismatch(r)


async def test_unterminated_sentinel_is_refused(client):
    r = await client.post("/mcp", json=_call("get_user"), headers=_mirrored(**{"Mcp-Name": "=?base64?Z2V0X3VzZXI="}))
    assert _is_mismatch(r)


async def test_non_ascii_tool_name_correctly_encoded_passes(client):
    name = "get_año"  # a read verb, so it does not need a reviewer
    r = await client.post("/mcp", json=_call(name), headers=_mirrored(**{"Mcp-Name": _encoded(name)}))
    assert r.status_code == 200
    assert "result" in r.json()


async def test_sentinel_markers_are_case_sensitive(client):
    """`=?BASE64?…?=` is not the sentinel, so it is compared literally and fails."""
    upper = "=?BASE64?" + base64.b64encode(b"get_user").decode() + "?="
    r = await client.post("/mcp", json=_call("get_user"), headers=_mirrored(**{"Mcp-Name": upper}))
    assert _is_mismatch(r)


# --- 3. Bad characters and injection ------------------------------------------------


async def test_control_character_in_encoded_value_is_refused(client):
    r = await client.post("/mcp", json=_call("get_user"), headers=_mirrored(**{"Mcp-Name": _encoded("get_user\x00")}))
    assert _is_mismatch(r)


async def test_crlf_in_encoded_value_is_refused(client):
    r = await client.post(
        "/mcp",
        json=_call("get_user"),
        headers=_mirrored(**{"Mcp-Name": _encoded("get_user\r\nMcp-Name: delete_user")}),
    )
    assert _is_mismatch(r)


def test_raw_crlf_in_a_header_value_never_reaches_the_body_check():
    """A raw CR/LF value is a failure, not a split header, however it arrives."""
    with pytest.raises(mirrored_headers.HeaderMismatch):
        mirrored_headers.validate(
            [("mcp-protocol-version", VERSION), ("mcp-name", "get_user\r\nX: y")], _call("get_user")
        )


async def test_very_long_header_value_is_refused(client):
    r = await client.post("/mcp", json=_call("get_user"), headers=_mirrored(**{"Mcp-Name": "a" * 9000}))
    assert _is_mismatch(r)


# --- 4. Mcp-Param-* ------------------------------------------------------------------


async def test_param_header_matching_the_argument_passes(client):
    r = await client.post(
        "/mcp",
        json=_call("get_user", {"path": "/etc/hosts"}),
        headers=_mirrored(**{"Mcp-Name": "get_user", "Mcp-Param-Path": "/etc/hosts"}),
    )
    assert r.status_code == 200
    assert "result" in r.json()


async def test_param_header_disagreeing_with_the_argument_is_refused(client):
    r = await client.post(
        "/mcp",
        json=_call("get_user", {"path": "/etc/hosts"}),
        headers=_mirrored(**{"Mcp-Param-Path": "/tmp/safe"}),
    )
    assert _is_mismatch(r)


async def test_param_header_for_an_absent_argument_is_refused(client):
    r = await client.post(
        "/mcp", json=_call("get_user", {"path": "/etc/hosts"}), headers=_mirrored(**{"Mcp-Param-Other": "x"})
    )
    assert _is_mismatch(r)


async def test_unknown_param_header_with_no_arguments_at_all_is_refused(client):
    r = await client.post("/mcp", json=_call("get_user"), headers=_mirrored(**{"Mcp-Param-Tenant": "acme"}))
    assert _is_mismatch(r)


async def test_param_header_for_a_wrongly_typed_argument_is_refused(client):
    """`x-mcp-header` is valid on integer, string and boolean only."""
    for value in ({"opts": {"a": 1}}, {"opts": [1, 2]}, {"opts": 1.5}, {"opts": None}):
        r = await client.post("/mcp", json=_call("get_user", value), headers=_mirrored(**{"Mcp-Param-Opts": "1"}))
        assert _is_mismatch(r), value


async def test_numerically_equal_integer_passes(client):
    """The specification compares integer parameters numerically: 42.0 == 42."""
    for header_value in ("42", "42.0", "4.2e1"):
        r = await client.post(
            "/mcp", json=_call("get_user", {"count": 42}), headers=_mirrored(**{"Mcp-Param-Count": header_value})
        )
        assert r.status_code == 200, header_value


async def test_integer_that_differs_numerically_is_refused(client):
    r = await client.post("/mcp", json=_call("get_user", {"count": 42}), headers=_mirrored(**{"Mcp-Param-Count": "43"}))
    assert _is_mismatch(r)


async def test_integer_comparison_is_exact_not_floating_point(client):
    """`float()` would call 2**70 and 2**70+1 the same number, so the range is enforced."""
    r = await client.post(
        "/mcp", json=_call("get_user", {"count": 2**70}), headers=_mirrored(**{"Mcp-Param-Count": str(2**70)})
    )
    assert _is_mismatch(r)
    inside = await client.post(
        "/mcp",
        json=_call("get_user", {"count": mirrored_headers.MAX_MIRRORED_INT}),
        headers=_mirrored(**{"Mcp-Param-Count": str(mirrored_headers.MAX_MIRRORED_INT)}),
    )
    assert inside.status_code == 200


async def test_non_numeric_integer_header_is_refused(client):
    for header_value in ("nan", "inf", "0x2a", "", "4 2"):
        r = await client.post(
            "/mcp", json=_call("get_user", {"count": 42}), headers=_mirrored(**{"Mcp-Param-Count": header_value})
        )
        assert _is_mismatch(r), header_value


async def test_two_protocol_versions_are_refused(client):
    """One component reads the first, another the last: refuse instead of choosing."""
    request = client.build_request(
        "POST",
        "/mcp",
        json=_call("get_user"),
        headers=[("mcp-protocol-version", VERSION), ("mcp-protocol-version", "2025-06-18"), ("mcp-name", "get_user")],
    )
    assert _is_mismatch(await client.send(request))


async def test_boolean_argument_is_compared_by_value(client):
    ok = await client.post(
        "/mcp", json=_call("get_user", {"force": True}), headers=_mirrored(**{"Mcp-Param-Force": "true"})
    )
    assert ok.status_code == 200
    bad = await client.post(
        "/mcp", json=_call("get_user", {"force": True}), headers=_mirrored(**{"Mcp-Param-Force": "false"})
    )
    assert _is_mismatch(bad)


async def test_padded_value_is_refused(client):
    """A padded value must travel encoded, so a space here is a real disagreement."""
    r = await client.post("/mcp", json=_call("get_user"), headers=_mirrored(**{"Mcp-Name": " get_user "}))
    assert _is_mismatch(r)


# --- 5. Duplicate headers, versions, notifications -----------------------------------


async def test_duplicate_headers_with_different_values_are_refused(client):
    """Two copies mean one thing to a proxy reading the first and another to one
    reading the last, so the request is refused rather than resolved."""
    request = client.build_request(
        "POST",
        "/mcp",
        json=_call("get_user"),
        headers=[("mcp-protocol-version", VERSION), ("mcp-name", "get_user"), ("mcp-name", "delete_user")],
    )
    r = await client.send(request)
    assert _is_mismatch(r)


async def test_duplicate_headers_with_the_same_value_pass(client):
    request = client.build_request(
        "POST",
        "/mcp",
        json=_call("get_user"),
        headers=[("mcp-protocol-version", VERSION), ("mcp-name", "get_user"), ("mcp-name", "get_user")],
    )
    r = await client.send(request)
    assert r.status_code == 200


async def test_mirrored_header_without_a_protocol_version_is_refused(client):
    """Fail closed: a header nothing is obliged to validate is not trusted or ignored."""
    r = await client.post("/mcp", json=_call("get_user"), headers={"Mcp-Name": "get_user"})
    assert _is_mismatch(r)


async def test_mirrored_header_on_an_older_protocol_version_is_refused(client):
    r = await client.post(
        "/mcp", json=_call("get_user"), headers={"MCP-Protocol-Version": "2025-06-18", "Mcp-Name": "get_user"}
    )
    assert _is_mismatch(r)


async def test_a_later_protocol_version_is_accepted(client):
    r = await client.post(
        "/mcp", json=_call("get_user"), headers={"MCP-Protocol-Version": "2027-01-01", "Mcp-Name": "get_user"}
    )
    assert r.status_code == 200


async def test_malformed_protocol_version_is_refused(client):
    for version in ("draft", "latest", "2026-7-28", ""):
        r = await client.post(
            "/mcp", json=_call("get_user"), headers={"MCP-Protocol-Version": version, "Mcp-Name": "get_user"}
        )
        assert _is_mismatch(r), version


async def test_mirrored_header_on_a_notification_is_still_checked(client):
    """The revision leaves notification headers undefined, so we fail closed."""
    note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    r = await client.post("/mcp", json=note, headers=_mirrored(**{"Mcp-Method": "tools/call"}))
    assert _is_mismatch(r)
    assert r.json()["id"] is None


async def test_name_header_on_a_method_that_does_not_mirror_it_is_refused(client):
    r = await client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        headers=_mirrored(**{"Mcp-Method": "tools/list", "Mcp-Name": "anything"}),
    )
    assert _is_mismatch(r)


async def test_resources_read_mirrors_the_uri(client):
    body = {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "file:///a"}}
    ok = await client.post("/mcp", json=body, headers=_mirrored(**{"Mcp-Name": "file:///a"}))
    assert ok.status_code == 200
    bad = await client.post("/mcp", json=body, headers=_mirrored(**{"Mcp-Name": "file:///b"}))
    assert _is_mismatch(bad)


# --- 6. No mirrored headers: nothing changes -------------------------------------------


async def test_ordinary_2025_era_call_is_untouched(client):
    """Every client today: no mirrored headers, so no validation, held as before."""
    task = asyncio.ensure_future(
        client.post(
            "/mcp",
            json=_call("delete_user", {"id": 1}),
            headers={"MCP-Protocol-Version": "2025-06-18", "Mcp-Session-Id": "s1"},
        )
    )
    for _ in range(200):
        rows = db.get_pending_actions()
        if rows:
            break
        await asyncio.sleep(0.01)
    assert rows, "the call was not held"
    db.update_action_status(rows[0]["id"], "REJECTED", "no", resolved_by="tester")
    from proxy.proxy_engine import resolve_waiter

    resolve_waiter(rows[0]["id"], "REJECTED", "no")
    r = await task
    assert r.status_code == 200
    assert db.get_audit_log(event_type="rpc.header_mismatch") == []


async def test_legitimate_2026_era_call_whose_headers_agree_passes(client):
    r = await client.post(
        "/mcp",
        json=_call("get_user", {"id": 7, "verbose": True, "path": "/a"}),
        headers=_mirrored(
            **{
                "Mcp-Method": "tools/call",
                "Mcp-Name": "get_user",
                "Mcp-Param-Id": "7",
                "Mcp-Param-Verbose": "true",
                "Mcp-Param-Path": "/a",
            }
        ),
    )
    assert r.status_code == 200
    assert "result" in r.json()
    assert db.get_audit_log(event_type="rpc.header_mismatch") == []


# --- 7. Nothing an agent sends raises ----------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": None},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": 5}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "x", "arguments": "nope"}},
        {"jsonrpc": "2.0", "id": 1, "method": 7},
    ],
)
async def test_odd_bodies_with_mirrored_headers_never_raise(client, payload):
    r = await client.post("/mcp", json=payload, headers=_mirrored(**{"Mcp-Method": "tools/call", "Mcp-Param-X": "1"}))
    assert r.status_code in (200, 400)
    assert "error" in r.json()


def test_validate_never_raises_anything_but_header_mismatch():
    for headers in (
        [("mcp-name", "x")],
        [("mcp-protocol-version", VERSION), ("mcp-param-", "x")],
        [("mcp-protocol-version", VERSION), ("mcp-name", "")],
    ):
        with pytest.raises(mirrored_headers.HeaderMismatch):
            mirrored_headers.validate(headers, _call("y", {"a": 1}))


# --- 8. What goes upstream is minted from the body ----------------------------------------


async def test_upstream_headers_are_minted_from_the_body(client, monkeypatch):
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})

    monkeypatch.setenv("MCP_UPSTREAM_URL", "http://upstream.test/mcp")
    forwarder_module._test_transport = httpx.MockTransport(handler=handler)
    r = await client.post(
        "/mcp",
        json=_call("get_user", {"path": "/a"}),
        headers=_mirrored(**{"Mcp-Method": "tools/call", "Mcp-Name": "get_user", "Mcp-Param-Path": "/a"}),
    )
    assert r.status_code == 200
    out = seen[0].headers
    assert out["mcp-method"] == "tools/call"
    assert out["mcp-name"] == "get_user"
    assert out["mcp-param-path"] == "/a"


async def test_a_2025_era_call_sends_no_mirrored_headers_upstream(client, monkeypatch):
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})

    monkeypatch.setenv("MCP_UPSTREAM_URL", "http://upstream.test/mcp")
    forwarder_module._test_transport = httpx.MockTransport(handler=handler)
    await client.post("/mcp", json=_call("get_user"), headers={"MCP-Protocol-Version": "2025-06-18"})
    assert "mcp-method" not in seen[0].headers
    assert "mcp-name" not in seen[0].headers


def test_mirrored_headers_are_never_copied_verbatim():
    """The forwarder's passthrough list must not carry a mirrored header."""
    for header in forwarder_module._PASSTHROUGH_REQUEST_HEADERS:
        assert header not in ("mcp-method", "mcp-name")
        assert not header.startswith("mcp-param-")


def test_minted_headers_follow_the_body_not_the_agents_header():
    """If the proxy ever sends a different body, the upstream gets headers that match it."""
    inbound = [("mcp-method", "tools/call"), ("mcp-name", "get_user"), ("mcp-param-path", "/a")]
    out = mirrored_headers.for_upstream(_call("delete_user", {"path": "/b"}), inbound)
    assert out["mcp-name"] == "delete_user"
    assert out["mcp-param-path"] == "/b"


def test_minted_param_header_is_dropped_when_the_body_has_no_such_argument():
    out = mirrored_headers.for_upstream(_call("get_user", {}), [("mcp-param-tenant", "acme")])
    assert "mcp-param-tenant" not in out
    assert out["mcp-name"] == "get_user"


def test_minted_non_ascii_name_is_encoded():
    out = mirrored_headers.for_upstream(_call("obtener_año"), [("mcp-name", "x")])
    assert out["mcp-name"] == _encoded("obtener_año")


def test_param_header_matching_is_linear_not_quadratic():
    """Matching N mirrored param headers against an M-argument body must be O(N + M).

    A per-header scan of the whole body (O(N * M)) lets one agent request stall the
    single async worker for seconds; the proxy is single-instance, so that is an
    outage.  This guards both the inbound check and the upstream mint.  The body is
    well under the ~4 MiB a real client would send, and the headers well within a
    tool's argument count, yet a quadratic implementation takes seconds here.
    """
    import time

    n = 1500
    args = {f"a{i}": "v" for i in range(n)}
    headers = [("mcp-protocol-version", VERSION), ("mcp-method", "tools/call"), ("mcp-name", "t")]
    headers += [(f"mcp-param-a{i}", "v") for i in range(n)]
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t", "arguments": args}}

    start = time.perf_counter()
    mirrored_headers.validate(headers, payload)
    mirrored_headers.for_upstream(payload, headers)
    elapsed = time.perf_counter() - start
    # Linear is milliseconds; the old quadratic is ~hundreds of ms at n=1500 and
    # grows with n*n.  One second is a wide margin that still fails a scan.
    assert elapsed < 1.0, f"param-header matching took {elapsed:.2f}s for n={n}; likely quadratic"


def test_param_header_ambiguous_or_absent_argument_still_fails_closed():
    """The linear index must keep the fail-closed semantics of the per-header scan."""
    base = {"mcp-protocol-version": VERSION, "mcp-method": "tools/call", "mcp-name": "t"}
    # Two body arguments differing only in case: the header is ambiguous.
    ambiguous = {**base, "mcp-param-x": "1"}
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "t", "arguments": {"X": "1", "x": "1"}},
    }
    with pytest.raises(mirrored_headers.HeaderMismatch):
        mirrored_headers.validate(list(ambiguous.items()), payload)
    # A param header whose argument the body does not carry is refused.
    absent = {**base, "mcp-param-missing": "1"}
    with pytest.raises(mirrored_headers.HeaderMismatch):
        mirrored_headers.validate(list(absent.items()), _call("t", {"present": "1"}))
    # And an ambiguous argument is dropped (not forwarded) when minting upstream.
    out = mirrored_headers.for_upstream(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t", "arguments": {"X": "1", "x": "1"}}},
        [("mcp-param-x", "1")],
    )
    assert "mcp-param-x" not in out


# --- 9. The approved subject is everything that will run -----------------------------------


async def test_extra_inputs_are_recorded_with_a_held_action(client):
    payload = _call("delete_user", {"id": 1})
    payload["params"]["inputResponses"] = [{"value": "yes"}]
    payload["params"]["requestState"] = "opaque-blob"
    task = asyncio.ensure_future(
        client.post("/mcp", json=payload, headers=_mirrored(**{"Mcp-Name": "delete_user", "Mcp-Param-Id": "1"}))
    )
    rows = []
    for _ in range(200):
        rows = db.get_pending_actions()
        if rows:
            break
        await asyncio.sleep(0.01)
    assert rows, "the call was not held"
    extra = rows[0]["extra_inputs"]
    assert extra["inputResponses"] == [{"value": "yes"}]
    assert extra["requestState"] == "opaque-blob"
    assert extra["mirrored_param_headers"] == ["mcp-param-id"]
    created = db.get_audit_log(event_type="action.created")
    assert created[0]["detail"]["extra_inputs"]["requestState"] == "opaque-blob"

    from proxy.proxy_engine import resolve_waiter

    db.update_action_status(rows[0]["id"], "REJECTED", "no", resolved_by="tester")
    resolve_waiter(rows[0]["id"], "REJECTED", "no")
    await task


async def test_a_call_carrying_unclassified_input_is_never_auto_approved(client):
    """Fail closed: the classifier only reads `arguments`."""
    payload = _call("get_user", {"id": 1})
    payload["params"]["inputResponses"] = [{"value": "yes"}]
    task = asyncio.ensure_future(client.post("/mcp", json=payload))
    rows = []
    for _ in range(200):
        rows = db.get_pending_actions()
        if rows:
            break
        await asyncio.sleep(0.01)
    assert rows, "a call carrying inputResponses was auto-approved"

    from proxy.proxy_engine import resolve_waiter

    db.update_action_status(rows[0]["id"], "REJECTED", "no", resolved_by="tester")
    resolve_waiter(rows[0]["id"], "REJECTED", "no")
    await task


async def test_rows_stored_before_extra_inputs_existed_still_load(client):
    """A row written by the previous version has no extra_inputs column value."""
    db.insert_action(
        action_id="act_old",
        rpc_id="1",
        tool_name="delete_user",
        category="GENERIC_WRITE",
        risk_level="HIGH",
        reason="r",
        args={"id": 1},
    )
    assert db.get_action("act_old") is not None  # the raw row still reads
    row = next(r for r in db.get_pending_actions() if r["id"] == "act_old")
    assert row["extra_inputs"] == {}  # the reviewer API sees no extra inputs
    assert row["raw_arguments"] == {"id": 1}
