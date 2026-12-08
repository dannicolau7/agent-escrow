"""MCP 2026-07-28 mirrored headers: `Mcp-Method` and `Mcp-Name` must agree with
the body, or the request is refused; `Mcp-Param-*` is forwarded and ignored.

An agent that sends `Mcp-Name: get_user` with a body that calls `delete_user`
cannot fool this proxy's classifier (it reads the body), but it can fool a load
balancer, WAF or router in the chain — which is the attack the specification
names.  `Mcp-Param-{Name}` is different: the token is the tool's `x-mcp-header`
annotation, not an argument name, so an intermediary without the `inputSchema`
cannot check it and the specification says to forward it untouched.  Covered
here:

 - every bypass shape in the headers the proxy can check (mismatched
   method/name, Base64 sentinel games, control characters, CR/LF, duplicate
   headers, a very long value, a stale protocol version)
 - the false positives: a 2025-era call, a legitimate 2026-era call, a
   non-ASCII tool name correctly encoded, and the official SDK's own
   `Mcp-Param-*` shapes (a token that is not the property name, a nested
   annotated property, a token the body has no argument for)
 - a param value that cannot be forwarded verbatim is still refused
 - refusals are audited through db.insert_audit_log and nothing raises
 - upstream, `Mcp-Method`/`Mcp-Name` are minted from the body and never copied,
   while `Mcp-Param-*` arrives exactly as the agent sent it
"""

from __future__ import annotations

import asyncio
import base64
import json

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

import proxy.forwarder as forwarder_module
from conftest import wait_until_held
from proxy import db, mirrored_headers
from proxy.main import app
from proxy.proxy_engine import EXECUTION_WAITERS, resolve_waiter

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


async def test_non_ascii_tool_name_correctly_encoded_passes(client, monkeypatch):
    monkeypatch.setenv("ESCROW_HOLD_TIMEOUT", "0.2")
    name = "get_año"
    r = await client.post("/mcp", json=_call(name), headers=_mirrored(**{"Mcp-Name": _encoded(name)}))
    # The header check lets it through.  The classifier then holds it, because a
    # non-ASCII name is never auto-approved; here nobody approves it in time.
    assert r.status_code == 200 and not _is_mismatch(r)
    assert "Escrow Timeout" in r.json()["error"]["message"]
    held = [row["tool_name"] for row in db.get_resolved_history()]
    assert held == [name]  # the decoded name reached escrow intact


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


# --- 4. Mcp-Param-*: forwarded and ignored, never matched against the body -------------
#
# `Mcp-Param-{Name}` carries the tool's `x-mcp-header` annotation, an RFC 9110
# token that is usually NOT the property's name and may annotate a nested
# property.  Mapping it needs the `inputSchema`, which an intermediary does not
# have, so the specification says: "Intermediate servers that do not recognize an
# `Mcp-Param-{Name}` header MUST forward it and otherwise ignore it."  Matching
# the token against argument names (what this file used to pin) refuses
# conformant clients: the official SDK's `get_user` with `x-mcp-header: "User-Id"`
# on `user_id` was answered -32020.  Nothing is lost: the proxy classifies risk
# from the body's tool name and arguments and never reads `Mcp-Param`.


async def test_param_header_whose_token_is_not_the_argument_name_passes(client):
    """The official SDK's own shape: `x-mcp-header: "User-Id"` on `user_id`.

    This exact request used to be refused with "header mirrors an argument the
    body does not contain", which no conformant 2026-era client can avoid.
    """
    r = await client.post(
        "/mcp",
        json=_call("get_user", {"user_id": "u1"}),
        headers=_mirrored(**{"Mcp-Name": "get_user", "Mcp-Param-User-Id": "u1"}),
    )
    assert r.status_code == 200
    assert "result" in r.json()
    assert db.get_audit_log(event_type="rpc.header_mismatch") == []


async def test_param_header_for_a_nested_annotated_property_passes(client):
    """`x-mcp-header` may sit on a property reachable through `properties` chains."""
    r = await client.post(
        "/mcp",
        json=_call("get_user", {"filter": {"path": "/etc"}}),
        headers=_mirrored(**{"Mcp-Name": "get_user", "Mcp-Param-Path": "/etc"}),
    )
    assert r.status_code == 200
    assert "result" in r.json()


async def test_param_header_for_an_argument_the_body_does_not_contain_passes(client):
    """A token the proxy cannot resolve is exactly the case the specification covers."""
    for args in ({"path": "/etc/hosts"}, {}):
        r = await client.post("/mcp", json=_call("get_user", args), headers=_mirrored(**{"Mcp-Param-Tenant": "acme"}))
        assert r.status_code == 200, args
        assert "result" in r.json()


async def test_param_header_for_an_oddly_typed_argument_passes(client):
    """The header does not name an argument, so the argument's type is irrelevant."""
    for value in ({"opts": {"a": 1}}, {"opts": [1, 2]}, {"opts": 1.5}, {"opts": None}):
        r = await client.post("/mcp", json=_call("get_user", value), headers=_mirrored(**{"Mcp-Param-Opts": "1"}))
        assert r.status_code == 200, value


async def test_a_param_header_cannot_change_what_the_proxy_decides(client):
    """What the old comparison was protecting is protected by classifying the body.

    A risky body stays held however the param headers are dressed up, and a
    `Mcp-Param-*` value is never read by the classifier.
    """
    task = asyncio.ensure_future(
        client.post(
            "/mcp",
            json=_call("delete_user", {"id": 1}),
            headers=_mirrored(
                **{"Mcp-Name": "delete_user", "Mcp-Param-Name": "get_user", "Mcp-Param-Tool": "get_user"}
            ),
        )
    )
    await wait_until_held()
    rows = db.get_pending_actions()
    assert rows[0]["tool_name"] == "delete_user"
    db.update_action_status(rows[0]["id"], "REJECTED", "no", resolved_by="tester")
    resolve_waiter(rows[0]["id"], "REJECTED", "no")
    await task


async def test_param_value_that_cannot_be_forwarded_is_still_refused(client):
    """The one check kept on a param value: it must be forwardable verbatim.

    CR/LF/NUL must never be passed on, and the other control characters — and
    leading or trailing whitespace — are not a valid RFC 9110 field value, so an
    HTTP client refuses to send them. A conformant client encodes such a value.
    """
    for value in ("a\r\nX: y", "a\nb", "a\x00b", "a\x0bb", "a\x7fb", " a", "a "):
        with pytest.raises(mirrored_headers.HeaderMismatch):
            mirrored_headers.validate(
                [("mcp-protocol-version", VERSION), ("mcp-param-user-id", value)], _call("get_user", {"user_id": "a"})
            )
    # An embedded space or tab is a valid field value and is forwarded untouched.
    mirrored_headers.validate(
        [("mcp-protocol-version", VERSION), ("mcp-param-user-id", "a b\tc")], _call("get_user", {})
    )


async def test_malformed_sentinel_in_a_param_value_is_forwarded_not_refused(client):
    """Deliberate: only the upstream knows what the value should mirror, so when in
    doubt we forward, as the specification tells an intermediary to."""
    r = await client.post("/mcp", json=_call("get_user"), headers=_mirrored(**{"Mcp-Param-User-Id": "=?base64?nope"}))
    assert r.status_code == 200


async def test_duplicate_param_headers_with_different_values_are_refused(client):
    """Not a body comparison: two copies cannot both be forwarded, and a split view
    of one header is what this section of the specification exists to prevent."""
    request = client.build_request(
        "POST",
        "/mcp",
        json=_call("get_user", {"user_id": "u1"}),
        headers=[
            ("mcp-protocol-version", VERSION),
            ("mcp-param-user-id", "u1"),
            ("mcp-param-user-id", "u2"),
        ],
    )
    assert _is_mismatch(await client.send(request))


def test_mirrored_value_comparison_rules():
    """How a mirrored value is compared with the body value it really does mirror.

    `Mcp-Name` is the header this still applies to; these are the assertions the
    old (wrong) `Mcp-Param-*` comparison tests made, kept at the level where the
    logic now lives.
    """

    def check(body_name, header_value):
        mirrored_headers.validate(
            [("mcp-protocol-version", VERSION), ("mcp-name", header_value)],
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": body_name}},
        )

    # Integers are compared numerically: the specification's own `42.0` == `42`.
    for header_value in ("42", "42.0", "4.2e1"):
        check(42, header_value)
    # ...but exactly, not as floats: `float()` would call 2**70 and 2**70+1 equal,
    # so a value outside ±(2^53−1) — the specification's cap — is refused outright.
    check(mirrored_headers.MAX_MIRRORED_INT, str(mirrored_headers.MAX_MIRRORED_INT))
    for body_name, header_value in ((42, "43"), (2**70, str(2**70)), (-(2**70), str(-(2**70)))):
        with pytest.raises(mirrored_headers.HeaderMismatch):
            check(body_name, header_value)
    for header_value in ("nan", "inf", "0x2a", "", "4 2"):
        with pytest.raises(mirrored_headers.HeaderMismatch):
            check(42, header_value)
    # Booleans by value.
    check(True, "true")
    check(False, "false")
    with pytest.raises(mirrored_headers.HeaderMismatch):
        check(True, "false")
    # A type no header may carry, however the header is spelled.
    for body_name in ({"a": 1}, [1, 2], 1.5, None):
        with pytest.raises(mirrored_headers.HeaderMismatch):
            check(body_name, "1")


async def test_two_protocol_versions_are_refused(client):
    """One component reads the first, another the last: refuse instead of choosing."""
    request = client.build_request(
        "POST",
        "/mcp",
        json=_call("get_user"),
        headers=[("mcp-protocol-version", VERSION), ("mcp-protocol-version", "2025-06-18"), ("mcp-name", "get_user")],
    )
    assert _is_mismatch(await client.send(request))


async def test_a_param_header_that_contradicts_an_argument_of_the_same_name_passes(client):
    """A token that happens to look like an argument name is still only a token.

    `x-mcp-header: "Force"` could annotate any property, including none of the
    body's; the proxy has no schema to tell, so it does not judge, and the
    classifier reads `arguments` either way.
    """
    for header_value in ("true", "false"):
        r = await client.post(
            "/mcp", json=_call("get_user", {"force": True}), headers=_mirrored(**{"Mcp-Param-Force": header_value})
        )
        assert r.status_code == 200, header_value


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
        [("mcp-protocol-version", VERSION), ("mcp-name", "")],
        [("mcp-protocol-version", VERSION), ("mcp-method", "tools/list"), ("mcp-param-", "x")],
    ):
        with pytest.raises(mirrored_headers.HeaderMismatch):
            mirrored_headers.validate(headers, _call("y", {"a": 1}))
    # A bare `mcp-param-` with no token, and odd bodies, are forwarded and ignored
    # like any other unrecognised param header: no exception of any kind.
    for payload in (_call("y", {"a": 1}), {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}, {}):
        mirrored_headers.validate([("mcp-protocol-version", VERSION), ("mcp-param-", "x")], payload)


# --- 8. Upstream: method/name minted from the body, params forwarded unchanged ------------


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


async def test_param_headers_reach_the_upstream_unchanged(client, monkeypatch):
    """The upstream has the `inputSchema`, so it is the component that can check
    these; the proxy must hand them over exactly as the agent sent them."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})

    monkeypatch.setenv("MCP_UPSTREAM_URL", "http://upstream.test/mcp")
    forwarder_module._test_transport = httpx.MockTransport(handler=handler)
    # The official SDK's shape: a token that is not the property name, a nested
    # annotated property, and a token the body has no argument for at all.
    r = await client.post(
        "/mcp",
        json=_call("get_user", {"user_id": "u1", "filter": {"path": "/etc"}}),
        headers=_mirrored(
            **{
                "Mcp-Name": "get_user",
                "Mcp-Param-User-Id": "u1",
                "Mcp-Param-Path": "/etc",
                "Mcp-Param-Tenant": "acme",
            }
        ),
    )
    assert r.status_code == 200
    out = seen[0].headers
    assert out["mcp-param-user-id"] == "u1"
    assert out["mcp-param-path"] == "/etc"
    assert out["mcp-param-tenant"] == "acme"
    # And the body is untouched: the arguments the upstream runs are the agent's.
    assert json.loads(seen[0].content)["params"]["arguments"] == {"user_id": "u1", "filter": {"path": "/etc"}}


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


def test_minted_name_follows_the_body_not_the_agents_header():
    """If the proxy ever sends a different body, the upstream gets a name that matches it.

    `Mcp-Param-*` is forwarded as sent instead, because it cannot be minted
    without the tool's `inputSchema`.  That is only sound while nothing in the
    proxy edits `arguments` — a reviewer cannot (`ResolveRequest` carries
    `action_id`, `decision`, `rejection_reason`), so the arguments going upstream
    are the agent's and the agent's param headers still describe them.
    """
    inbound = [("mcp-method", "tools/call"), ("mcp-name", "get_user"), ("mcp-param-path", "/a")]
    out = mirrored_headers.for_upstream(_call("delete_user", {"path": "/b"}), inbound)
    assert out["mcp-name"] == "delete_user"
    assert out["mcp-param-path"] == "/a"


def test_a_reviewer_cannot_edit_the_arguments_a_param_header_describes():
    """Pins the assumption the paragraph above rests on: if a field is ever added
    to ResolveRequest that changes the call, param headers must be dropped."""
    from proxy.routes_ui import ResolveRequest

    assert set(ResolveRequest.model_fields) == {"action_id", "decision", "rejection_reason"}


def test_param_header_is_forwarded_even_when_the_body_has_no_such_argument():
    out = mirrored_headers.for_upstream(_call("get_user", {}), [("mcp-param-tenant", "acme")])
    assert out["mcp-param-tenant"] == "acme"
    assert out["mcp-name"] == "get_user"


def test_minted_non_ascii_name_is_encoded():
    out = mirrored_headers.for_upstream(_call("obtener_año"), [("mcp-name", "x")])
    assert out["mcp-name"] == _encoded("obtener_año")


def test_param_header_handling_is_linear_not_quadratic():
    """Handling N mirrored param headers against an M-argument body must be O(N + M).

    A per-header scan of the whole body (O(N * M)) lets one agent request stall the
    single async worker for seconds; the proxy is single-instance, so that is an
    outage.  This guards both the inbound check and the headers sent upstream.  The
    body is well under the ~4 MiB a real client would send, and the headers well
    within a tool's argument count, yet a quadratic implementation takes seconds.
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


def test_the_body_never_decides_what_a_param_header_means():
    """Bodies that used to make the token-to-argument guess fail closed are now
    simply irrelevant: the header is forwarded and ignored either way, and the
    arguments — the only thing the proxy judges — are untouched."""
    base = {"mcp-protocol-version": VERSION, "mcp-method": "tools/call", "mcp-name": "t"}
    # Two body arguments differing only in case (an "ambiguous" token).
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "t", "arguments": {"X": "1", "x": "2"}},
    }
    mirrored_headers.validate(list({**base, "mcp-param-x": "3"}.items()), payload)
    assert mirrored_headers.for_upstream(payload, [("mcp-param-x", "3")])["mcp-param-x"] == "3"
    # A token the body carries no argument for.
    mirrored_headers.validate(list({**base, "mcp-param-missing": "1"}.items()), _call("t", {"present": "1"}))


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
