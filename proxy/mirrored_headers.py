"""Header/body validation for MCP revision 2026-07-28's mirrored headers.

From that revision a client copies parts of the JSON-RPC body into HTTP headers
on every POST: `Mcp-Method` (the `method`), `Mcp-Name` (`params.name`, or
`params.uri` for `resources/read`) and `Mcp-Param-{Name}` for any tool argument
the server annotated `x-mcp-header`.  The specification
(`basic/transports/streamable-http.mdx`) requires a server that reads the body to
**reject** a request whose headers disagree with it, with HTTP 400 and JSON-RPC
error `-32020` (`HeaderMismatch`), because a load balancer, WAF or router may be
routing on the header while the server executes the body.

AgentEscrow classifies risk from the body, so a header cannot fool *this*
proxy — but it can fool whatever sits in front of or behind it, so a
disagreement is treated as a bypass attempt: refused and audited, never ignored.

What is checked, and what is not:

* `Mcp-Method` and `Mcp-Name` are validated against the body.  The proxy knows
  exactly what they mirror (`method`, `params.name`/`params.uri`), so it can
  check them correctly, and they are what a router or load balancer would route
  on — `Mcp-Name: get_user` over a body calling `delete_user` is the bypass this
  module exists for.
* `Mcp-Param-{Name}` is **not** validated against the body, and must not be:
  `{Name}` is the tool's `x-mcp-header` annotation, an RFC 9110 token that is
  usually *not* the property's name (`x-mcp-header: "User-Id"` on `user_id`) and
  may annotate a nested property.  Mapping token to property needs the tool's
  `inputSchema`, which an intermediary does not have, so any guess at it
  false-refuses conformant clients.  The specification settles it: "Intermediate
  servers that do not recognize an `Mcp-Param-{Name}` header MUST forward it and
  otherwise ignore it."  The component that must check those headers is the
  upstream server, which has the schema.  Nothing is lost here: the proxy
  classifies risk from the body's tool name and arguments and never reads
  `Mcp-Param`, so a `Mcp-Param` disagreement cannot affect its own decision.

Two more deliberate choices:

* A request carrying no mirrored header at all is left alone, so every 2025-era
  client behaves exactly as before.
* Once a mirrored header *is* present, the request is refused unless
  `MCP-Protocol-Version` names a revision that requires this validation, as the
  specification tells intermediaries to do.  Otherwise an agent could send
  policy-bearing headers that nothing is obliged to check.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Iterable
from decimal import Decimal
from typing import Any

# The revision that introduced header/body validation.  Revisions are dates, so a
# plain lexicographic compare on YYYY-MM-DD orders them correctly; anything that is
# not exactly that shape is refused rather than guessed at.
MIRROR_VERSION = "2026-07-28"

METHOD_HEADER = "mcp-method"
NAME_HEADER = "mcp-name"
PARAM_PREFIX = "mcp-param-"
VERSION_HEADER = "mcp-protocol-version"

HEADER_MISMATCH = -32020

# The body field `Mcp-Name` mirrors, per method.  A method that is not here must not
# carry an `Mcp-Name` header.
_NAME_FIELD = {"tools/call": "name", "resources/read": "uri", "prompts/get": "name"}

# Base64 sentinel for values that cannot travel as plain ASCII.  The markers are
# lower-case and case-sensitive.
_SENTINEL_START = "=?base64?"
_SENTINEL_END = "?="

# Ours, not the specification's: a mirrored value is a tool name or a primitive
# argument, so anything longer is not a real one.
_MAX_HEADER_CHARS = 4096

# The specification's limit on an `x-mcp-header` integer.
MAX_MIRRORED_INT = 2**53 - 1


class HeaderMismatch(Exception):
    """A mirrored header disagrees with the body, or cannot be read.

    The message is safe to return to the agent: it names the header and the two
    values, which are a tool name or a mirrored argument, never a credential.
    """

    def __init__(self, message: str, header: str) -> None:
        super().__init__(message)
        self.header = header


def _decode(raw: str, header: str) -> str:
    """The value a header carries, with the `=?base64?…?=` sentinel decoded.

    The specification requires servers to decode before comparing, so a mismatch
    cannot be hidden behind Base64.  A sentinel that is not valid Base64, or does
    not decode to UTF-8, is a failure rather than a literal string.
    """
    if len(raw) > _MAX_HEADER_CHARS:
        raise HeaderMismatch(f"Header mismatch: {header} header value is too long", header)
    if not raw.startswith(_SENTINEL_START):
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
            raise HeaderMismatch(f"Header mismatch: {header} header value contains invalid characters", header)
        return raw
    if not raw.endswith(_SENTINEL_END) or len(raw) < len(_SENTINEL_START) + len(_SENTINEL_END):
        raise HeaderMismatch(f"Header mismatch: {header} header value is a malformed encoded value", header)
    encoded = raw[len(_SENTINEL_START) : -len(_SENTINEL_END)]
    try:
        decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise HeaderMismatch(f"Header mismatch: {header} header value is not a valid encoded value", header) from exc
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
        raise HeaderMismatch(f"Header mismatch: {header} header value contains invalid characters", header)
    return decoded


def _mismatch(header: str, got: str, expected: Any) -> HeaderMismatch:
    return HeaderMismatch(
        f"Header mismatch: {header} header value {got!r} does not match body value {expected!r}", header
    )


def _check_value(header: str, got: str, expected: Any) -> None:
    """Compare one decoded header value against the body value it mirrors.

    Only primitives can be mirrored (`x-mcp-header` is valid on integer, string
    and boolean only).  Integers are compared numerically, so `42.0` matches `42`;
    anything else — a float, an object, an array, null — is a failure, because a
    header claiming to mirror it is claiming something the specification forbids.
    """
    if isinstance(expected, bool):
        if got != ("true" if expected else "false"):
            raise _mismatch(header, got, expected)
        return
    if isinstance(expected, int):
        # The specification caps a mirrored integer at ±(2^53−1); refuse rather
        # than compare one that is out of range.  Decimal, not float: float()
        # would call 2**70 and 2**70+1 the same number.
        if abs(expected) > MAX_MIRRORED_INT:
            raise HeaderMismatch(
                f"Header mismatch: {header} header mirrors an integer outside the range a header may carry", header
            )
        try:
            number = Decimal(got)
        except (ArithmeticError, ValueError) as exc:
            raise _mismatch(header, got, expected) from exc
        if not number.is_finite() or number != Decimal(expected):
            raise _mismatch(header, got, expected)
        return
    if isinstance(expected, str):
        if got != expected:
            raise _mismatch(header, got, expected)
        return
    raise HeaderMismatch(
        f"Header mismatch: {header} header mirrors a value of type {type(expected).__name__}, "
        "which cannot be carried in a header",
        header,
    )


def mirrored_names(headers: Iterable[tuple[str, str]]) -> list[str]:
    """The mirrored headers present, lower-cased, duplicates included."""
    found = []
    for name, _ in headers:
        lower = name.lower()
        if lower in (METHOD_HEADER, NAME_HEADER) or lower.startswith(PARAM_PREFIX):
            found.append(lower)
    return found


def _single(headers: Iterable[tuple[str, str]]) -> dict[str, str]:
    """Mirrored headers as one mapping, refusing a header sent twice with two values.

    Duplicates are how a request can mean one thing to a proxy that reads the
    first copy and another to one that reads the last.
    """
    seen: dict[str, str] = {}
    for name, value in headers:
        lower = name.lower()
        if lower not in (METHOD_HEADER, NAME_HEADER) and not lower.startswith(PARAM_PREFIX):
            continue
        if lower in seen and seen[lower] != value:
            raise HeaderMismatch(
                f"Header mismatch: {lower} header was sent more than once with different values", lower
            )
        seen[lower] = value
    return seen


def _check_forwardable(header: str, raw: str) -> None:
    """Refuse an `Mcp-Param-*` value that cannot be forwarded verbatim.

    This is the *only* check kept on a param value, and it is not a comparison
    with the body: it is about the bytes the proxy is obliged to pass on.  A
    value carrying CR, LF or NUL must never be passed on (that is header
    splitting), and the other control characters — and leading or trailing
    whitespace — are not a valid RFC 9110 field value either, so an HTTP client
    refuses to send them: forwarding such a value would fail inside the proxy
    rather than at the server that can judge it.  The specification lists "a
    header value containing invalid characters" as a validation failure, so this
    is a refusal the specification allows an intermediary to make, and a
    conformant client never triggers it: it encodes such a value with the
    `=?base64?…?=` sentinel instead.

    Everything else about a param value is forwarded and ignored, including a
    malformed sentinel.  A malformed sentinel is a client bug, but only the
    upstream knows what the value was supposed to mirror, and the specification
    tells an intermediary that does not recognise the header to forward it: when
    in doubt, forward.
    """
    if raw != raw.strip(" \t"):
        raise HeaderMismatch(
            f"Header mismatch: {header} header value has leading or trailing whitespace, "
            "which cannot be forwarded (encode it with =?base64?…?=)",
            header,
        )
    if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in raw):
        raise HeaderMismatch(f"Header mismatch: {header} header value contains invalid characters", header)


def _check_version(headers: Iterable[tuple[str, str]]) -> None:
    """Refuse a mirrored request whose protocol version does not require this check.

    Revisions are dates, so a lexicographic compare on `YYYY-MM-DD` orders them;
    a value that is not exactly that shape, absent, or sent twice with two
    different values is refused instead of being interpreted.
    """
    versions = {value for name, value in headers if name.lower() == VERSION_HEADER}
    if len(versions) > 1:
        raise HeaderMismatch(
            "Header mismatch: MCP-Protocol-Version was sent more than once with different values", VERSION_HEADER
        )
    version = next(iter(versions), "")
    shaped = len(version) == 10 and version[4] == version[7] == "-" and version.replace("-", "").isdigit()
    if not shaped or version < MIRROR_VERSION:
        raise HeaderMismatch(
            f"Header mismatch: mirrored headers were sent but MCP-Protocol-Version is {version or 'absent'}, "
            f"which does not require header/body validation (expected {MIRROR_VERSION} or later)",
            VERSION_HEADER,
        )


def validate(headers: Iterable[tuple[str, str]], payload: dict[str, Any]) -> None:
    """Raise HeaderMismatch if a mirrored header disagrees with `payload`.

    `headers` is every header pair of the request, duplicates included.  A request
    with no mirrored header passes untouched.
    """
    pairs = list(headers)
    present = _single(pairs)
    if not present:
        return
    _check_version(pairs)

    method = payload.get("method")
    if METHOD_HEADER in present:
        got = _decode(present[METHOD_HEADER], METHOD_HEADER)
        # Method names are case-sensitive as header *values*.
        if got != method:
            raise _mismatch(METHOD_HEADER, got, method)

    params = payload.get("params")
    if NAME_HEADER in present:
        got = _decode(present[NAME_HEADER], NAME_HEADER)
        field = _NAME_FIELD.get(method) if isinstance(method, str) else None
        if field is None:
            raise HeaderMismatch(
                f"Header mismatch: {NAME_HEADER} header is not defined for method {method!r}", NAME_HEADER
            )
        if not isinstance(params, dict):
            raise HeaderMismatch(f"Header mismatch: {NAME_HEADER} header was sent with no params", NAME_HEADER)
        _check_value(NAME_HEADER, got, params.get(field))

    # `Mcp-Param-*`: forwarded and ignored, never compared with the body — the
    # token in the header name comes from the tool's `x-mcp-header` annotation and
    # cannot be mapped to a property without the `inputSchema` (see this module's
    # docstring).  Only the value's forwardability is checked, in a single pass, so
    # N headers cost O(N).
    for header in sorted(present):
        if header.startswith(PARAM_PREFIX):
            _check_forwardable(header, present[header])


def for_upstream(payload: dict[str, Any], inbound: Iterable[tuple[str, str]]) -> dict[str, str]:
    """The mirrored headers to send upstream with `payload`.

    `Mcp-Method` and `Mcp-Name` are **minted** from the body the proxy is actually
    sending, never copied from the agent's request, so the upstream cannot be
    handed a header that disagrees with the body it is given (it would answer
    -32020 itself, and rightly).  The proxy can do that because it knows what
    those two headers mirror.

    `Mcp-Param-*` headers are **forwarded unchanged**, as the specification
    requires of an intermediary that does not recognise them.  They cannot be
    minted: the token in the header name comes from the tool's `x-mcp-header`
    annotation, and without the `inputSchema` there is no way to know which
    property — possibly nested — it belongs to.  Forwarding the agent's header is
    nevertheless safe today because a reviewer cannot edit arguments
    (`ResolveRequest` carries only `action_id`, `decision` and
    `rejection_reason`), so the body that goes upstream carries exactly the
    arguments the agent sent and the inbound param headers still describe it.  If
    that ever stops being true — if anything in the proxy edits `arguments` —
    forwarding becomes wrong and re-minting is impossible without the schema, so
    the param headers must then be **dropped** rather than minted.

    Only sent when the inbound request was itself mirrored: a 2025-era request
    goes upstream exactly as it does today.
    """
    inbound_pairs = list(inbound)
    try:
        present = _single(inbound_pairs)
    except HeaderMismatch:
        return {}
    if not present:
        return {}

    out: dict[str, str] = {}
    method = payload.get("method")
    if isinstance(method, str):
        out[METHOD_HEADER] = _encode(method)
    params = payload.get("params")
    field = _NAME_FIELD.get(method) if isinstance(method, str) else None
    if field and isinstance(params, dict) and isinstance(params.get(field), str):
        out[NAME_HEADER] = _encode(params[field])
    for header, value in present.items():
        if header.startswith(PARAM_PREFIX):
            out[header] = value  # unchanged, as the specification requires
    return out


def _encode(value: str) -> str:
    """A value as a header, using the `=?base64?…?=` sentinel when it must."""
    needs_encoding = (
        value != value.strip()
        or value.startswith(_SENTINEL_START)
        or any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in value)
    )
    if not needs_encoding:
        return value
    return _SENTINEL_START + base64.b64encode(value.encode("utf-8")).decode("ascii") + _SENTINEL_END
