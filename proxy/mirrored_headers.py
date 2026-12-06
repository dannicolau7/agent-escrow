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

Two deliberate choices:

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


def _fold_arguments(arguments: dict[str, Any]) -> dict[str, str | None]:
    """Case-fold the argument names once: lower-case name -> the one real key, or
    None when two keys collide case-insensitively (ambiguous, fails closed).

    Built in a single pass so matching N `Mcp-Param-*` headers against an
    M-argument body is O(N + M), not O(N * M): a body can carry attacker-chosen
    arguments and a request attacker-chosen headers, and the proxy is a single
    async worker, so a per-header scan of the whole body is a denial-of-service
    lever (one request stalls every other).
    """
    folded: dict[str, str | None] = {}
    for key in arguments:
        lower = key.lower()
        folded[lower] = None if lower in folded else key
    return folded


def _argument(arguments: dict[str, Any], folded: dict[str, str | None], suffix: str, header: str) -> Any:
    """The argument an `Mcp-Param-{Name}` header names.

    Header names are case-insensitive and `x-mcp-header` names are unique
    case-insensitively within an `inputSchema`, so the match is case-insensitive —
    but if the body happens to hold two arguments that differ only in case the
    header is ambiguous, which fails closed.  `folded` is `_fold_arguments(arguments)`.
    """
    if suffix not in folded:
        raise HeaderMismatch(f"Header mismatch: {header} header mirrors an argument the body does not contain", header)
    key = folded[suffix]
    if key is None:
        raise HeaderMismatch(f"Header mismatch: {header} header matches more than one argument", header)
    return arguments[key]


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

    param_headers = {k: v for k, v in present.items() if k.startswith(PARAM_PREFIX)}
    if not param_headers:
        return
    arguments = params.get("arguments") if isinstance(params, dict) else None
    if not isinstance(arguments, dict):
        raise HeaderMismatch(
            f"Header mismatch: {sorted(param_headers)[0]} header was sent with no tool arguments",
            sorted(param_headers)[0],
        )
    folded = _fold_arguments(arguments)
    for header in sorted(param_headers):
        got = _decode(param_headers[header], header)
        _check_value(header, got, _argument(arguments, folded, header[len(PARAM_PREFIX) :], header))


def for_upstream(payload: dict[str, Any], inbound: Iterable[tuple[str, str]]) -> dict[str, str]:
    """The mirrored headers to send upstream with `payload`.

    Computed from the body the proxy is actually sending, never copied from the
    agent's request, so the upstream cannot be handed a header that disagrees with
    the body it is given (it would answer -32020 itself, and rightly).

    Only minted when the inbound request was itself mirrored: a 2025-era request
    goes upstream exactly as it does today.  Unrecognised `Mcp-Param-*` headers
    are forwarded, as the specification requires of intermediaries, but only in
    the form that matches the body being sent — their value is taken from the
    body's arguments, not from the agent's header.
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
    arguments = params.get("arguments") if isinstance(params, dict) else None
    if isinstance(arguments, dict):
        folded = _fold_arguments(arguments)  # one pass, so forwarding stays O(headers + arguments)
        for header in present:
            if not header.startswith(PARAM_PREFIX):
                continue
            suffix = header[len(PARAM_PREFIX) :]
            key = folded.get(suffix)
            if key is None:
                continue  # the body does not carry it (or it is ambiguous): forwarding it would mismatch upstream
            value = arguments[key]
            if isinstance(value, bool):
                out[header] = "true" if value else "false"
            elif isinstance(value, int):
                out[header] = str(value)
            elif isinstance(value, str):
                out[header] = _encode(value)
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
