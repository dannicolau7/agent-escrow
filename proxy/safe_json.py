"""Refuse request bodies that cannot be stored or sent on, and clean rows that already were.

Python's JSON parser accepts three things that the rest of the proxy cannot handle:

- half of a UTF-16 surrogate pair (the escape ``\\ud800``, or the same thing as raw bytes).
  It parses into a string that cannot be encoded as UTF-8, so every response that later
  includes it fails;
- the bare words ``NaN``, ``Infinity`` and ``-Infinity``, which are not JSON;
- a number such as ``1e400``, which overflows to infinity.

``parse_request`` refuses all three before anything is classified, stored, audited with its
arguments or forwarded. ``clean`` is for reading: a row written before this check existed
must not take the reviewer API down with it.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

_SURROGATE = re.compile("[\ud800-\udfff]")
_REPLACEMENT = "\ufffd"


class RefusedBody(ValueError):
    """The body is refused. `code` and `message` go into the JSON-RPC error.

    `reason` is set when the body was readable but holds something the proxy will not take;
    it is safe to audit and log (it never contains any of the body). It is None for a body
    that is simply not JSON.
    """

    def __init__(self, code: int, message: str, rpc_id: Any = None, reason: str | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.rpc_id = rpc_id
        self.reason = reason


def encodable(value: Any) -> bool:
    """True if `value` can be written as strict JSON in UTF-8."""
    try:
        json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError):  # UnicodeEncodeError is a ValueError
        return False
    return True


def _usable_id(payload: Any) -> Any:
    """The request id, if it is one we can safely echo in the error."""
    rpc_id = payload.get("id") if isinstance(payload, dict) else None
    if isinstance(rpc_id, bool) or not isinstance(rpc_id, str | int):
        return None
    return rpc_id if encodable(rpc_id) else None


def parse_request(raw: bytes) -> Any:
    """Parse a request body. Raises RefusedBody if it is not JSON we can store and forward."""
    too_large: list[str] = []

    def _float(text: str) -> float:
        value = float(text)
        if not math.isfinite(value):
            too_large.append(text)
        return value

    def _constant(name: str) -> Any:
        raise RefusedBody(-32700, "Parse error: NaN and Infinity are not valid JSON", reason="non_finite_literal")

    try:
        payload = json.loads(raw, parse_float=_float, parse_constant=_constant)
    except RefusedBody:
        raise
    except Exception as exc:
        raise RefusedBody(-32700, "Parse error") from exc

    if too_large:
        raise RefusedBody(
            -32600,
            "Invalid Request: a number is too large to be represented",
            _usable_id(payload),
            reason="number_overflow",
        )
    if not encodable(payload):
        raise RefusedBody(
            -32600,
            "Invalid Request: text holds half of a UTF-16 surrogate pair, which is not valid Unicode",
            _usable_id(payload),
            reason="lone_surrogate",
        )
    return payload


def clean(value: Any) -> Any:
    """A copy of `value` that can always be sent as a JSON response.

    Half surrogate pairs become U+FFFD (the replacement character) and non-finite numbers
    become the strings "NaN", "Infinity" and "-Infinity". Everything else is unchanged.
    Use it only for showing stored data, never for data that will be executed or hashed.
    """
    if isinstance(value, str):
        return _SURROGATE.sub(_REPLACEMENT, value)
    if isinstance(value, float) and not math.isfinite(value):
        return "NaN" if math.isnan(value) else ("Infinity" if value > 0 else "-Infinity")
    if isinstance(value, dict):
        return {clean(k) if isinstance(k, str) else k: clean(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [clean(v) for v in value]
    return value
