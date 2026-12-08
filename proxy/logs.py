"""Structured JSON logging.

Every log line is one JSON object on stdout, e.g.
{"ts": "...", "level": "INFO", "logger": "escrow", "event": "action.held", "action_id": "act_…"}
Set ESCROW_LOG_LEVEL to change verbosity (default INFO).
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote_plus

_RESERVED = set(vars(logging.makeLogRecord({})).keys()) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in _RESERVED and not key.startswith("_"):
                out[key] = value
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, default=str)


# A name=value pair in a URL query string, as uvicorn's access log would print it.
# The value runs to the next "&" or space: a key may hold quotes.
_QUERY_PAIR = re.compile(r"([^=&?\s\"'/]+)=([^&\s]*)")
# The server decodes a parameter's name before it reads it (api%5Fkey is api_key),
# so the name is decoded here too before it is compared.
_SECRET_NAME = re.compile(r"(?i)key|token|secret")


def _redact_pair(match: re.Match[str]) -> str:
    name = match.group(1)
    if _SECRET_NAME.search(unquote_plus(name)):
        return f"{name}=[redacted]"
    return match.group(0)


def _redact(value: Any) -> Any:
    return _QUERY_PAIR.sub(_redact_pair, value) if isinstance(value, str) else value


class RedactQuerySecrets(logging.Filter):
    """Remove keys from URLs before uvicorn's access log writes them.

    /api/events takes its key as ?api_key= because EventSource cannot send
    headers.  Start commands pass --no-access-log; this filter is the second
    line for anyone who starts uvicorn without it.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = _redact(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(_redact(a) for a in record.args)
        return True


_configured = False


def setup() -> None:
    global _configured
    if _configured:
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger("escrow")
    root.handlers[:] = [handler]
    root.setLevel(os.environ.get("ESCROW_LOG_LEVEL", "INFO").upper())
    root.propagate = False
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, RedactQuerySecrets) for f in access.filters):
        access.addFilter(RedactQuerySecrets())
    _configured = True


log = logging.getLogger("escrow")
