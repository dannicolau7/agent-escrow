"""Test-wide defaults: run the proxy in dev mode with no keys or upstream."""

import os

os.environ["ESCROW_MODE"] = "dev"
for var in (
    "ESCROW_KEYS",
    "ESCROW_API_KEY",
    "MCP_UPSTREAM_URL",
    "MCP_UPSTREAM_TOKEN",
    "SLACK_WEBHOOK_URL",
    "NOTIFICATION_WEBHOOK_URL",
    "PAGERDUTY_ROUTING_KEY",
    "ESCROW_CORS_ORIGINS",
    "ESCROW_AUDIT_KEY",
    "ESCROW_AUDIT_SIGNING_KEY",
    "ESCROW_AUTO_APPROVE",
    "ESCROW_AGENT_SIGNATURES",
    "ESCROW_PUBLIC_AUTHORITY",
    "ESCROW_POLICY_PATH",
):
    os.environ.pop(var, None)


async def wait_until_held(count: int = 1, seconds: float = 5.0) -> None:
    """Wait until a call is held for review, instead of sleeping a fixed time and hoping.

    A fixed 50 ms was usually enough and sometimes not, on a loaded CI runner. This returns as
    soon as the database has `count` pending actions, and fails loudly if they do not appear.
    """
    import asyncio

    from proxy import db

    waited = 0.0
    while len(db.get_pending_actions()) < count:
        if waited >= seconds:
            raise AssertionError(f"fewer than {count} call(s) were held for review within {seconds} seconds")
        await asyncio.sleep(0.01)
        waited += 0.01


def machine_baseline() -> float:
    """Seconds this machine takes for a fixed, plainly linear job (regex, split, JSON).

    Speed tests are written as a multiple of this, not in seconds, so they hold the same
    bar on a fast laptop and on a CI runner that is twice as slow. Best of three, to keep
    one hiccup from loosening the limit.
    """
    import json
    import re
    import time

    text = "select x from t where y = 'a b' -- c\n" * 2_700
    word = re.compile(r"[a-z]+")
    best = float("inf")
    for _ in range(3):
        start = time.perf_counter()
        for _ in range(20):
            words = word.findall(text)
            json.dumps({"w": words, "n": text.lower().split()})
        best = min(best, time.perf_counter() - start)
    return best
