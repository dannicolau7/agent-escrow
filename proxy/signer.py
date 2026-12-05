"""A local signer: lets any MCP client use agent signatures without changing its code.

Agent signatures (see agent_identity.py) need the agent to sign every request. An agent
written in Python can call `agent_identity.sign_request`. Most are not, and most MCP clients
give no way to add computed headers. So run this next to the agent and point the agent at it:

    agent  ->  http://127.0.0.1:4010/mcp  (this signer)  ->  https://escrow.example.com/mcp

The signer adds the agent's API key and a fresh signature to each request and passes the
answer back as it arrives, including the progress stream of a held call. The private key
stays on the agent's machine and the agent itself never holds it.

    ESCROW_URL                 where the proxy is, e.g. https://escrow.example.com
    ESCROW_AGENT_KEY           the agent's API key
    ESCROW_AGENT_SIGNING_KEY   path to the agent's private key
    ESCROW_AGENT_KEYID         the key id printed when the key was registered
    SIGNER_PORT                port to listen on (default 4010)
    SIGNER_LOCAL_TOKEN         optional: require `Authorization: Bearer <this>` from the agent

    python -m proxy.signer

It listens on 127.0.0.1 only, and that cannot be changed: whatever can reach this port can
act as the agent. On a machine that other people or programs share, set SIGNER_LOCAL_TOKEN.
It refuses to send the API key over plain http to anything but this machine.
"""

from __future__ import annotations

import hmac
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.background import BackgroundTask

from . import agent_identity, checkpoint

LISTEN_HOST = "127.0.0.1"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
# Copied from the agent's request. Its Authorization header is never forwarded: the API key
# comes from this signer's own settings.
REQUEST_HEADERS = ("content-type", "accept", "mcp-session-id", "mcp-protocol-version", "last-event-id")
RESPONSE_HEADERS = ("content-type", "mcp-session-id", "cache-control")


class SignerConfigError(RuntimeError):
    """The signer is not set up. The message says what is missing and is safe to show."""


@dataclass(frozen=True)
class SignerConfig:
    url: str  # the proxy's /mcp address
    authority: str
    path: str
    api_key: str
    private_pem: bytes
    keyid: str
    local_token: str = ""


def load_config(env: Any = None) -> SignerConfig:
    env = os.environ if env is None else env
    base = (env.get("ESCROW_URL") or "").strip().rstrip("/")
    if not base:
        raise SignerConfigError("ESCROW_URL is not set: the address of the proxy, e.g. https://escrow.example.com")
    target = urlsplit(base if base.endswith("/mcp") else base + "/mcp")
    if target.scheme not in ("http", "https") or not target.hostname:
        raise SignerConfigError("ESCROW_URL must be an http or https address")
    if target.scheme == "http" and target.hostname not in LOCAL_HOSTS:
        raise SignerConfigError(
            "ESCROW_URL is plain http to another machine. The API key would cross the network unprotected: use https."
        )
    api_key = (env.get("ESCROW_AGENT_KEY") or "").strip()
    if not api_key:
        raise SignerConfigError("ESCROW_AGENT_KEY is not set: the agent's API key")
    key_path = (env.get("ESCROW_AGENT_SIGNING_KEY") or "").strip()
    keyid = (env.get("ESCROW_AGENT_KEYID") or "").strip()
    if not key_path or not keyid:
        raise SignerConfigError(
            "ESCROW_AGENT_SIGNING_KEY (path to the private key) and ESCROW_AGENT_KEYID are both needed"
        )
    if not agent_identity.KEYID.fullmatch(keyid):
        raise SignerConfigError("ESCROW_AGENT_KEYID is not a key id: copy the one printed when the key was registered")
    try:
        private_pem = Path(key_path).read_bytes()
    except OSError as exc:
        raise SignerConfigError(f"cannot read the signing key at {key_path}: {exc.strerror}") from exc
    serialization, private_cls, _, _ = checkpoint._crypto()
    try:
        loaded = serialization.load_pem_private_key(private_pem, password=None)
    except (ValueError, TypeError) as exc:
        raise SignerConfigError(f"{key_path} is not a private key in PEM form") from exc
    if not isinstance(loaded, private_cls):
        raise SignerConfigError(f"{key_path} is not an Ed25519 private key")
    return SignerConfig(
        url=target.geturl(),
        authority=target.netloc,
        path=target.path,
        api_key=api_key,
        private_pem=private_pem,
        keyid=keyid,
        local_token=(env.get("SIGNER_LOCAL_TOKEN") or "").strip(),
    )


def _rpc_error(status: int, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status, content={"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": message}}
    )


def build_app(config: SignerConfig, transport: Any = None) -> FastAPI:
    app = FastAPI(title="AgentEscrow signer", docs_url=None, redoc_url=None, openapi_url=None)

    @app.post("/mcp")
    async def forward(request: Request):
        if config.local_token:
            given = request.headers.get("authorization", "")
            if not hmac.compare_digest(given.encode(), f"Bearer {config.local_token}".encode()):
                return _rpc_error(401, "The signer needs its local token: Authorization: Bearer <SIGNER_LOCAL_TOKEN>.")
        body = await request.body()
        headers = {name: request.headers[name] for name in REQUEST_HEADERS if name in request.headers}
        headers["authorization"] = f"Bearer {config.api_key}"
        headers.update(
            agent_identity.sign_request(config.private_pem, config.keyid, "POST", config.authority, config.path, body)
        )
        # No read timeout: a held call stays open until a person decides.
        client = httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(30.0, read=None))
        try:
            reply = await client.send(
                client.build_request("POST", config.url, content=body, headers=headers), stream=True
            )
        except httpx.HTTPError as exc:
            await client.aclose()
            return _rpc_error(502, f"The signer could not reach the proxy: {type(exc).__name__}.")

        async def close() -> None:
            await reply.aclose()
            await client.aclose()

        passed = {name: reply.headers[name] for name in RESPONSE_HEADERS if name in reply.headers}
        return StreamingResponse(
            reply.aiter_bytes(), status_code=reply.status_code, headers=passed, background=BackgroundTask(close)
        )

    @app.get("/health")
    async def health():
        return {"status": "ok", "forwarding_to": config.authority, "keyid": config.keyid}

    return app


def main() -> int:
    try:
        config = load_config()
        port = int(os.environ.get("SIGNER_PORT", "4010"))
    except (SignerConfigError, ValueError) as exc:
        sys.stderr.write(f"The signer cannot start: {exc}\n")
        return 1
    import uvicorn

    sys.stderr.write(f"signing for key {config.keyid}; agent address: http://{LISTEN_HOST}:{port}/mcp\n")
    uvicorn.run(build_app(config), host=LISTEN_HOST, port=port, log_level="warning", timeout_graceful_shutdown=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
