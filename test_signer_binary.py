"""The signer as one program (signer/, Go): built and run against a real proxy that requires
agent signatures. This proves the two implementations agree on every byte that is signed.

Needs the Go toolchain. Without it these tests are skipped on a developer machine, and fail
in CI, where a silent skip would hide a broken signer.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import threading
from pathlib import Path

import httpx
import pytest

from proxy import checkpoint
from test_e2e import ROOT, Stack, _free_port, _wait_http

pytestmark = pytest.mark.e2e


@pytest.fixture(scope="session")
def binary(tmp_path_factory) -> Path:
    go = shutil.which("go")
    if not go:
        if os.environ.get("CI"):
            pytest.fail("the Go toolchain is missing in CI, so the signer binary is untested")
        pytest.skip("the Go toolchain is not installed")
    out = tmp_path_factory.mktemp("signer") / "escrow-signer"
    built = subprocess.run(
        [go, "build", "-o", str(out), "."], cwd=ROOT / "signer", capture_output=True, text=True, timeout=300
    )
    assert built.returncode == 0, built.stderr
    return out


class Signed:
    """A proxy that requires signatures, a registered key, and the signer running beside the agent."""

    def __init__(self, stack: Stack, binary: Path, tmp: Path):
        self.stack, self.binary, self.tmp = stack, binary, tmp
        self.key_path = tmp / "bot.key"
        checkpoint.keygen(self.key_path)
        made = stack.api(
            "POST", "/api/agent-keys", "k-admin", json={"agent": "bot", "public_key": (tmp / "bot.key.pub").read_text()}
        )
        assert made.status_code == 201, made.text
        self.keyid = made.json()["keyid"]
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.proc: subprocess.Popen | None = None

    def env(self, **extra) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("ESCROW_", "SIGNER_"))}
        env.update(
            ESCROW_URL=self.stack.url,
            ESCROW_AGENT_KEY="k-agent",
            ESCROW_AGENT_SIGNING_KEY=str(self.key_path),
            ESCROW_AGENT_KEYID=self.keyid,
            SIGNER_PORT=str(self.port),
        )
        env.update(extra)
        return env

    def start(self, **extra) -> None:
        self.proc = subprocess.Popen(
            [str(self.binary)], env=self.env(**extra), stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )
        _wait_http(f"{self.url}/health", self.proc)

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(10)

    def rpc(self, method: str, params: dict | None = None, headers: dict | None = None, timeout: float = 30.0):
        # The agent sends no API key and no signature: the signer adds both.
        return httpx.post(
            f"{self.url}/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
            headers=headers or {},
            timeout=timeout,
        )


@pytest.fixture
def signed(tmp_path, binary):
    stack = Stack(tmp_path)
    stack.start_upstream()
    stack.start_proxy(ESCROW_AGENT_SIGNATURES="required")
    s = Signed(stack, binary, tmp_path)
    s.start()
    yield s
    s.stop()
    stack.stop()


def test_an_unsigned_agent_is_refused_and_gets_through_the_signer(signed):
    assert signed.stack.rpc("ping").status_code == 401  # straight to the proxy, no signature
    r = signed.rpc("ping")
    assert r.status_code == 200, r.text
    read = signed.rpc("tools/call", {"name": "get_user", "arguments": {"id": 1}})
    assert "fake upstream ran get_user" in read.json()["result"]["content"][0]["text"]
    assert not signed.stack.api("GET", "/api/agent-identity", "k-viewer").json()["failures"][1:]


def test_a_risky_call_through_the_signer_waits_for_a_person(signed):
    box: dict = {}

    def call():
        box["r"] = signed.rpc(
            "tools/call", {"name": "delete_user", "arguments": {"id": 7}}, headers={"accept": "text/event-stream"}
        )

    t = threading.Thread(target=call, daemon=True)
    t.start()
    held = signed.stack.wait_pending()
    assert held[0]["tool_name"] == "delete_user" and "r" not in box
    done = signed.stack.api(
        "POST", "/api/resolve", "k-approver", json={"action_id": held[0]["id"], "decision": "APPROVED"}
    )
    assert done.status_code == 200, done.text
    t.join(20)
    assert "fake upstream ran delete_user" in box["r"].text


def test_a_revoked_key_stops_the_signer_at_once(signed):
    assert signed.rpc("ping").status_code == 200
    gone = signed.stack.api("POST", f"/api/agent-keys/{signed.keyid}/revoke", "k-admin", json={"reason": "test"})
    assert gone.status_code == 200, gone.text
    r = signed.rpc("ping")
    assert r.status_code == 401 and "revoked" in r.text


def test_the_local_token_is_needed_when_set(signed):
    signed.stop()
    signed.start(SIGNER_LOCAL_TOKEN="only-my-agent")
    assert signed.rpc("ping").status_code == 401
    assert signed.rpc("ping", headers={"authorization": "Bearer k-agent"}).status_code == 401
    assert signed.rpc("ping", headers={"authorization": "Bearer only-my-agent"}).status_code == 200


def test_it_is_not_reachable_from_another_address(signed):
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("10.255.255.255", 1))  # sends nothing; only picks this machine's outward address
        address = probe.getsockname()[0]
    except OSError:
        address = "127.0.0.1"
    finally:
        probe.close()
    if address.startswith("127."):
        pytest.skip("this machine has no address other than its own loopback")
    with pytest.raises(OSError):
        socket.create_connection((address, signed.port), timeout=2).close()


@pytest.mark.parametrize(
    "change, why",
    [
        ({"ESCROW_URL": "http://escrow.example.com"}, "plain http to another machine"),
        ({"ESCROW_AGENT_KEY": ""}, "ESCROW_AGENT_KEY is not set"),
        ({"ESCROW_AGENT_SIGNING_KEY": "/nowhere/key"}, "cannot read the signing key"),
        ({"SIGNER_PORT": "ninety"}, "SIGNER_PORT must be a port number"),
    ],
)
def test_a_signer_that_is_not_set_up_exits_with_the_reason(binary, tmp_path, change, why):
    key = tmp_path / "bot.key"
    checkpoint.keygen(key)
    env = {
        "PATH": os.environ.get("PATH", ""),
        "ESCROW_URL": "https://escrow.example.com",
        "ESCROW_AGENT_KEY": "k-agent-secret",
        "ESCROW_AGENT_SIGNING_KEY": str(key),
        "ESCROW_AGENT_KEYID": "0324:6905:bcac:cef5",
        "SIGNER_PORT": str(_free_port()),
        **change,
    }
    done = subprocess.run([str(binary)], env=env, capture_output=True, text=True, timeout=20)
    assert done.returncode == 1
    assert why in done.stderr and "k-agent-secret" not in done.stderr
