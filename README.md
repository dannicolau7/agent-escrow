# AgentEscrow

A safety proxy that sits between an AI agent and its MCP server. Read-only tool calls go straight through; anything that changes state is held until a human approves or rejects it. Approved calls are then sent to the real MCP server and the agent gets the real result.

## How it works

```
Agent (Claude / any MCP client)
  │  POST /mcp  JSON-RPC 2.0   (agent key)
  ▼
AgentEscrow proxy  (port 4000)
  │
  ├── initialize, tools/list, resources/read, …  ──► forwarded, never held
  ├── any other non-tools/call method            ──► refused (-32601)
  │
  ├── tools/call, read-only name (get_user …)    ──► forwarded upstream, audited
  │
  └── tools/call, everything else                ──► HELD
        ├── stored in SQLite, audited, shown on the dashboard (SSE push)
        ├── Slack / webhook / PagerDuty notified in the background
        └── reviewer approves or rejects (approver key)
              ├── APPROVED → forwarded to MCP_UPSTREAM_URL, real result returned,
              │              outcome (ran / failed) recorded
              └── REJECTED or timed out → JSON-RPC error returned to the agent
```

## Quick start (local development)

```bash
make install     # .venv, dev deps, web deps, git hooks
make dev         # proxy (dev mode) + fake MCP server on http://127.0.0.1:4000
make demo        # in a second terminal: an agent sends safe and risky calls
```

Approve or reject the held calls at http://127.0.0.1:4000/ui/ (`J` / `K`). `make help` lists every command; `make check` runs what CI runs. Coding agents must follow [AGENTS.md](AGENTS.md).

Without make: `pip install -r requirements-dev.txt && python -m proxy`.

`python -m proxy` runs in **dev mode**: with no API keys everyone is admin, and with no `MCP_UPSTREAM_URL` approved calls return a `[mock upstream]` result. Production mode (the default everywhere else, including Docker) refuses to start without keys and an upstream.

Open http://localhost:4000 for the reviewer dashboard. Leave the key blank in dev mode.

### Dashboard (Next.js)

```bash
cd web && npm install && npm run build   # writes web/out/, served at /ui by the proxy
```

For live development against a running proxy:

```bash
cd web && NEXT_PUBLIC_API_URL=http://localhost:4000 npm run dev   # http://localhost:3000
```

### Tests

```bash
make test        # unit tests
make e2e         # end-to-end: real proxy + fake MCP server processes
make lint        # ruff + pyright
```

## Production

See **[DEPLOY.md](DEPLOY.md)** for Docker Compose, HTTPS, Fly.io and the operational limits (single instance).

## Configuration

| Variable | Purpose |
|---|---|
| `ESCROW_MODE` | `production` (default) or `dev` |
| `ESCROW_KEYS` | `label:role:key` triples separated by `\|`. Roles: `agent`, `viewer`, `approver`, `admin` |
| `ESCROW_API_KEY` | Legacy single key, treated as `admin` |
| `MCP_UPSTREAM_URL` | Streamable HTTP endpoint of the real MCP server |
| `MCP_UPSTREAM_TOKEN` | Sent upstream as `Authorization: Bearer …` (the agent's escrow key is never forwarded) |
| `MCP_UPSTREAM_TIMEOUT` | Seconds to wait for the upstream (default 30). Set it above your slowest tool: a call that is sent and gets no answer in this time is recorded as **outcome unknown**, because it may still have run. See [Upstream errors and unknown outcomes](#upstream-errors-and-unknown-outcomes) |
| `ESCROW_HOLD_TIMEOUT` | Seconds an action waits for review before auto-rejection (default 300) |
| `ESCROW_HOLD_MODE` | `wait` (default): keep the agent's request open until a human decides. `async`: answer at once with "held as act_…"; the agent calls the `escrow_get_result` tool for the outcome. See [Client timeouts](#client-timeouts) |
| `ESCROW_REJECTION_STYLE` | How a held call that will not run (rejected, or not reviewed in time) is reported in `wait` mode. `error` (default): a JSON-RPC error; most client libraries raise an exception. `tool_result`: a tool result marked `isError` with the reviewer's reason as text, so the model can read why and carry on. The call does not run either way |
| `ESCROW_HEARTBEAT_SECONDS` | Wait mode: interval of progress heartbeats on streamed responses (default 15) |
| `ESCROW_MAX_BODY_BYTES` | Largest request body an agent may POST (default `4194304`, 4 MiB — the official MCP SDK's own limit). A bigger body is refused with HTTP **413** before it is parsed or stored, and audited as `rpc.too_large`. A value under 1024, or one that is not a number, falls back to the default. See [Limits on what an agent can send](#limits-on-what-an-agent-can-send) |
| `ESCROW_CORS_ORIGINS` | Comma-separated browser origins allowed to call the API (default: same origin; `localhost:3000` in dev) |
| `ESCROW_AUTO_APPROVE` | `verbs` (default): tools on `always_allow`, or whose name starts with a read verb, run without review. `listed`: only tools on `always_allow` do; everything else is held. Use `listed` in production |
| `ESCROW_AUDIT_KEY` | Secret for the audit hash chain. Stops someone with database access rebuilding it, but the log can then only be checked by someone who holds the secret |
| `ESCROW_AGENT_SIGNATURES` | `off` (default), `warn` or `required`: whether each agent must sign every request with its own key. See [Agent signatures](#agent-signatures) |
| `ESCROW_PUBLIC_AUTHORITY` | The host (and port) agents call, if a proxy in front rewrites the `Host` header. Used when checking agent signatures |
| `ESCROW_AUDIT_SIGNING_KEY` | Path to an Ed25519 private key for signed audit checkpoints and approval receipts, which an outsider can check with the public key |
| `ESCROW_LOG_LEVEL` | JSON log level (default `INFO`) |
| `DASHBOARD_URL`, `SLACK_WEBHOOK_URL`, `NOTIFICATION_WEBHOOK_URL`, `PAGERDUTY_ROUTING_KEY` | Notifications |

### Roles

| Role | `/mcp` | View queue, history, audit, metrics | Approve / reject | Export & verify audit |
|---|---|---|---|---|
| agent | ✓ | | | |
| viewer | | ✓ | | |
| approver | | ✓ | ✓ | |
| admin | ✓ | ✓ | ✓ | ✓ |

Send keys as `Authorization: Bearer <key>` or `X-Api-Key: <key>`. `?api_key=` is accepted only on `/api/events` (EventSource can't send headers). So that this key never reaches the logs, the proxy runs without uvicorn's access log (`--no-access-log`), and removes keys from URLs if the access log is turned on anyway.

## Risk classification

Tool names are split into words (`get_user`, `get-user` and `getUser` all become `get user`). Rules in `proxy/policies.yaml`, highest precedence first:

1. `always_hold` / `always_allow` — exact tool names.
2. **Read verb first** (`get`, `list`, `search`, `read`, `describe`) and no chaining word (`and`, `then`, `or`, …) → auto-approved, unless a destructive word appears (`get_user_delete` is held). Names that hand over secrets or a shell (`get_secret`, `list_api_keys`, `read_env`) and names with a state-changing word after the verb (`get_config_set`, `read_exec`) are held too. With `ESCROW_AUTO_APPROVE=listed` this step is skipped: only `always_allow` runs without review, because a name is not proof of what a tool does.
3. Mutation word lists, first match wins:

| Risk | Example words | Category |
|---|---|---|
| CRITICAL | delete, drop, destroy, purge, remove, erase, wipe, kill | DATABASE |
| HIGH | refund, charge, transfer, pay, withdraw, purchase | FINANCIAL |
| MEDIUM | send, email, notify, publish, post | COMMUNICATION |
| MEDIUM | update, write, push, create, deploy, run, merge | GENERIC_WRITE |

4. Anything else is **held** (fail-safe).

### Argument rules

Tool names aren't enough: `run_sql("SELECT 1")` and `run_sql("DROP TABLE users")` share a name. `argument_rules` in `proxy/policies.yaml` look inside the call's `arguments`:

```yaml
argument_rules:
  - name: large-refund
    action: hold              # hold | allow
    risk_level: HIGH
    category: FINANCIAL
    tools: [refund_payment]   # exact names, and/or tool_pattern: "regex"
    when:                     # every condition must match
      amount: {gt: 50}
```

- **Conditions** are keyed by argument path (`query`, `options.force`, `items.0.id`) or `"*"` (any key or value anywhere; hold rules only). Operators: `regex`, `not_regex`, `equals`, `in`, `gt`, `gte`, `lt`, `lte`, `exists`. String comparisons ignore case and surrounding spaces.
- **`hold` rules** hold the call and can only *raise* its risk. They beat `always_allow` and `allow` rules. If the argument is present but can't be checked (sent as `"75"`, `[75]`, `"nan"`, a huge string…), the rule still holds, so an agent can't dodge it with odd types.
- **`allow` rules** auto-approve only when every argument is present with the expected type, and never override `always_hold`. They must name their tools. Because an allow rule vouches for the whole call, it is strict: exact `tools` only (no `tool_pattern`), numbers must be real numbers and not text such as `"49"`, `lt`/`lte` needs a lower bound so `-5000` cannot pass, and any argument without a condition must be listed in `other_args` or the rule does not match.
- A missing argument matches neither, except `exists: false`.
- The rule that decided is shown in the audit log (`detail.rule`).
- Regexes run on text the agent controls (up to 100,000 characters per value). Avoid patterns that backtrack badly, such as `[^;]*;?\s*\Z` or an unbounded `.*` between two words; use bounded repeats like `{0,500}`. `test_argument_rules.py` times the shipped rules against hostile input.
- A mistake in the file (unknown key or operator, bad regex, an allow rule without tools) **stops the proxy from starting**, rather than silently skipping the rule.

Shipped rules hold destructive SQL (`DROP`, `DELETE`, … → CRITICAL; `INSERT`, `UPDATE`, … → HIGH) on SQL/query/database tools, and destructive shell commands (`rm -rf`, `curl … | sh`, `mkfs`, `shutdown`, …) on shell/command tools. Commented examples cover auto-approving read-only SQL and refunds under $50. A regex can't prove SQL is harmless, so pair a SELECT allow rule with a read-only database user.

## API reference

| Method | Path | Role | Description |
|---|---|---|---|
| `POST` | `/mcp` | agent | JSON-RPC 2.0 entry point for agents |
| `DELETE` | `/mcp` | agent | End the MCP session named in `Mcp-Session-Id`. Forwarded upstream and audited (`session.ended` / `session.end_failed`) |
| `GET` | `/api/pending` | viewer | Actions waiting for review |
| `POST` | `/api/resolve` | approver | Approve or reject: `{"action_id", "decision": "APPROVED"\|"REJECTED", "rejection_reason"}` |
| `GET` | `/api/history?limit=20` | viewer | Resolved actions, with execution outcome (`execution_status`: `SUCCEEDED`, `FAILED` or `UNKNOWN`) |
| `GET` | `/api/events` | viewer | Server-Sent Events: `action_added`, `action_resolved` |
| `GET` | `/api/audit` | viewer | Audit log (filter by `action_id`, `event_type`) |
| `GET` | `/api/audit/export?format=csv\|jsonl&since=&until=` | admin | Download the audit log with hashes |
| `GET` | `/api/audit/verify` | admin | Recompute the audit hash chain |
| `GET` | `/api/audit/checkpoint` | admin | Signed checkpoint of the audit log (needs `ESCROW_AUDIT_SIGNING_KEY`) |
| `GET` | `/api/agent-identity` | viewer | Agent signature mode, registered signing keys (no key material) and the latest failed checks |
| `POST` | `/api/agent-keys` | admin | Register an agent's public signing key: `{"agent": label, "public_key": PEM}`. A private key is refused |
| `POST` | `/api/agent-keys/{keyid}/revoke` | admin | Revoke a signing key at once: `{"reason": "..."}`. A revoked key cannot be brought back |
| `GET` | `/api/actions/{id}/receipt` | viewer | Signed receipt that a reviewer approved this exact call (needs `ESCROW_AUDIT_SIGNING_KEY`) |
| `GET` | `/metrics` | viewer | Prometheus metrics |
| `GET` | `/health` | public | Liveness check |
| `GET` | `/docs` | public | Swagger UI |

## Client timeouts

Many MCP clients give up on a request after about 60 seconds; a human review can take minutes. Two ways to handle it:

- **`wait` mode (default).** If the client accepts `text/event-stream` (Streamable HTTP clients do), a held call is answered with an SSE stream. While it waits, the proxy sends a `notifications/progress` message every `ESCROW_HEARTBEAT_SECONDS` if the request carried `_meta.progressToken` (or an SSE comment otherwise), then the final result. Clients that reset their timeout on progress (e.g. the MCP TypeScript SDK's `resetTimeoutOnProgress`) stay connected. If the client disconnects, the action is withdrawn (REJECTED, "Agent disconnected") so it can't run later with nobody waiting.
- **`async` mode** (`ESCROW_HOLD_MODE=async`). Works with any client. A held call returns immediately (`isError: false`) with `structuredContent: {"status": "PENDING", "action_id": …}` and text telling the model it has **not** run yet. `tools/list` gains an `escrow_get_result` tool; the agent calls it with the `action_id` to get `PENDING`, `REJECTED`, or the tool's real result once approved. Approved calls run in the background, reusing the original MCP session. An agent can only read results of its own calls. Unreviewed actions expire after `ESCROW_HOLD_TIMEOUT`.

Use `async` when your client's request timeout is shorter than your reviewers' typical response time.

## Upstream errors and unknown outcomes

- **Outcome unknown.** If an approved call is sent upstream and no answer comes within `MCP_UPSTREAM_TIMEOUT`, nobody knows whether it ran. A slow refund may have gone through. It is recorded as `execution_status: UNKNOWN` (audit event `action.execution_unknown`, metric `escrow_executions_total{result="UNKNOWN"}`), not `FAILED`, and the dashboard shows "sent, outcome unknown". The agent gets error `-32001` whose message says the outcome is unknown and not to retry blindly; for a held call `error.data` is `{"escrow_execution": "UNKNOWN", "action_id": …}`. In `async` mode `escrow_get_result` reports `execution: "UNKNOWN"`. The proxy never sends the call again by itself. A call that could not be sent at all (no connection) is `FAILED`.
- **Session gone.** When the upstream answers a request that carries `Mcp-Session-Id` with HTTP 404, the client gets HTTP 404 too, so it knows to initialize again.
- **Other upstream HTTP errors** come back as a JSON-RPC error in an HTTP 200 answer. If the upstream sent a JSON-RPC error, its `code` and `message` are kept (the message is cut to 500 characters); otherwise the error is `-32002 Upstream HTTP error: <status>`. Upstream error bodies that are not JSON-RPC errors are never passed on.
- **Ending a session.** `DELETE /mcp` with `Mcp-Session-Id` is forwarded so a stateful upstream can free the session. Only the session headers and `MCP_UPSTREAM_TOKEN` go upstream. The answer is the upstream's status with no body: 2xx, 404 (no such session) or 405 (the upstream does not let clients end sessions); anything else is 502, and a timeout is 504. With `ESCROW_AGENT_SIGNATURES=required` the DELETE must be signed like any other request; the signer forwards only POST today, so through it sessions end by the upstream's own timeout.

## Mirrored headers (MCP 2026-07-28)

From MCP revision `2026-07-28` a client copies parts of the JSON-RPC body into HTTP headers on every POST: `Mcp-Method` (the `method`), `Mcp-Name` (`params.name`, or `params.uri` for `resources/read`) and `Mcp-Param-{Name}` for a tool argument the server annotated `x-mcp-header`. The specification requires a server that reads the body to refuse a request whose headers disagree with it, because a load balancer, WAF or router may route on the header while the server runs the body.

The proxy always classifies risk from the **body**, so a header cannot fool it — but it can fool whatever sits in front of or behind it, so a disagreement in a header the proxy can check is treated as a bypass attempt.

**`Mcp-Method` and `Mcp-Name` are validated.** The proxy knows exactly what they mirror, and they are what a router would route on.

- A `Mcp-Method` or `Mcp-Name` that does not match the body (after decoding the `=?base64?…?=` sentinel) is refused with HTTP **400** and JSON-RPC error **`-32020`** naming the header, and audited as `rpc.header_mismatch`. Nothing is held and nothing runs. `Mcp-Name: get_user` over a body calling `delete_user` is the case this exists for.
- A value that is too long, holds a control character, carries a malformed or non-UTF-8 sentinel, mirrors a body value of a type that cannot be mirrored (an object, an array, a float), or is sent twice with two different values, is refused the same way. Integers are compared numerically (`42.0` matches `42`); header *names* are case-insensitive, method names as *values* are not.
- **Fail closed on the version.** If a mirrored header is present but `MCP-Protocol-Version` is absent or names a revision older than `2026-07-28`, the request is refused rather than trusted or ignored, as the specification tells intermediaries to do. Revisions are dates, so they are compared as `YYYY-MM-DD`; a value that is not that shape is refused.
- Requests with **no** mirrored header — every 2025-era client today — are unaffected.
- Upstream, `Mcp-Method` and `Mcp-Name` are **minted from the body the proxy is sending**, never copied from the agent's request, so the upstream never sees a disagreement of the proxy's making.

**`Mcp-Param-*` is forwarded unchanged and otherwise ignored.** It is *not* validated against the body, and an intermediary cannot validate it: `Mcp-Param-{Name}` carries the tool's `x-mcp-header` annotation, an RFC 9110 token that is usually **not** the property's name (`x-mcp-header: "User-Id"` on an argument `user_id`) and may annotate a nested property. Mapping the token to a property needs the tool's `inputSchema`, which the proxy does not have — so the component that must check these headers is the upstream server, which does. The specification agrees: "Intermediate servers that do not recognize an `Mcp-Param-{Name}` header MUST forward it and otherwise ignore it." Nothing is lost: the proxy's own decision comes from the body's tool name and arguments and never from `Mcp-Param`.

- The one thing still refused is a `Mcp-Param-*` **value that cannot be forwarded verbatim** — one carrying CR, LF, NUL or another control character, or leading/trailing whitespace. Those are not a valid HTTP field value (a conformant client encodes them with the sentinel), and passing them on would be header splitting.
- If you run a **header-routing intermediary in front of the proxy** — routing, rate-limiting or authorising by tenant on `Mcp-Param-*` — it must not trust those headers: nothing between the client and the upstream has checked them. Route on something you can verify, or terminate the routing decision at a component that holds the schema.
- `Mcp-Param-*` headers are reviewer-visible only by name (`extra_inputs.mirrored_param_headers`). The authoritative copy of every argument is the body's `arguments`, which is what is stored and classified.
- A call that brings input the classifier has not seen (`params.inputResponses` or `params.requestState`, from the new multi-round tool requests) is never auto-approved, and everything that would reach the tool besides `arguments` is recorded with the action (`extra_inputs`) and in the `action.created` audit entry, so an approval is an approval of what will actually run. Large values are recorded as a bounded summary — see below.

Full 2026-07-28 support is **not** enabled: `server/discover` is still refused, so a modern client falls back to the 2025 `initialize` handshake, which works. See `ROADMAP.md` for the open questions that gates.

## Limits on what an agent can send

An agent chooses its own request body, and two things the proxy keeps are written where they cannot be taken back: the action row a reviewer reads, and the hash-chained `audit_log`, whose rows are never deleted.

- **Body size.** A POST (or DELETE) to `/mcp` larger than `ESCROW_MAX_BODY_BYTES` (default 4 MiB) is refused with HTTP **413** and audited as `rpc.too_large`. The body is cut off as it arrives — before the signature check, the JSON parse, the classifier, the queue and the audit detail — so an oversized call costs nothing but the bytes already in flight. A client that declares a too-large `Content-Length` is refused without sending a byte of it. Nothing in the refusal repeats the body.
- **Bounded record of extra input.** `params.inputResponses` and `params.requestState` are agent-chosen and can fill the whole body. Up to 4 KiB of canonical JSON each is stored and audited verbatim; above that, what is kept is a fixed-size summary — `sha256` of the value's canonical JSON, its size in bytes, and its top-level keys (at most 50, truncated) or list length. The digest is of the whole value, so an approval still covers one exact input, and the **full value reaches the upstream unchanged** once a human approves it. The call is still held either way: the classifier never sees this input, so it is never auto-approved.
- **Still open:** any agent can push a call that would normally be auto-approved into the review queue just by attaching a `requestState`. That is fail-closed (nothing runs without a human), but it is an amplification lever against reviewers. A per-agent hold-rate limit is the remaining mitigation; see `ROADMAP.md`. The stored `rpc_payload` of a held call (needed to run it later in `async` mode) is still the whole body, now bounded by `ESCROW_MAX_BODY_BYTES`.

## Audit log

Every hold, decision, timeout, auto-approved call, forwarded read, refused method, ended session and execution outcome is written to `audit_log`. Rows are hash-chained (HMAC-SHA256 with `ESCROW_AUDIT_KEY`), so editing or deleting a row is detected by `/api/audit/verify`. Without `ESCROW_AUDIT_KEY` the chain still detects edits, but someone with database access could rebuild it.

### Signed checkpoints

A checkpoint is the hash of the latest audit row, signed with a key only this server holds. Anyone with the public key can check it; nobody can forge one.

```bash
python -m proxy.checkpoint keygen audit-signing.key     # writes the key (owner-only) and audit-signing.key.pub
export ESCROW_AUDIT_SIGNING_KEY=audit-signing.key
curl -H "X-Api-Key: $ADMIN_KEY" http://127.0.0.1:4000/api/audit/checkpoint
```

- Give the `.pub` file to whoever checks your log, and confirm its fingerprint with them over a second channel.
- **Hand checkpoints to someone outside, regularly.** A checkpoint proves what the server vouched for when it signed. Once it is held outside, the log cannot be rewritten before that point without the mismatch showing: a later export must still contain that row with that hash.
- For a log an outsider can check row by row, leave `ESCROW_AUDIT_KEY` unset and rely on checkpoints. With both set, the checkpoint is still valid but the rows can only be re-checked by someone holding the secret; the checkpoint's `keyed_chain` field says which applies.
- Issuing a checkpoint needs an admin key and is itself written to the audit log.

### Approval receipts

A receipt is a signed statement that a named reviewer approved one exact tool call. It is for handing to whoever is asked to carry the action out, so they can check a person approved it without trusting the agent's word.

```bash
curl -H "X-Api-Key: $VIEWER_KEY" http://127.0.0.1:4000/api/actions/$ACTION_ID/receipt > receipt.json
python -m proxy.receipt verify receipt.json --pubkey audit-signing.key.pub --arguments call-arguments.json
```

- It names the action, the tool, the risk level, the agent's key label, the reviewer's key label and the times. It is signed with the same key as checkpoints.
- **The arguments are not in it, only their SHA-256.** The receiver computes the same hash over the arguments it was sent (`--arguments`) and so confirms they are the ones that were approved. A receipt for a $250 payment does not verify against a $2,500 one.
- Only an action a reviewer approved has a receipt. Calls that passed without review, and actions that were rejected, timed out or cancelled, have none.
- The receiver must check it against a public key obtained from you separately. The key inside the receipt is a convenience and proves nothing.
- A receipt does not say the action has run, that the approval was wise, or who the reviewer is beyond their key label. It is not an identity standard: the receiver has to choose to accept it.
- Issuing one needs a viewer key or higher (not an agent key) and is written to the audit log.

## Agent signatures

An API key says "someone who holds this key". It travels with every request, and whoever copies it is that agent. With signatures on, each agent also holds a private key that never leaves it and signs every request. The proxy checks the signature against the public key registered for that agent before it looks at the request.

```bash
python -m proxy.agent_identity keygen billing.key --label billing   # label = the agent's label in ESCROW_KEYS
export ESCROW_AGENT_SIGNATURES=warn        # see who would be refused, refuse nobody
export ESCROW_AGENT_SIGNATURES=required    # then refuse
python -m proxy.agent_identity list
python -m proxy.agent_identity revoke KEYID --reason "laptop lost"   # takes effect at once
```

An admin can also register and revoke keys in the dashboard, under "Agent Signatures": paste the public key (the `.pub` file) and pick the agent. The private key never goes to the proxy; the dashboard stops it before it is sent and the proxy refuses it. Both changes are written to the audit log with the admin's key label. Viewers and approvers see the list but cannot change it.

The agent adds three headers to each `POST /mcp` (an HTTP Message Signature, RFC 9421, Ed25519). `proxy.agent_identity.sign_request(...)` builds them in Python; `scripts/demo_agent.py` uses it when `ESCROW_AGENT_SIGNING_KEY` (path to the private key) and `ESCROW_AGENT_KEYID` are set.

```
Content-Digest:  sha-256=:<base64 SHA-256 of the body>:
Signature-Input: sig1=("@method" "@authority" "@path" "content-digest");created=…;expires=…;keyid="…";nonce="…";alg="ed25519";tag="agent-escrow"
Signature:       sig1=:<base64 signature>:
```

**An agent that cannot sign** (most MCP clients cannot add computed headers) uses the local signer. Run it on the agent's machine and point the agent at it:

```bash
export ESCROW_URL=https://escrow.example.com
export ESCROW_AGENT_KEY=...                       # the agent's API key
export ESCROW_AGENT_SIGNING_KEY=billing.key       # its private key
export ESCROW_AGENT_KEYID=...                     # printed when the key was registered
python -m proxy.signer                            # agent address: http://127.0.0.1:4010/mcp
```

The same signer is also one program with nothing to install, for a machine with no Python (`signer/`, written in Go with its standard library only). Build it with `make signer`, or `cd signer && ./build-all.sh dist` for Linux, macOS and Windows; publishing a release attaches those files and a `SHA256SUMS` to check them against. Set the same variables and run `./escrow-signer`. Both signers behave the same, and the tests run the program against a real proxy that requires signatures.

The signer adds the API key and a fresh signature to each request and passes the answer back as it arrives, including the progress stream of a held call. The agent needs no key and no code change. It listens on `127.0.0.1` only: whatever can reach that port can act as the agent, so on a shared machine set `SIGNER_LOCAL_TOKEN` and give the agent `Authorization: Bearer <that token>`. It refuses to send the API key over plain http to another machine.

Refused, written to the audit log (`agent.signature_rejected`) and sent to Slack and the webhook:

| Request | Why it fails |
|---|---|
| Not signed | no signature |
| Signed with a key nobody registered, or a revoked one | unknown or revoked key |
| Someone else's signature under a real key id | does not match the registered key |
| Body, host or path changed after signing | digest or signature no longer matches |
| A captured request sent again | each signature works once |
| Older than five minutes, or dated in the future | expired |
| A real signing key with a different agent's API key | key is registered for another agent |

What it does and does not do:

- The API key is still required. A thief needs both the API key and the private key of the same agent.
- It shows which agent sent a request and that it was not altered or replayed. It does **not** show the agent was not tricked: a manipulated agent signs a harmful request with its own valid key. Holding risky calls for a person covers that, and stays on in every mode.
- A private key copied off the agent's machine works until you revoke it. Keep it where the agent's other secrets live, and one key per agent.
- Clocks must agree to within a minute. Behind a proxy that rewrites `Host`, set `ESCROW_PUBLIC_AUTHORITY`.
- `warn` records `agent.signature_warning` and lets the call through. Use it to roll out, not to run.
- The dashboard lists failed checks and registered keys under "Agent Signatures", and updates as they happen.
- It is our own use of a public standard. No agent framework signs for you yet: use `sign_request` in Python, or the local signer for anything else.

## Reviewer dashboard

| Key | Action |
|-----|--------|
| `J` | Approve the focused action |
| `K` | Reject the focused action (prompts for reason) |
| `↑` / `↓` | Navigate between pending cards |
| `Enter` | Confirm rejection |
| `Esc` | Cancel rejection |

## Project layout

```
agent-escrow/
├── proxy/
│   ├── main.py           # FastAPI app, /mcp routing, method allowlist
│   ├── proxy_engine.py   # Hold / wait / execute logic
│   ├── forwarder.py      # Streamable HTTP client for the upstream MCP server
│   ├── routes_ui.py      # Reviewer API, audit export, metrics
│   ├── auth.py           # API keys and roles
│   ├── agent_identity.py # Agent signing keys and signature checks
│   ├── signer.py         # Local signer that runs beside an agent
│   ├── mirrored_headers.py # MCP 2026-07-28 header/body validation
│   ├── config.py         # Risk classifier
│   ├── arg_rules.py      # Argument rules (hold/allow on arguments)
│   ├── policies.yaml     # Classification rules
│   ├── db.py             # SQLite storage and hash-chained audit log
│   ├── notifications.py  # Slack, webhook, PagerDuty
│   ├── events.py         # SSE fan-out
│   ├── metrics.py        # Prometheus exposition
│   ├── logs.py           # JSON logging
│   └── settings.py       # Environment settings and startup checks
├── web/                  # Next.js dashboard (web/index.html is a no-build fallback)
├── grafana/, prometheus.yml
├── Dockerfile, docker-compose.yml, .env.example, DEPLOY.md
└── test_*.py
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
