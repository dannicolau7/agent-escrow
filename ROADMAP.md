# AgentEscrow — Roadmap & Tracking

_Last updated: 2026-12-08 (argument rules for secrets, URLs, SQL and commands; `ESCROW_POLICY_PATH`; mirrored header/body validation for MCP 2026-07-28; fixes from trials against real MCP servers)_

## Now

- [x] **Merge [PR #1](https://github.com/dannicolau7/agent-escrow/pull/1)** — audit fixes, merged.
- [x] **Merge [PR #3](https://github.com/dannicolau7/agent-escrow/pull/3)** (dev quick fixes) and **[PR #4](https://github.com/dannicolau7/agent-escrow/pull/4)** (client timeouts), merged.
- [x] **Merge [PR #2](https://github.com/dannicolau7/agent-escrow/pull/2)** — AGENTS.md rules, `make dev`/`make demo`, end-to-end tests, lint/type CI, graceful-shutdown fix, merged.
- [ ] **Sync the VS Code agent:** have it pull `main` and run `make install` before building anything else. That's how it picks up `AGENTS.md`.
- [ ] **Protect `main` on GitHub** (repo settings): require a PR with passing CI. Only the repo owner can do this.
- [ ] **Replace the old Docker stack** still running pre-fix code on ports 4000/3000/9090: `docker compose down`, then `docker compose up -d --build` with a filled-in `.env`.

## Done the week of 2026-11-30

- **Argument rules tried against 1,492 tools from 48 public MCP servers, and fixed** (branch `fix/argument-rules-secrets-sql-shell`):
  - Reading a secret file is held whatever the tool is called (`read_file(".env")`, `get_file_contents(".npmrc")`, `git_show("HEAD:.env")`), with spellings that try to dodge it (case, `../`, backslashes, URL encoding, `file://`, lists and nested objects).
  - A URL in a path argument of a read tool is held (desktop-commander `read_file` fetches any URL), unless the tool is on `always_allow`. The cloud metadata address is HIGH.
  - `rm -rf /` is CRITICAL through any tool with a command, script, code or input argument (`start_process`, `call_aws`, `kubectl_generic`), also when sent in pieces in any order (`command: "rm", args: ["-rf", "/"]`, or `args` first). Destructive words in a command (`kubectl delete`) are HIGH.
  - SQL rules read the SQL, not the strings in it: `WHERE note = 'please delete'`, `replace(name, …)` and `ORDER BY "update"` are no longer held. `PRAGMA`, `ATTACH`, `REINDEX`, `SET ROLE`, several statements in one call, and everything on `create_table` are HIGH. Checked against a real SQLite: whatever it runs is still seen.
  - `ESCROW_POLICY_PATH` names your own policy file. A missing or broken file, an unknown section or key, a list written as text (`words: delete`), or a section that appears twice refuses to start.
- [ ] **`resources/read` does not go through argument rules.** `resources/read file:///app/.env` is passed through (audited, not held). Either apply the hold rules to its `uri` and refuse a match, or offer a setting that routes it through escrow.
- [x] **Executors were MEDIUM by name.** `start_process("ls")` and `browser_run_code_unsafe` showed the same level as adding a comment. _(Fixed by the name rules, branch `fix/classifier-real-tool-names`: HIGH / SYSTEM.)_
- [ ] **A SQL keyword in an unrelated argument of a SQL tool is still held** (`read_query(query: "SELECT 1", note: "drop")`), and a generic SQL read tool can read any table. Operators need a rule for their own table names (commented example in the policy file).

## Done the week of 2026-11-09

- **License:** Apache 2.0 (PR #7).
- **Signed checkpoints of the audit log** (PR #8): `GET /api/audit/checkpoint` signs the head of the hash chain with an Ed25519 key, so someone outside can check the log with a public key.
- **Only spec-defined notifications are forwarded** (PR #9). Any `notifications/…` method used to reach the upstream unchecked.
- **Sensitive reads are held, and `ESCROW_AUTO_APPROVE=listed`** (PR #10): in `listed` mode only tools on `always_allow` run without review.
- **Argument rules with strict allow rules** (PR #11).

### Tried against real MCP software (official Python SDK client and server, throwaway folder)

- A read passed straight through; a write was held, approved and ran; a delete was held and never ran.
- A small local model choosing its own tool calls behaved the same way. When no reviewer answered, the held delete timed out and was not executed.
- Still not tried: Claude Code or Claude Desktop as the client, and a real third-party MCP server.

### Found in that test, not fixed yet

- [ ] **Protocol `2026-07-28`: still not supported, but the header bypass is now closed.** Read from the specification itself (`docs/specification/2026-07-28/`, `basic/transports/streamable-http.mdx` and `changelog.mdx`) on 2026-12-06. Anything still inferred is marked.
  - **Confirmed in the specification.** Every POST mirrors body fields into headers: `MCP-Protocol-Version`, `Mcp-Method` (`method`), `Mcp-Name` (`params.name`, `params.uri` for `resources/read`) and `Mcp-Param-{Name}` for arguments annotated `x-mcp-header`; these are "REQUIRED for compliance". A server that reads the body **MUST** refuse a header/body disagreement with HTTP 400 and `-32020 HeaderMismatch`, decoding the `=?base64?…?=` sentinel first. An intermediary enforcing policy on those headers **SHOULD** refuse a request whose `MCP-Protocol-Version` is older or absent. Unrecognised `Mcp-Param-*` headers **MUST** be forwarded. Protocol-level sessions and `Mcp-Session-Id` are **gone**; a broken stream is re-issued as a new request with a new id, never resumed; a client disconnect **MUST** be treated as cancellation. Header rules for notification POSTs are "not defined by this revision".
  - **What this PR does.** Inbound: `Mcp-Method` and `Mcp-Name` are checked against the body and a disagreement is refused (400, `-32020`, audit `rpc.header_mismatch`); a mirrored header without `MCP-Protocol-Version: 2026-07-28` or later is refused too. Outbound: those two headers are minted from the body the proxy is sending, never copied from the agent. A call carrying `inputResponses`/`requestState` is never auto-approved, and a bounded record of them (full value under 4 KiB, otherwise digest + size + top-level keys) is stored with the action so an approval covers the whole input. Requests with no mirrored header behave exactly as before. `server/discover` is still refused, so modern clients keep falling back to the 2025 handshake — the only path tested end to end.
  - **`Mcp-Param-*` cannot be validated by an intermediary at all, and this proxy no longer tries.** `Mcp-Param-{Name}` carries the tool's `x-mcp-header` annotation: an RFC 9110 token that is usually not the property's name (`x-mcp-header: "User-Id"` on `user_id`) and may sit on a nested property. Resolving the token needs the tool's `inputSchema`, which an intermediary does not hold, so there is no correct check to write here — only the upstream can do it, and the specification says an intermediary that does not recognise the header **MUST** forward it and otherwise ignore it. An earlier version of this branch compared the token against the body's argument names, which refused every conformant client (proved against the official SDK pinned to `2026-07-28`); the headers are now forwarded unchanged, with only a forwardability check on the value (no CR/LF/NUL/control characters, no leading or trailing whitespace). Consequence to carry forward: **anything in front of the proxy that routes, rate-limits or authorises on `Mcp-Param-*` is trusting unchecked input**, and forwarding the agent's header is only sound while nothing in the proxy edits `arguments` — if a reviewer ever gains that power, the param headers must be dropped, because re-minting them without the schema is impossible.
  - **Still to do, smaller than it was.** Header validation no longer stands in the way of allowing `server/discover` (read-only); the open questions below do. The approval receipt's `arguments_sha256` still covers `arguments` only, so widening it needs a receipt format bump; an `async`-mode call approved later is executed from the stored body with no mirrored headers, which a 2026-era upstream would refuse. *[inferred]* Agent signatures do not cover request headers, so the header check, not the signature, is what stops a `Mcp-Method`/`Mcp-Name` added in transit — and nothing stops a `Mcp-Param-*` added in transit, by design.
  - **Open questions a human must decide** (recommendation first, in one line each):
    1. **What is a held call attributed to with no sessions?** Recommend: the agent API key plus, where enabled, the signature keyid — that is already stronger than a session id, so nothing new is needed.
    2. **Does `async` hold mode survive?** Core 2026-07-28 gives the agent no way to come back for a result. Recommend: keep `async` only through the proxy's own `escrow_get_result` tool (legal, it is just a tool) and prefer `wait` for modern clients.
    3. **How do duplicate re-issued requests get one human decision?** The spec makes clients re-issue with a new id after any stream break. Recommend: attach a re-issued call to the existing pending action by (principal + tool + canonical argument digest) rather than creating a second one; the canonicalisation rule needs an owner.
    4. **Are `inputResponses` and `requestState` classified?** They arrive on a later request than the one approved. This PR holds any call that carries them. Recommend keeping that, and treating `requestState` as attacker-controlled (the spec says so) rather than trying to classify its contents.
    5. **Who stops an agent flooding the review queue?** Because a call carrying `requestState` is never auto-approved, **any agent can push a normally-auto-approved read into the review queue just by attaching one** — measured at ~96 holds/s against a running proxy, which grew `/api/pending` to 139 KB. It is fail-closed (nothing runs without a human) but it is an amplification lever against the people doing the reviewing, and the same agent choice decides what goes into the action row and the audit log. Bounded now by `ESCROW_MAX_BODY_BYTES` (413 above 4 MiB) and by storing only a digest + size + top-level keys of a large `inputResponses`/`requestState`; the remaining mitigation is a **per-agent hold-rate limit** (refuse or queue beyond N holds a minute per key, audited), which is not built. Recommend: build it with the rate limit on holds, not on requests, so a well-behaved agent making auto-approved reads is never slowed.
    6. **Dual-era or modern-only?** Recommend: serve both for now — the 2025 path is what every tested client uses, and modern-only refuses them with no fall-forward.

- [ ] **Older-mode requests the proxy refuses.** The client's `GET /mcp` (a channel for server-initiated messages) is not supported. Decide whether server-initiated messages should pass at all.
  - [x] **`DELETE /mcp` (close session) is forwarded** (2026-12-06). It used to get 405, so a stateful bridge kept one server process per agent session until its own timeout. Agent key required, audited, only the session headers and the upstream token go upstream.
  - [ ] **The signer does not forward DELETE** (POST only, in both `proxy/signer.py` and `signer/main.go`). Behind it, sessions still end by the upstream's timeout. Change both signers together.
  - [ ] **Sessions are not tied to the agent that opened them.** Any agent key that knows a session id can use or end that session; the proxy keeps no record of who opened it.

### Found in trials against real MCP servers (2026-12-06)

- [x] **A timeout after the call was sent is "outcome unknown", not "failed".** A 35-second tool behind a JSON-response upstream hit the 30-second `MCP_UPSTREAM_TIMEOUT`, was recorded FAILED and had in fact run. Now `execution_status: UNKNOWN`, audit event `action.execution_unknown`, shown in the dashboard, and the agent is told not to retry blindly.
  - [ ] A connection that drops after the request was sent (not a timeout) is still recorded FAILED, though the tool may have run.
- [x] **Upstream HTTP errors keep their meaning.** 404 for a session reaches the client as 404 ("initialize again"); other errors keep the upstream's JSON-RPC code and message. Other error bodies are never passed on.
  - [ ] A `tools/call` sent without an id (a notification) is answered 200 with an empty result; a real server answers 202 with no body.
- [x] **No key in the access log.** `/api/events?api_key=` was written by uvicorn's access log. The access log is now off in every start command, and keys are removed from URLs if it is turned on.
  - [ ] Longer term: a short-lived ticket for the event stream instead of the key in the URL.
- [x] **Regex cost.** Argument-rule patterns run on agent-supplied text. Four shipped patterns were quadratic (a 100,000-character argument took 3 to 30 s: `id_rsa.` repeated, a run of tabs in `isUrl`), and a call with thousands of odd paths took seconds. Fixed: bounded and possessive repeats, and a limit on what one call may make the rules read (5,000 keys and values, 400,000 characters per condition); past it the call is held. The worst input found now takes about 0.5 s. `test_shipped_argument_rules.py` keeps a limit on each.
- [x] **Request size.** `POST /mcp` used to read a body of any size into memory before classifying it. Now a body over `ESCROW_MAX_BODY_BYTES` (default 4 MiB) gets HTTP 413, audited as `rpc.too_large`.
- [ ] **Independent security review** before a customer relies on it. The checks so far were targeted probing, not a penetration test.

## Done the week of 2026-11-30

- [x] **One request could blind the reviewers.** Found in trials against a real MCP server (2026-12-06): a `tools/call` argument holding half of a UTF-16 surrogate pair (`\ud800`) was stored, and from then on `/api/pending`, `/api/history` and `/api/audit` answered 500 for everyone. `/mcp` now refuses such a body, and `NaN`, `Infinity` and numbers that overflow, before anything is classified, stored or forwarded, and audits the refusal without the body. The reviewer API, the audit export and the live event stream cope with a bad row that is already stored.
- [x] **The same through nesting.** Found while checking the fix above: arguments nested about 1,500 lists deep are valid JSON, were stored, and made the same three endpoints answer 500. `/mcp` now refuses a body nested more than 100 levels deep, the reviewer API shows a too-deep part of an old row as a short note, and an upstream reply nested that deeply is an invalid response instead of a 500.
- [x] **Wrong blame for a request that was never sent.** `1e400` or `NaN` in an argument came back as "Upstream MCP server returned an invalid response" although nothing had left the proxy. These are now refused at the door, and the forwarder reports a request it cannot encode as that, not as a bad reply.

## Done the week of 2026-11-23

- **Agent signatures:** with `ESCROW_AGENT_SIGNATURES=required` every `POST /mcp` must carry an HTTP Message Signature (RFC 9421, Ed25519) from a key registered for that agent. Unsigned, unknown, revoked, forged, altered, replayed and expired requests are refused, audited and alerted. `warn` records without refusing.
  - [x] **Dashboard view.** Failed checks and registered keys are shown under "Agent Signatures" (`GET /api/agent-identity`). An admin can register and revoke keys there too (`POST /api/agent-keys`, `POST /api/agent-keys/{keyid}/revoke`); viewers and approvers only see the list.
  - [x] **Signing for agents not written in Python.** `python -m proxy.signer` runs beside the agent and signs for it. Tried with the unchanged demo agent against a proxy that requires signatures: reads passed, three held calls waited for approval through it and ran.
  - [x] **A signer with nothing to install.** `signer/` is the same signer as one Go program (standard library only). CI builds it for Linux, macOS and Windows and runs it against a real proxy that requires signatures; publishing a release attaches the files and their checksums.
  - [ ] **The signer program is not signed or notarized.** macOS and Windows will warn on first run until it is. No release has been published yet, so until the first one it has to be built from source.
  - [ ] **Key storage.** The private key is a file. An agent on a server should keep it in a key store that signs without giving the key out.
  - [x] **Tried with real MCP clients** (2026-12-06), unchanged and holding no key, pointed at the signer program in front of a proxy that requires signatures: the official MCP Python SDK (1.30 and 2.3) and LangChain's MCP adapters (0.3.2). Session handshake, tool list, a read, a risky call held and approved, a risky call rejected: all behaved. The same client sent straight to the proxy with only an API key was refused. The SDK 2 run is now an end-to-end test. No language model was involved: these are the client libraries an agent uses, driven by a script.
  - [x] **A rejection can come back as a tool result.** By default a rejection is a protocol error, so the SDK and LangChain raise an exception, which can end an agent's run. With `ESCROW_REJECTION_STYLE=tool_result` it is a tool result marked as an error with the reviewer's reason; checked with the official MCP client, which then carries on in the same session. The default is unchanged.
  - [ ] **Not yet tried with a model-driven agent** (Claude Code, Claude Desktop) or against a real MCP server.

## Done the week of 2026-11-16

- **Approval receipts:** `GET /api/actions/{id}/receipt` signs a statement that a named reviewer approved one exact call, with a hash of its arguments. `python -m proxy.receipt verify` checks it with the public key.
  - [ ] **Let the agent fetch its own receipt.** Today a viewer key or higher is needed, so a person or a service hands it on. Add it to `escrow_get_result` (own actions only) once the design for agent-held proof is agreed.
  - [ ] **Nobody accepts receipts yet.** They are our own format. A receiving service has to choose to check them; watch the agent-identity standards and map onto whichever settles.

## Next: test with a real agent (before building more)

So far everything is verified only by tests and a fake MCP server. Put the proxy between a real client (Claude Code / Claude Desktop) and a real MCP server (e.g. GitHub, a database) and run an actual task.

- [x] **Client timeouts** _(fixed in PR #4: `ESCROW_HOLD_MODE=wait` sends progress heartbeats, `async` answers "held, check back" plus the `escrow_get_result` tool; a live 70 s review passed in both modes. Still to try with Claude Desktop / Claude Code)_.
  - [x] **Async "held" answer and strict output schemas.** _Found with the official MCP SDK client against real servers: for a tool whose `outputSchema` has required fields the client rejected the "held" answer, so the agent never got its `action_id`. Fixed: `async` mode removes `outputSchema` from `tools/list`, and escrow's fields now live in `_meta["agentescrow/action"]` instead of being merged into the tool's `structuredContent`._
- [x] **A held call the agent gave up on could still be approved and run** _(found in trials against real MCP servers; fixed on `fix/withdraw-held-call-when-agent-is-gone`)_. In `wait` mode a held call is now rejected and audited when the agent disconnects (plain JSON clients too, not only SSE clients) and when the agent sends `notifications/cancelled` for its own call, which is what the official SDK does on a timeout. An approved call that the agent walks away from still gets its outcome recorded, and one cut off by a shutdown is recorded as `UNKNOWN`.
  - [ ] **A hard kill still leaves no outcome.** If the process is killed outright (`SIGKILL`, power loss) while a tool runs, the action stays APPROVED with no execution record. Writing a "sent upstream" audit row before the call would close this.
  - [ ] **The Python SDK does not reset its timeout on progress heartbeats**, so with that client a review longer than its read timeout is always withdrawn. Use `async` mode there, or raise the timeout.
- [ ] **stdio servers.** Most popular MCP servers only speak stdio. Confirm an HTTP bridge (`mcp-proxy` / `supergateway`) works smoothly in front of the upstream (the client side is item 4 below).
- [x] **Risk levels.** _(Measured on 1,492 tool names from 48 public MCP servers, checked in as `test_data/real_tool_names.json`. Plain reads held in the default mode went from 76% to 28%; tools that are not plain reads passing: 0, pinned by `test_real_tool_names.py`. Executors are HIGH / SYSTEM, deletes are DESTRUCTIVE, money tools are FINANCIAL. Argument rules were done on 2026-12-06 against the same 48 servers, see above.)_
- [ ] **Still held or still rough after that pass:** reads with no read verb (`maps_geocode`, `git_branch`, `browser_snapshot`, `pg_info`), read-only query tools (`kusto_query`, `monitor_metrics_query`), Azure's one-word namespace routers, and reads named with a word the hold lists take for a verb (`API-retrieve-a-block`, `linear_getProjectUpdateById`, `list_sessions`; outside the survey `list_open_issues`, `get_build`). The hold lists are deny lists: an unlisted verb behind a read verb (`get_frobnicate_user`) still passes in `verbs` mode. SQL tools are MEDIUM by name and rely on the SQL argument rules. `browser_drop` (drag and drop) is still labelled CRITICAL. A helper that prints an upstream's `tools/list` with a suggested `always_allow` for a person to confirm would close most of this.

## Build order: gaps found on 2026-11-08 (work top to bottom, one PR each)

Agreed with the owner: build these in this order. Items #7/#8, #6 and #10 from the original list are folded in where they fit.

### Pilot blockers
1. [x] **Rules on arguments, not just tool names** (covers #8). _Done in PR #11. Allow rules are strict: exact tool names, real numbers, a lower bound, no unchecked arguments._ Today `run_sql("SELECT …")` and `run_sql("DROP TABLE …")` get the same decision. Policies need argument matchers (e.g. hold SQL that isn't a `SELECT`, hold shell commands containing `rm`, hold refunds over $50) that can raise risk or auto-approve, and must fail closed on missing or odd-typed arguments.
2. [ ] **Approve / reject from Slack.** Interactive buttons, verified with Slack's signing secret, mapped to an approver key; same conditional update and audit as `/api/resolve`. Also covers most of the phone use case (#17).
3. [ ] **Several MCP servers behind one escrow.** Route by tool-name prefix (`github__create_issue`), merge `tools/list`, per-upstream tokens.
4. [ ] **`agent-escrow connect` stdio bridge.** A small command that Claude Desktop / Code launch as a local MCP server and that forwards to the proxy. Replaces the separate stdio item above.
5. [ ] **Better review context + edit before approve.** Show the agent's stated task and a plain-English summary; let a reviewer change arguments before approving, with the original and edited versions in the audit log.

### Security differentiators
6. [ ] **Tool-definition pinning.** Record each tool's name, description and schema the first time it's seen; if it changes later, hold calls to it and alert (protects against tool poisoning / "rug pulls").
7. [ ] **Two-person approval for CRITICAL** and no approving your own agent's actions (separation of duties).
8. [ ] **Kill switch.** Pause one agent or all agents at once; calls made while paused are held or refused.
9. [ ] **Hide secrets in stored arguments.** Mask tokens, passwords and keys in the database, dashboard, Slack and exports.
10. [ ] **Keys managed in the database.** Hashed keys with an admin API/page; rotate and revoke without a restart (restarts reject pending actions today).

### Cutting approval overload
11. [ ] **Temporary approvals:** "allow `create_issue` from this agent for 1 hour", audited, with expiry. Pairs with **#7 per-agent / per-environment policies**.
12. [ ] **Policy test / replay:** run last week's calls against a new policy and show what would have changed before switching it on.

### Selling pilots
13. [ ] **Landing page, 2-minute demo video, and a GitHub MCP setup guide.**

### After that
- [ ] **#6 Claims, assignment, escalation, SLA timers** (needed once there's more than one reviewer).
- [ ] **#10 Agent SDK** (Python/Node `EscrowClient`).
- [ ] **#9 Postgres + cross-instance signalling.** Biggest job; only when one instance isn't enough.

**Wait until a customer asks:** SSO, mobile app (#17), LLM risk scoring (#15), Git policy sync (#16), integrations marketplace (#18).

## Status of the original 18 items

| # | Item | Status | Gaps |
|---|---|---|---|
| 1 | Auth | Partial | API keys + roles only; no JWT / SSO (OIDC/SAML) |
| 2 | Real MCP forwarding | Done (HTTP) | stdio upstreams need a bridge |
| 3 | SSE real-time | Done | |
| 4 | Notifications | Partial | Slack, webhook, PagerDuty done; no Teams, email, OpsGenie |
| 5 | Docker + deployment | Done | Fly.io steps documented, not tried |
| 6 | Claims / escalation / SLA | Not started | |
| 7 | Per-agent / per-env policies | Not started | |
| 8 | Conditional rules | Done | Argument rules (PR #11); no per-agent rate limits |
| 9 | PostgreSQL | Not started | |
| 10 | Agent SDK | Not started | |
| 11 | Audit trail | Mostly done | Hash chain, verify, CSV/JSONL export and signed checkpoints done; no PDF, no automatic retention, nothing schedules checkpoints |
| 12 | RBAC | Partial | Roles done; no teams, no user management, admin ≈ approver |
| 13 | Observability | Done | Metrics, histogram, JSON logs, Grafana |
| 14 | TLS | Partial | Via optional Caddy profile or your own load balancer |
| 15 | LLM risk scoring | Not started | |
| 16 | Policy-as-code Git sync | Not started | |
| 17 | Mobile app | Not started | |
| 18 | Integrations marketplace | Not started | |

## Known limits (documented in DEPLOY.md)

- **Single instance only.** Held calls wait inside the proxy process; startup rejects anything still pending.
- **Restarts and key rotation reject pending actions.**
- **Audit rows are never deleted automatically**; deleting them shows up as a broken chain.

## Done in PR #1 (security audit fixes)

- Lost approvals during slow notifications
- Agent's escrow key leaked to the upstream
- Non-`tools/call` methods bypassed escrow and audit
- Fail-open defaults (no keys = admin; missing upstream = fake success)
- Classifier bypass (`get_and_remove_user`) and false positives (`get_credit_score`)
- Forwarding: SSE responses, session headers, notifications, execution outcome
- CORS preflight, query-string keys, dev-mode `*` CORS
- Hash-chained audit log + export/verify; Slack escaping; PagerDuty resolve
- Dashboard error handling; Docker/Compose hardening; README, DEPLOY.md, `.env.example`
