# Deploying AgentEscrow

## 1. Docker Compose (self-hosted)

```bash
cp .env.example .env          # fill in keys, MCP_UPSTREAM_URL, GRAFANA_PASSWORD
printf '%s' "sk_..." > escrow_scrape_key.txt   # the viewer key you gave Prometheus in ESCROW_KEYS
docker compose up -d --build
```

- The proxy is published on `127.0.0.1:4000` only. Prometheus (`:9090`) and Grafana (`:3000`) are also bound to localhost; reach them through an SSH tunnel or put them behind your own auth.
- The proxy **refuses to start** in production mode if `ESCROW_KEYS`/`ESCROW_API_KEY` or `MCP_UPSTREAM_URL` is missing. Check `docker compose logs proxy`.
- Data lives in the `escrow-data` volume (`/data/escrow.db`). Back it up with `docker compose cp proxy:/data/escrow.db ./backup.db` (stop the proxy first, or use `sqlite3 .backup`).

### HTTPS

Never expose port 4000 directly to the internet: API keys travel in headers. Either:

- **Built-in Caddy profile** (automatic Let's Encrypt): set `ESCROW_DOMAIN=escrow.example.com` in `.env`, point DNS at the host, open ports 80/443, then
  ```bash
  docker compose --profile tls up -d
  ```
- **Your own load balancer / ingress** terminating TLS and forwarding to port 4000. Set `ESCROW_BIND=0.0.0.0` only if the port is not reachable from the internet.

Set `DASHBOARD_URL` to the public `https://…/ui/` address so notification links work.

## 2. Fly.io

```bash
fly launch --no-deploy                     # uses the Dockerfile
fly volumes create escrow_data --size 1
fly secrets set ESCROW_KEYS='…' MCP_UPSTREAM_URL='…' MCP_UPSTREAM_TOKEN='…' ESCROW_AUDIT_KEY='…'
# Recommended: ESCROW_AUTO_APPROVE=listed, with the upstream's read-only tools added to
# always_allow in your policy file (ESCROW_POLICY_PATH; the shipped list is an example and passes
# almost nothing real). The default trusts tool names to mean what they say.
# Optional signed audit checkpoints and approval receipts: mount an Ed25519 key as a file and
# set ESCROW_AUDIT_SIGNING_KEY to its path (see "Signed checkpoints" and "Approval receipts"
# in README.md).
```

In `fly.toml` mount the volume at `/data`, set `internal_port = 4000`, and **keep exactly one machine** (`fly scale count 1`), because of the single-instance limit below. Fly terminates TLS for you.

## 3. Connecting an agent

Point the agent's MCP client at `https://<host>/mcp` (Streamable HTTP) with header `Authorization: Bearer <agent key>`.

To make each agent prove itself on every request, register a signing key for it (`python -m proxy.agent_identity keygen PATH --label <agent label>`, run where the database is, or make the pair on the agent's machine and paste the public key into the dashboard as an admin), have the agent sign its requests, and set `ESCROW_AGENT_SIGNATURES=warn`, then `required` once the warnings stop. Behind a proxy that rewrites the `Host` header set `ESCROW_PUBLIC_AUTHORITY` to the host agents call. An agent that cannot sign its own requests runs the signer (`python -m proxy.signer`, or the single `escrow-signer` program where there is no Python) beside it and connects to `http://127.0.0.1:4010/mcp` instead. See "Agent signatures" in the README.

Client request timeouts matter: many clients give up after ~60 s, but a review can take minutes. Either raise the client's timeout above `ESCROW_HOLD_TIMEOUT` (or enable its reset-on-progress option; the proxy sends progress heartbeats), or set `ESCROW_HOLD_MODE=async` so held calls answer immediately and the agent polls `escrow_get_result`. In `wait` mode a call the agent gives up on (it disconnects, or its SDK sends `notifications/cancelled` on timeout) is rejected at once and has to be sent again, so a timeout that is too short shows up as "Agent cancelled the call before review" in the history. In `async` mode `tools/list` shows no `outputSchema` for any tool, so that clients which check results against the schema accept the "held" answer; the README lists exactly what the agent receives. See "Client timeouts" in the README.

Restarting the proxy while an approved call is still running upstream records that action as `execution_status: UNKNOWN` (`action.execution_interrupted` in the audit log). Check with the upstream system whether it ran before anyone repeats it.

If an agent's run ends whenever a reviewer says no, set `ESCROW_REJECTION_STYLE=tool_result`: the rejection then comes back as a tool result marked as an error, with the reviewer's reason, instead of a protocol error that the client library raises as an exception.

The upstream must speak MCP over Streamable HTTP. Servers that only support stdio need an HTTP bridge in front of them (for example `mcp-proxy` / `supergateway`).

A stateful bridge keeps one server process per session. The proxy forwards the client's `DELETE /mcp` so the bridge can free it when the agent closes the session. Agents that never close their session, and agents behind the signer (which forwards only POST), leave it to the bridge's own timeout, so set a short one (for example `supergateway --sessionTimeout`).

**Slow tools.** Set `MCP_UPSTREAM_TIMEOUT` (default 30 s) above your slowest tool. An upstream that answers in plain JSON sends nothing until the tool has finished, so a 35-second tool hits the default. A call that was sent and got no answer in time is recorded as **outcome unknown**, not failed: it may have run. Check the real system before approving the same call again.

## Logs

The proxy writes one JSON line per event to stdout. Uvicorn's access log is off (`--no-access-log` in the image, `access_log=False` in `python -m proxy`), because it prints the full URL and the dashboard's event stream sends its key as `/api/events?api_key=…`. If you start uvicorn yourself, keep both flags:

```bash
uvicorn proxy.main:app --host 0.0.0.0 --port 4000 --workers 1 --proxy-headers --no-access-log --timeout-graceful-shutdown 5
```

If the access log is on anyway, the proxy replaces the key with `[redacted]` before the line is written. A TLS proxy in front (Caddy, nginx, a load balancer) has its own access log: turn off query-string logging there, or strip `api_key` from it.

## Policies

The shipped rules are in `proxy/policies.yaml`, baked into the image. To use your own, copy that file, edit the copy, and point `ESCROW_POLICY_PATH` at it:

```bash
cp proxy/policies.yaml /etc/escrow/policies.yaml      # start from the shipped rules, not from an empty file
ESCROW_POLICY_PATH=/etc/escrow/policies.yaml           # in .env, or in the service's environment
```

With Docker Compose, mount the file and set the variable to the path inside the container:

```yaml
    volumes:
      - ./policies.yaml:/config/policies.yaml:ro
    environment:
      - ESCROW_POLICY_PATH=/config/policies.yaml
```

- Your file **replaces** the shipped one completely. Rules you leave out (the secret-file, URL, SQL and shell argument rules, `always_hold`) are not applied. After an upgrade, compare your file with the new shipped file.
- The file is read at startup. If it is missing, unreadable, not valid YAML, or has a mistake (an unknown section or key, a section that appears twice, a bad regex, an `allow` argument rule without `tools`, `default_action` other than `hold`, a list written as text or left empty such as `words: delete`, `always_hold:`, `read_namespaces:` or `argument_rules:`, a read verb that is also a mutation word, a tool on both `always_hold` and `always_allow`), or is not a regular file, the proxy **refuses to start** and the error names the file and the rule. It never falls back to the shipped file. Check `docker compose logs proxy`.
- A change to the file takes effect at the next restart (which rejects pending actions).
- The path and SHA-256 of the policy in use are in the `server.started` audit entry, so you can show later which rules were in force.

See README → "Argument rules" for the rule format and what the shipped rules hold.

The shipped `always_allow`, `always_hold` and `read_namespaces` lists are examples. Before production, list your upstream's tools (`tools/list`) and write your own in your policy file: put its read-only tools on `always_allow` (needed for `ESCROW_AUTO_APPROVE=listed`, which otherwise holds nearly every call), its dangerous ones on `always_hold` with the risk level a reviewer should see, and its name prefix in `read_namespaces` if you stay on `verbs`. In `verbs` mode a read whose name has a word from the hold lists (`list_open_issues`, `get_build`, `get_session`) is held until you put it on `always_allow`. README → "The shipped lists are examples" shows what the shipped lists pass on 48 public servers.

Policy files written for earlier versions still load, unless they have one of the mistakes above (a misspelt key, a list left empty). One more thing changed for them: a held tool is now labelled by the highest-risk matching word list instead of the first.

## Operational limits — read before going to production

- **Single instance only.** Held calls wait inside the proxy process, and on startup the proxy rejects every action still marked pending. Run one container with one worker. Scaling out needs a shared store and cross-instance signalling (Postgres `LISTEN/NOTIFY` or Redis), which is not built yet.
- **Restarts reject pending actions.** Agents receive an error and must retry. Deploy during quiet periods.
- **Rotating keys** means editing `ESCROW_KEYS` and restarting (which rejects pending actions).
- **Bodies `/mcp` refuses.** Text that is not valid Unicode (half a surrogate pair), `NaN`/`Infinity`, numbers too large to represent and lists or objects nested more than 100 levels deep are refused with a JSON-RPC error and audited as `rpc.refused`. A database written by a version before this check may hold such a row; the reviewer API shows it with the bad characters (or the too-deep part) replaced instead of failing. See README → "What `/mcp` refuses to read".
- **Mirrored headers.** A request whose `Mcp-Method` or `Mcp-Name` header disagrees with its body is refused with HTTP 400 and JSON-RPC `-32020`, and so is one that carries any mirrored header without `MCP-Protocol-Version: 2026-07-28` or later. If a proxy, WAF or load balancer in front of AgentEscrow adds or rewrites those two headers, it will cause 400s: have it pass them through untouched, or not set them at all. `Mcp-Param-*` headers are forwarded unchanged and not checked against the body — only the upstream has the schema needed to check them — so **do not route, rate-limit or authorise on `Mcp-Param-*` in front of the proxy**. They also carry tool arguments in cleartext: turn off header logging there, as you already do for query strings. Clients on older MCP revisions send no such headers and are unaffected. See README → "Mirrored headers".
- **Request body limit.** A body larger than `ESCROW_MAX_BODY_BYTES` (default 4 MiB) gets HTTP 413, audited as `rpc.too_large`. If your tools legitimately take larger arguments, raise it — and raise any `client_max_body_size` (nginx) or equivalent in front of the proxy to match, or that component will answer 413 first. The limit is also what bounds how much one agent can write into the audit log, which is never deleted.
- **An agent can still fill the review queue.** A call carrying `params.requestState` is never auto-approved, so any agent can turn a read into a pending action and make reviewers work. Nothing runs without a human, but watch `escrow_pending_count` and `escrow_actions_total` on `/metrics` and alert on them: there is no per-agent hold-rate limit yet.
- **Audit retention**: rows are never deleted automatically. Export with `/api/audit/export` and archive; deleting rows will show up as a broken chain in `/api/audit/verify`.
