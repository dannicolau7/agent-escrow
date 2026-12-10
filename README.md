# AgentEscrow

> Sold as **Grafton Approvals**, which is the name the reviewer dashboard shows.
> The software, the repository, the CLI, the Docker image and every `ESCROW_*`
> environment variable keep the name `agent-escrow`, and nothing here is
> renamed. If you are operating it, this file uses the name you will see in
> logs and configuration.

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
| `ESCROW_POLICY_PATH` | Path to your own policy file. It **replaces** the shipped `proxy/policies.yaml` completely, so start from a copy of that file. Blank: the shipped file. If the named file is missing, unreadable, not a regular file or has any mistake in it, the proxy refuses to start; it never falls back to the shipped file. The path and SHA-256 of the file in use are written to the audit log at startup (`server.started`) |
| `ESCROW_AUTO_APPROVE` | `verbs` (default): tools on `always_allow`, or whose name reads as a plain read, run without review. `listed`: only tools on `always_allow` do; everything else is held. Use `listed` in production, with your own `always_allow` (the shipped list is an example: see "The shipped lists are examples") |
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

Tool names are split into words (`get_user`, `get-user` and `getUser` all become `get user`). Rules in `proxy/policies.yaml` (or the file named by `ESCROW_POLICY_PATH`), highest precedence first:

1. `always_hold` / `always_allow` — exact tool names. A name made of the same words as an `always_hold` entry (`getNetworkRequest`, `get-network-request`, a trailing space) is held like the entry; `always_allow` stays exact. An `always_hold` entry can carry the label the reviewer sees: `{name: deploy_one_off_dyno, risk_level: HIGH, category: SYSTEM}`. A plain name gets the label the word lists give it.
2. **Reads by name** → auto-approved. The name must be written in ASCII letters, digits and `_ - . / :` only (a look-alike letter, a zero-width character or a trailing space holds it), have no chaining word (`and`, `then`, `or`, …) and take one of three forms:
   - **Read verb first**: `get`, `list`, `search`, `read`, `describe`, `find`, `retrieve`, `count`, `show`, `view` (`get_user`, `find_projects`).
   - **A listed namespace, then a read verb**: `jira_get_issue`, `linear_getIssues`, `API-get-user`, `kv_list`. The namespaces are the `read_namespaces` list: vendor and product prefixes of public servers. Add your own server's prefix; only the first word is compared and one word is skipped. `api` names no product (`generic_namespaces`), so behind it the read verb needs a word after it that names what is read: `API-get-user` passes; `api_get`, `api_get_request`, `api_get_v2` and `api_user_list` are held.
   - **A listed namespace, and a read verb as the last word** (`get`, `list`, `describe`, `show`, `search`): `storage_account_list`, `sql_db_get`. This form is the strictest: any mutation word after the namespace holds the call (`storage_message_post_list`), and so does a name of more than 6 words.

   `count`, `show` and `view` are nouns as well as verbs (`noun_read_verbs`), so a name led by one of them is checked as strictly as the last form: `view_file` and `count_rows` pass, `view_update`, `count_increment` and `slack_view_push` are held.

   A read verb anywhere else never counts: `azurebackup_governance_soft-delete`, `appconfig_kv_lock_set`, `mark_read` and `widget_account_list` (no listed namespace) are held. In every form a destructive word holds the call (`get_user_delete`, `jira_get_issue_delete`), and so do names that hand over secrets or a shell (`get_secret`, `list_api_keys`, `read_env`, `get_otp`, `read_clipboard`, `retrieve_session`, `list_environment_variables`), names with a state-changing word (`get_config_set`, `read_exec`, `find_replace`, `list_update`, `list_move`) and names with a `state_words` verb (`get_export`, `jira_get_download`, `compute_vm_reboot_get`, `kv_lock_get`). `fetch`, `query`, `execute`, `export` and `download` are not read verbs: they fetch URLs, run SQL or code, or move data out; a read verb straight before `url` is held for the same reason (`read_url`, `api_get_url`), and so is a read taken from an address (`get_content_from_url`, `get_page_by_url`).

   Hold words are also found behind a digit, a version or a change of case (`get_delete2`, `kv_deletev2_get`, `get_DELETEuser`), and the destructive, secret and code-running ones glued to another word (`get_deleteall`, `keyvault_secretvalue_get`, `get_user_deletion`). Any hold word with `all` stuck to it counts as that word (`get_updateall`, `mysql_server_killall_list`); other words glued to a milder hold word are not found (`get_updateuser`, `get_sendmail` pass).

   These lists are deny lists: a verb nobody listed still passes behind a read verb (`get_frobnicate`), and a few words that real reads use as nouns are held only in some positions (`run` straight after the read verb: `search_run` is held, `get_workflow_run` passes; `commit` and `query` only in the last-word form). With `ESCROW_AUTO_APPROVE=listed` this whole step is skipped: only `always_allow` runs without review, because a name is not proof of what a tool does.
3. Mutation word lists. Every list is checked and the highest risk gives the label:

| Risk | Example words | Category |
|---|---|---|
| CRITICAL | delete, drop, destroy, purge, remove, erase, wipe, kill, reset | DESTRUCTIVE |
| HIGH | rollback, revert, cleanup, unlink, logout, clear, flush | DESTRUCTIVE |
| HIGH | exec, execute, eval, shell, bash, ssh, psql, kubectl, helm, command, script; `start_process`, `call_aws` | SYSTEM |
| HIGH | secret, credential, password, token, key (not a keyboard key: `press_key` is MEDIUM), env, session, otp, mfa, presigned, clipboard, dotenv, appsettings; one-word forms such as apikey, accesskey, connectionstring, kubeconfig, sas, cookie; `connection_string`, `environment_variables`, `database_url` as two words | SENSITIVE |
| HIGH | refund, charge, transfer, pay, withdraw, purchase, payment, invoice, subscription, coupon, price | FINANCIAL |
| MEDIUM | a read verb straight before url, uri, webpage (`read_url`); `from_url`, `by_url`, `url_content` | NETWORK |
| MEDIUM | send, email, notify, publish, post, broadcast | COMMUNICATION |
| MEDIUM | update, write, push, create, deploy, run, merge | GENERIC_WRITE |

4. Anything else is **held** (fail-safe) as MEDIUM / GENERIC_WRITE.

Tools that run SQL the caller writes (`query`, `run_sql`, `mysql_query`) are MEDIUM by name and raised by the SQL argument rules below, so a `SELECT` does not look like a `DROP`.

The server's own `readOnlyHint` (and every other MCP annotation) is **not used**. It is the server's claim about itself; some servers set it on tools that call a paid model or save a file.

### The shipped lists are examples

`always_allow`, `always_hold` and `read_namespaces` in the shipped `policies.yaml` are **examples, not a policy for your server**. Most of the names (`web_search`, `execute_code`, `run_command`, `merge_pr`) exist on no real server. Before production, read your upstream's `tools/list` and write your own lists.

What the shipped lists pass, measured on 1,492 tools from 48 public MCP server listings (`test_data/real_tool_names.json`):

| Mode | Runs without review |
|---|---|
| `listed` | 7 tools, all from two servers: `git_status`, `git_log`, `git_diff`, `git_show`, `git_diff_unstaged`, `git_diff_staged` (mcp-server-git) and `directory_tree` (filesystem). Every other call is held, including every read of Linear, Jira, GitHub, Slack, Stripe or Azure, until you add it to `always_allow` |
| `verbs` (default) | 538 tools: 71% of the 759 plain reads. 221 plain reads (29%) are still held, and none of the 733 tools that write, delete, send, pay, run code, drive a browser or fetch a URL passes |

`test_real_tool_names.py` holds both numbers: zero tools that are not plain reads may pass in either mode, and the share of reads held may not go up. It went up once, from 212 to 221, when the state words, `update` and `session` began to hold a name in every form: nine plain reads (two Notion block reads, two Linear project-update reads, two link reads and three session reads) were traded for holding names such as `get_export`, `list_update` and `retrieve_session`. Outside that survey the same words hold more reads, for example `list_open_issues`, `get_build` and `get_backup`: put the ones your server has on `always_allow`.

Two things a name cannot tell you are covered by the shipped argument rules (see [Shipped argument rules](#shipped-argument-rules)): a read tool that fetches a URL when asked (`read_file` with `isUrl: true` or a URL as `path` is held), and a read that returns secrets (`read_file` of `.env` or a key file; `kubectl_get` with `resourceType: secrets`, and any kubectl tool with `secret` anywhere in its arguments). What they do not cover: a generic SQL read tool still reads any table (`read_query`), and a read that takes an address in an argument named `url` (`get_sentry_resource`) goes where the address says; the survey file marks those tools with a note. If that matters for your server, use `listed` mode or add a hold rule.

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

- **Conditions** are keyed by argument path (`query`, `options.force`, `items.0.id`), by `"*"` (any key or value anywhere; hold rules only), or by `"~regex"` (every value under an argument whose *name* matches, at any depth, inside lists and nested objects; hold rules only). Names are matched in snake_case, so `"~(^|_)paths?(_|$)"` covers `path`, `repo_path`, `filePath` and `paths: [...]` (write the plural yourself: without the `s?` it does not cover `paths`). Operators: `regex`, `not_regex`, `equals`, `in`, `gt`, `gte`, `lt`, `lte`, `exists`. String comparisons ignore case and surrounding spaces. Regexes ignore case; start one with `(?x)` to spread it over lines with comments, or with `(?s)` to let `.` cross line breaks.
- **`read_as`** (beside `regex` / `not_regex`) says what the text is, so a rule is not fooled by how it is written. `read_as: path` tries the regex on every way the same path can be spelled: percent-encoding (repeated), backslashes, `./` and `../`, doubled slashes, trailing dots and spaces, Unicode look-alikes, tabs and newlines, invisible characters, control characters at either end. A hold rule matches if any spelling matches; an allow rule needs every spelling to pass. `read_as: sql` blanks string literals, quoted identifiers and comments first, so `WHERE note = 'please delete'` is not a `DELETE`. It only does so when every database would read the quotes the same way: a backslash, backtick, `$tag$`, `[`, `#`, `//`, triple quotes, a prefixed literal such as `E'..'`, a nested or `/*!` comment, a non-ASCII character or anything left unclosed means nothing is blanked and every word counts.
- A `"*"` or `"~regex"` condition also reads a list of words as one line, and `"~regex"` reads all the matching arguments as one line, so `command: "rm", args: ["-rf", "/"]` is seen as `rm -rf /`. The agent chooses the order of the keys it sends, so the arguments are read in the other orders too (`args` before `command`). A number at the end of an argument name is ignored: `file1` and `path_2` are a file and a path.
- **`unless_always_allow: true`** (hold rules only) skips the rule for tools on `always_allow`. Use it for a rule about what a kind of tool is for (a fetch tool takes URLs), not for a danger in one call.
- **`hold` rules** hold the call and can only *raise* its risk. They beat `always_allow` and `allow` rules. If the argument is present but can't be checked (sent as `"75"`, `[75]`, `"nan"`, a huge string…), the rule still holds, so an agent can't dodge it with odd types.
- **`allow` rules** auto-approve only when every argument is present with the expected type, and never override `always_hold`. They must name their tools. Because an allow rule vouches for the whole call, it is strict: exact `tools` only (no `tool_pattern`), numbers must be real numbers and not text such as `"49"`, `lt`/`lte` needs a lower bound so `-5000` cannot pass, and any argument without a condition must be listed in `other_args` or the rule does not match.
- A missing argument matches neither, except `exists: false`.
- The rule that decided is shown in the audit log (`detail.rule`).
- Regexes run on text the agent controls (up to 100,000 characters per value). Avoid patterns that backtrack badly, such as `[^;]*;?\s*\Z`, two `\s*` in a row, a lookahead that runs to the end of the text (`(?!.*\.pub$)`), or an unbounded `.*` between two words; use bounded repeats like `{0,500}` and possessive ones like `\s*+`. `test_argument_rules.py` and `test_shipped_argument_rules.py` time the shipped rules against hostile input.
- A call that is too big to read quickly is held by every `"*"` and `"~regex"` hold rule, as one that cannot be checked: more than 5,000 keys and values, argument names of 100,000 characters in all, or 400,000 characters for one condition to read (each spelling of a path counts). Whatever an agent sends, classifying it takes well under a second.
- A mistake in the file (unknown section, key or operator, a section that appears twice, bad regex, an allow rule without tools, `default_action` other than `hold`, a list written as text or left empty such as `words: delete`, `always_hold:` or `argument_rules:`, an unknown `risk_level`, a read verb that is also a mutation word, a name on both `always_hold` and `always_allow`) **stops the proxy from starting**, rather than silently skipping the rule. So does a missing or unreadable file.

#### Shipped argument rules

| Rule | Holds | Risk |
|---|---|---|
| `secret-file` | A path-, key- or URI-like argument of **any** tool that names a secret: `.env` (also `.env.local`, `prod.env`, `.envrc`), `id_rsa` / `id_ed25519`, anything in `.ssh/` `.aws/` `.azure/` `.gnupg/`, `.kube/config`, `.docker/config.json`, `.git/config`, `.npmrc`, `.netrc`, `.pgpass`, `.git-credentials`, `*.pem`, `*.key`, `*.tfstate`, `/etc/shadow`, `/proc/N/environ` (and `/proc/N/task/N/environ`), `/run/secrets/`, `secrets.yaml` | HIGH / SENSITIVE |
| `secret-file-in-command` | The same files named in a command, script or code argument (`cat ~/.ssh/id_rsa`) | HIGH / SENSITIVE |
| `secret-resource` | `kubectl_get(resourceType: "secrets")` and the like | HIGH / SENSITIVE |
| `kubectl-secrets`, `kubectl-secrets-any-argument` | kubectl tools, more strictly: `resourceType` with `secret` anywhere in it or of an odd type (`null`) on `kubectl_get` / `kubectl_describe`; `secret` anywhere in the arguments of any tool named `kubectl…`, `kube…` or `k8s…` (`kubectl_get(resourceType: "pods", name: "secret/db")`) | HIGH / SENSITIVE |
| `url-in-path-argument`, `url-flag-on-read` | A URL (`http`, `https`, `ftp`, any other scheme with a host, `\\host\share`; also behind a prefix some readers take off first: `url:http://`, `jar:http://`, `simplecache::https://`, `<http://…>`) in an argument meant for a local path, or `isUrl: true`. Skipped for tools on `always_allow` | MEDIUM / COMMUNICATION |
| `read-path-is-url`, `read-is-url` | The same two things for the exact arguments `path` and `isUrl`, on every tool, also one on `always_allow`, and failing closed: a URL with a host in `path` (a local `file:///` URL is a path); `isUrl` set to anything that is not plainly false (`null`, a list, `"yes"`) | MEDIUM / NETWORK |
| `cloud-metadata-address` | `169.254.169.254`, `metadata.google.internal` and other spellings (octal, hex, `169.254.43518`, one number), in an address-, path- or command-like argument | HIGH / SENSITIVE |
| `sql-destructive` | `DROP`, `DELETE`, `TRUNCATE`, `ALTER`, `PURGE`, … on SQL/query/database/table tools | CRITICAL / DATABASE |
| `sql-write`, `sql-several-statements`, `sql-statement-in-text`, `sql-function-with-side-effects` | `INSERT`, `UPDATE`, `CREATE`, `PRAGMA`, `ATTACH`, `REINDEX`, `SET ROLE`, `COMMENT ON`, `UNLOAD`, `EXPORT DATA`, `INSTALL`, `LOAD 'lib'`, …; more than one statement; a whole statement inside a string (`EXEC('drop table x')`); functions that run SQL, touch files or reach other machines (`load_extension`, `pg_read_file`, `dblink`) | HIGH / DATABASE |
| `sql-destructive-argument`, `sql-write-argument`, `sql-several-statements-argument` | The same, in an argument named `sql` (`sqlQuery`, `sql_statement`) of **any** tool: `read_rows(sql: "DROP TABLE users")` | CRITICAL or HIGH / DATABASE |
| `shell-destructive`, `shell-destructive-argument` | `rm -rf`, `… | sh`, `mkfs`, `dd of=`, `find -delete`, `git clean -f`, a reverse shell: on shell-named tools, and in a command / script / code / input argument of **any** tool (`start_process`, `call_aws`, `kubectl_generic`) | CRITICAL / SYSTEM |
| `shell-power-off`, `shell-power-off-argument` | `shutdown`, `reboot`, `halt`, `poweroff` on shell-named tools or in a command argument | CRITICAL / SYSTEM |
| `command-destructive-word` | A command argument containing `delete`, `terminate`, `destroy`, `--force`, `reset`, … (`kubectl delete`, `aws ec2 terminate-instances`) | HIGH / SYSTEM |

What these choices mean in practice:

- **Not held as secrets:** `.env.example`, `.env.sample`, `.env.template`, `.env.dist` (committed on purpose, no real values); `*.pub` (the public half of a key); `environment.md`, `docs/pem.md`, `src/env.ts`, a column called `pem`. `.envrc` **is** held: direnv files usually export secrets.
- **Why a URL is MEDIUM:** a "read" tool that takes a file path or a URL (desktop-commander `read_file`) sends a request to an address the agent chose, and the address can carry data out. That is the same kind of act as a `send_*` or `post_*` tool, which the name rules hold as MEDIUM / COMMUNICATION. Most such fetches are a documentation page; HIGH on each one would teach reviewers to click through. The cloud metadata address is the exception and is HIGH. An argument *named* `url` is not covered: that tool is a URL tool by design, and whether it runs unreviewed is decided by its name, `always_allow` or `ESCROW_AUTO_APPROVE=listed`.
- **Why `command-destructive-word` is HIGH, not CRITICAL:** a word in free command text is weaker evidence than a tool named `delete_x` (`grep -r delete src/` is harmless). CRITICAL is kept for syntax that is hard to mistake.
- **Still held although harmless** (the price of failing closed): a SQL keyword in another argument of a SQL tool (`read_query(query: "SELECT 1", note: "drop")`); a keyword in a string when the quoting is unusual (backticks, backslashes, non-ASCII text); a whole statement quoted in a string (`WHERE q = 'delete from x'`); `rm -rf` mentioned in an `input` or `code` argument.
- **Not caught:** a regex cannot follow a symlink, expand a wildcard (`cat .e*`), know every function that runs SQL from a string, or see a secret table (`SELECT * FROM secrets`: add a rule for your table names, there is a commented example). `resources/read` is passed through and does not go through argument rules at all. So also restrict the upstream server (allowed directories, a read-only database user), and prefer `ESCROW_AUTO_APPROVE=listed`.

Commented examples in the file cover auto-approving read-only SQL, sensitive table names and refunds under $50. A regex can't prove SQL is harmless, so pair a SELECT allow rule with a read-only database user.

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

### What `/mcp` refuses to read

Some request bodies are refused before the call is classified, stored or forwarded, because they hold values that cannot be stored or passed on safely:

- **Text with half of a UTF-16 surrogate pair** (the JSON escape `\ud800` on its own, or the same as raw bytes). It is not valid Unicode. Answer: `-32600 Invalid Request`. A complete pair, such as an emoji written as two escapes, is fine.
- **`NaN`, `Infinity`, `-Infinity`.** They are not JSON. Answer: `-32700 Parse error`.
- **A number too large to represent**, such as `1e400`. Answer: `-32600 Invalid Request`.
- **Lists or objects nested more than 100 levels deep**, counting the request itself. It is valid JSON, but a stored row like that made the same reviewer endpoints fail. Answer: `-32600 Invalid Request`.

Each refusal is written to the audit log as `rpc.refused` with the reason only (`lone_surrogate`, `non_finite_literal`, `number_overflow`, `too_deeply_nested`); nothing from the body is recorded. With agent signatures on, the signature is still checked first.

Before this check, one such request could make `/api/pending`, `/api/history` and `/api/audit` answer 500 for every reviewer. If a database already holds such a row, those endpoints and the live event stream now show it with each bad character replaced by `�` (U+FFFD) and each such number as the text `"NaN"`, `"Infinity"` or `"-Infinity"`, and anything nested deeper than a request may be as the text `"[nested too deeply to show]"`. The stored row and the audit hashes are not changed. An upstream reply holding such values or nested that deeply is reported to the agent as an invalid upstream response (`-32004`).

## Client timeouts

Many MCP clients give up on a request after about 60 seconds; a human review can take minutes. Two ways to handle it:

- **`wait` mode (default).** If the client accepts `text/event-stream` (Streamable HTTP clients do), a held call is answered with an SSE stream. While it waits, the proxy sends a `notifications/progress` message every `ESCROW_HEARTBEAT_SECONDS` if the request carried `_meta.progressToken` (or an SSE comment otherwise), then the final result. Clients that reset their timeout on progress (e.g. the MCP TypeScript SDK's `resetTimeoutOnProgress`) stay connected. A client that does not accept `text/event-stream` gets one plain JSON answer when the review is over.

  A held call is withdrawn as soon as the agent stops waiting for it, so it can't be approved and run later with nobody waiting:
  - **The agent disconnects**, with either kind of answer: REJECTED, "Agent disconnected before review."
  - **The agent sends `notifications/cancelled`** for the call and keeps the connection open, which is what the MCP SDKs do when their own request timeout runs out: REJECTED, "Agent cancelled the call before review." Only the agent that made the call can do this: the notification must come with the same API key and the same `Mcp-Session-Id` (or none on both), and name the JSON-RPC id of the held call. The notification is not passed to the upstream, which never saw that request. Any other `notifications/cancelled` is forwarded as before.

  Both are in the audit log as `action.cancelled`. Once a reviewer has approved, the call is with the upstream and cannot be taken back: if the agent leaves then, the tool still runs to the end and its outcome is recorded (`action.executed` or `action.execution_failed`, with `result_delivered: false`). If the approval and the agent leaving land in the same instant, the approval stands but the call is not sent: the action shows as a failed run ("the agent was gone before the call was sent upstream") with an `action.not_sent` audit entry. If the proxy itself is shut down while the tool is running, the action is recorded as `execution_status: UNKNOWN` with an `action.execution_interrupted` audit entry: it was sent, and nobody knows how it ended.
- **`async` mode** (`ESCROW_HOLD_MODE=async`). Works with any client timeout. A held call is answered at once, and the agent asks the `escrow_get_result` tool for the outcome. Approved calls run in the background, reusing the original MCP session. An agent can only read results of its own calls. Unreviewed actions expire after `ESCROW_HOLD_TIMEOUT`.

  What the agent receives in `async` mode:

  | When | Result |
  |---|---|
  | `tools/list` | The upstream's tools plus `escrow_get_result`. Every tool's `outputSchema` is removed (see below). |
  | A call that is held | `isError: false`. `content`: text starting `HELD FOR HUMAN REVIEW`, saying the call has **not** run, with the `action_id`. `structuredContent` and `_meta["agentescrow/action"]`: `{"status": "PENDING", "action_id": "act_…", "tool_name": "…"}`. |
  | `escrow_get_result`, still waiting | `isError: false`. `structuredContent` and `_meta["agentescrow/action"]`: `{"status": "PENDING", "action_id": …}`. Just after approval, while the tool runs: `{"status": "APPROVED", "action_id": …, "execution": "RUNNING"}`. |
  | `escrow_get_result`, rejected or timed out | `isError: true`. `{"status": "REJECTED", "action_id": …, "reason": "…"}` in both places. |
  | `escrow_get_result`, approved and run | The tool's own result: `content` and `structuredContent` exactly as the upstream returned them. Escrow adds only `_meta["agentescrow/action"]`: `{"status": "APPROVED", "action_id": …, "execution": "SUCCEEDED", "approved_by": "…"}`. |
  | `escrow_get_result`, approved but the tool failed | `isError: true`. `{"status": "APPROVED", "action_id": …, "execution": "FAILED", "error": …}` in both places. |
  | `escrow_get_result` with an unknown id, or another agent's | JSON-RPC error `-32602`, `Unknown action_id`. |

  To tell whether an answer is final, read `_meta["agentescrow/action"]`: it is always escrow's (if the upstream sends that key itself, it is removed or replaced), while `structuredContent` belongs to the tool once the call has run. A result without it is the tool's own answer to a call that was not held. Escrow never adds fields to a tool's `structuredContent`.

  Why `outputSchema` is removed: client libraries such as the official MCP SDKs check each result against the schema from `tools/list` and raise when it does not fit. The "held" answer is not the tool's output, so it cannot fit a schema with required fields. Without the schema the client accepts it and the agent gets its `action_id`. The tools' results are not changed. In `wait` mode schemas are passed on untouched, because there the answer to a held call is the tool's real result or an error.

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

Every hold, decision, timeout, withdrawal by the agent, auto-approved call, forwarded read, refused method, ended session and execution outcome (including "outcome unknown") is written to `audit_log`. Rows are hash-chained (HMAC-SHA256 with `ESCROW_AUDIT_KEY`), so editing or deleting a row is detected by `/api/audit/verify`. Without `ESCROW_AUDIT_KEY` the chain still detects edits, but someone with database access could rebuild it.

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
├── test_data/            # Tool names from public MCP servers (classifier corpus)
└── test_*.py
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
