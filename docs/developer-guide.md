# Developer guide

Technical reference for the FinTether Rust workspace: crates, protocol, operator surfaces, declared tools, tests, and integration hooks.

- Operator API details: [http-api.md](http-api.md)
- Self-host (operators): [getting-started.md](getting-started.md)
- Localhost Standard: [standard-quickstart.md](standard-quickstart.md)
- Maintainer build/legacy demo: [developing.md](developing.md)
- Production TLS / audit / policy: [production-deployment.md](production-deployment.md)
- Optional FinShield backend: [finsafe-backend.md](finsafe-backend.md)

## Architecture (components)

Standalone overview ([`architecture.png`](architecture.png); source and export steps in [`architecture.render.md`](architecture.render.md)):

![FinTether architecture: agents call the gateway over MCP or HTTP; the enrolled device maintains an outbound session; policy and approval run on-device; optional FinShield execution guard; audit logs are local JSONL on gateway and device.](architecture.png)

```mermaid
flowchart LR
  subgraph cloud["FinTether gateway (fintether-gateway)"]
    GW["fintether-gateway<br/>TLS · SPKI pin · signed frames · presence"]
    MCP["MCP /mcp<br/>list_devices · call_device_tool<br/>delegate_task · get_task · cancel_task"]
    AUTH["Authority · enrollment"]
    GAUD[("Gateway audit<br/>hash-chained JSONL (local)")]
    GW --- MCP
    GW --> AUTH
    GW --> GAUD
  end
  subgraph agents["Agents and operators"]
    A1["MCP client"]
    A2["HTTP API caller"]
  end
  A1 -->|MCP + token| MCP
  A2 -->|HTTP admin| GW
  subgraph device["Enrolled device (fintetherd)"]
    D["fintetherd · outbound session"]
    POL["Policy + allowlist · tools.toml"]
    APR["Device approval"]
    subgraph tools["Allowlisted tools"]
      T1["command"]
      T2["mcp_stdio"]
      T3["long_running declared tools"]
      T4["built-in fs tools"]
    end
  DAUD[("Device audit<br/>hash-chained JSONL (local)")]
  D --> POL --> APR --> tools
  D --> DAUD
  end
  D <-->|"outbound wss · results on session"| GW
```

| Crate | Role |
|-------|------|
| `fintether-protocol` | Envelopes, errors, task/tool types; JSON Schema + test vectors |
| `fintether-agent` | Embeddable device daemon library: `ToolProvider`, `DelegateCatalog`, policy, approval/audit traits, pluggable `Transport` (default `wss`) |
| `fintether-server` | Gateway library + `fintether-gateway` (device WSS, operator HTTP, **MCP**, hash-chained audit) |
| `fintetherd` | Headless daemon: built-in fs tools + hot-reloaded `tools.toml` (command / `mcp_stdio` / long-running bots), policy + device approval |
| `fintether-runtime` | Managed runtime catalog, install integrity checks, environment preparation (workspace MCP flows) |
| `fintether-audit` | Shared hash-chained JSONL audit types and verification used by gateway and device |
| `fintether-cli` | Dev cloud operator: enroll, list online, call tools, `delegate_task`, `get_task`, audit verify |
| `fintether-testkit` | Echo `ToolProvider`, fake `BotRunner` (test double only), programmable `ApprovalUi`, JSONL audit |
| `fintether-integration` | In-process and real-process gateway + device daemon tests |

## Core concepts

- **Protocol (v1):** Signed JSON **envelopes** around MCP-style JSON-RPC (`tools/call`, progress, results). Spec types and JSON Schema live in `fintether-protocol`.
- **Enrollment:** One-time code + device Ed25519 key → short-lived **device token** (dev `Authority` / `FileAuthority`).
- **Session auth:** Gateway issues a nonce; device proves possession with `(nonce, device_id, connection_count, timestamp)` before the session opens. **connection_count** increases on each clean connect (copied-key detection).
- **Tools:** Each tool has a declared **intent** tier: `read`, `write`, `destructive`, `human`. The device enforces intent and allowlist; callers cannot downgrade intent below the descriptor.
- **Offline behavior:** If a device is not online in the gateway presence store, tool calls fail (for example `device_offline`). There is **no** queue or automatic replay on reconnect.
- **Tasks:** `delegate_task` is an MCP alias for a named **long-running** declared tool. The device accepts immediately (`accepted` + `call_id`), then runs the bot through the **same** policy, approval, and audit path as `call_device_tool`. Poll via `get_task` or `GET /v1/tasks/{call_id}`; cancel in-flight work with **`cancel_task`** (including long-running tools started via `call_device_tool`). Stock **`fintetherd` does not use a separate bot runner**—local bots are `long_running` declared tools; `BotRunner` remains a test/embedder hook in `fintether-agent` / `fintether-testkit` only.

## Configuration and environment variables

### Gateway (`fintether-gateway`)

| Variable | Purpose |
|----------|---------|
| `FINTETHER_BIND` | Device WebSocket listen address (default `127.0.0.1:8787`) |
| `FINTETHER_HTTP_BIND` | Operator HTTP API (default `127.0.0.1:8788`) |
| `FINTETHER_MCP_BIND` | Streamable HTTP MCP (default `127.0.0.1:8789`, path `/mcp`) |
| `FINTETHER_DATA_DIR` | Persist `authority.json` (enrolments, connection counts); without it, authority is in-memory |
| `FINTETHER_GATEWAY_KEY_HEX` | Optional fixed gateway signing key (hex) |
| `FINTETHER_ADMIN_TOKEN` | Bearer token for all HTTP `/v1/*` routes |
| `FINTETHER_INSECURE_HTTP=1` | Disable HTTP bearer checks (**local dev only**) |
| `FINTETHER_MCP_ACCESS_TOKEN` | Single MCP bearer token (dev) |
| `FINTETHER_MCP_USER_ID` | User id mapped to that MCP token (default `mcp-dev-user`) |
| `FINTETHER_MCP_TOKENS_JSON` | JSON map of token → `user_id` |
| `FINTETHER_INSECURE_MCP=1` | Skip MCP bearer validation (**local dev only**) |

### Device daemon (`fintetherd`)

| Variable | Purpose |
|----------|---------|
| `FINTETHER_GATEWAY_WS` | Gateway WebSocket URL (default `ws://127.0.0.1:8787`) |
| `FINTETHER_DEVICE_TOKEN` | Token from enrollment (required) |
| `FINTETHER_KEY_FILE` | Ed25519 device private key (default `./fintetherd-data/device.key`) |
| `FINTETHER_AUDIT_LOG` | JSONL audit path |
| `FINTETHER_READ_ROOT` / `FINTETHER_SANDBOX_ROOT` | Roots for read vs write/destructive host tools |
| `FINTETHER_POLICY_FILE` | JSON policy for `approval-mode policy` |
| `FINTETHER_APPROVAL_MODE` | `policy` (default), `tty`, `always-deny`, `demo-always-approve`, or `full-access` |
| `FINTETHER_FULL_ACCESS=1` | Opt-in: local `prompt` tiers become allow; explicit/default deny remain deny (same as `--full-access`). Off by default |
| `FINTETHER_GATEWAY_PUBKEY_HEX` | Optional pinned gateway public key |
| `FINTETHER_EXECUTION_BACKEND` | `builtin` (default), `finsafe`, or custom—see [finsafe-backend.md](finsafe-backend.md) |

### CLI (`fintether-cli`)

| Variable | Purpose |
|----------|---------|
| `FINTETHER_HTTP` | Gateway HTTP base URL (default `http://127.0.0.1:8788`) |
| `FINTETHER_ADMIN_TOKEN` | Sent as `Authorization: Bearer` on HTTP calls |
| `FINTETHER_ALLOW_INSECURE_PLAINTEXT=1` | Allow `http://` admin base (**dev only**; distinct from gateway `FINTETHER_INSECURE_HTTP`) |

## API and CLI surface

Route reference: **[http-api.md](http-api.md)**.

### HTTP operator API

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/v1/enroll/mint` | Mint one-time enrollment code (`user_id` in body) |
| `POST` | `/v1/enroll` | Exchange code + `public_key_hex` for `device_token` / `device_id` |
| `GET` | `/v1/devices/online` | List online device ids (`?user_id=` optional filter) |
| `POST` | `/v1/tools/call` | Forward tool call to an online device |
| `GET` | `/v1/tasks/{call_id}` | Fetch async task status/result |

`delegate_task` is invoked through `/v1/tools/call` with `"tool": "delegate_task"` (see `fintether-cli delegate-task`).

### MCP (cloud agents)

Streamable HTTP MCP on `http://<FINTETHER_MCP_BIND>/mcp`.

| MCP tool | Purpose |
|----------|---------|
| `list_devices` | Devices visible to the token’s `user_id` + online flag |
| `call_device_tool` | Tool call over the device session |
| `delegate_task` | Accept goal; returns `call_id` immediately |
| `get_task` | Poll task status/result |
| `cancel_task` | Cancel in-flight task by `call_id` |

MCP calls are **user-scoped**. The HTTP admin API is **not** user-scoped on `/v1/tools/call`—use MCP or tighten gateway policy in production.

### `fintether-cli` subcommands

```text
mint-code, enroll, device, list-online, list-devices, call-tool, delegate-task,
get-task, revoke-device, pubkey-from-key, gen-key, audit-verify, spki-pin
```

Run `cargo run -p fintether-cli -- --help` for flags. HTTP subcommands require `--user-id` where the API is user-scoped (for example `call-tool`, `delegate-task`, `list-online` filter).

### Default host tools (`fintetherd`, non-`--demo`)

| Tool | Intent | Description |
|------|--------|-------------|
| `surface_info` | read | Hostname, OS, arch, uptime |
| `fs_list` | read | List under `read_root` |
| `fs_read` | read | Read small text file under `read_root` |
| `fs_write` | write | Write under `sandbox_root` (approval) |
| `fs_delete` | destructive | Delete under sandbox (approval + confirm) |

Implementation: `fintetherd/src/host_tools.rs`.

**Approval default:** `--approval-mode policy` writes a default `policy.json` when missing (`read=allow`, `write` / `destructive` / `human=prompt`, `default=deny`). The agent never prompts for `read`. Writes and human-intent tools go through the device approval UI; destructive calls always confirm (the policy file cannot auto-allow them). The only built-in prompt is a stdin TTY `[y/N]`. Without a TTY, a prompt is an immediate denial (`approval_denied`); a TTY that is not answered times out (capped at 30s). This does not add undeclared commands or allow writes outside `sandbox_root`.

**Full-access opt-in:** `--full-access`, `FINTETHER_FULL_ACCESS=1`, or `--approval-mode full-access` changes only local `prompt` tiers to allow for already-exposed tools; explicit `deny`, invalid rules and `default: deny` remain deny, including read/destructive tiers. It does not widen `read_root` / `sandbox_root`, add a shell, or change the default policy file. The daemon prints a startup warning that includes the selected execution backend and, if that backend is not `finsafe`, recommends `FINTETHER_EXECUTION_BACKEND=finsafe` (it does not require FinSafe). `--approval-mode demo-always-approve` remains available for unattended demos and is unchanged. When combined with `demo-always-approve`, full-access still loads/enforces local policy; `full-access` conflicts with `--approval-mode tty` and `always-deny`.

## Execution backends (`fintetherd`)

| Backend | What runs tools / bots |
|---------|-------------------------|
| **builtin** | Built-in `HostToolProvider` plus **`tools.toml`** declared tools. `delegate_task` is an MCP alias to a named long-running tool. |
| **finsafe** | Same tool surface; declared commands and FS ops (where practical) via external FinShield CLI (`finsafe`). See [finsafe-backend.md](finsafe-backend.md). |
| **external** | Integrator hook: custom `ToolProvider` at startup (`fintetherd/src/execution_backend.rs`). |

The device daemon always enforces allowlist, intent tier, approval UI, and gateway signatures regardless of backend.

`read_root` / `sandbox_root` and workspace path rules limit the file tools and file-transfer interface. They are not an OS sandbox for declared commands or workspace programs, which run with the daemon's OS account unless a backend such as `finsafe` confines them. For workspace execution, `inspect_device_workspace` reports the caller's effective access (gateway grant, device policy, task consent, backend), and refused calls include a `denial` layer and reason. See [workspace-execution.md](workspace-execution.md#effective-access-and-denied-operations).

## Declared tools (`tools.toml`)

Place `tools.toml` in the daemon data directory (mode **0600**, owner-only). Hot-reload matches `policy.json` (debounce, content hash, editor temp+rename safe). Each tool declares `name`, `description`, `kind` (`command` or `mcp_stdio`), `intent`, optional `long_running`, argv template (`{{field}}` placeholders validated against `input_schema`), env allowlist, timeout, output cap, and concurrency limit. Include a literal `--` in `args_template` before user-controlled segments when needed to block flag injection.

**Task statuses:** `succeeded` / `failed` / `timed_out` / `cancelled` for execution outcomes; `denied` for policy/approval refusals; `device_offline` when the device is not present.

**Shutdown:** Graceful shutdown cancels in-flight tasks and waits for child cleanup where implemented. **SIGKILL** does not run those handlers.

Example excerpt:

```toml
[[tools]]
name = "rg_find"
description = "Ripgrep search (read)"
kind = "command"
intent = "read"
command = "/usr/bin/rg"
args_template = ["--json", "{{pattern}}", "{{path}}"]
input_schema = { type = "object", properties = { pattern = { type = "string" }, path = { type = "string" } }, required = ["pattern", "path"] }

[[tools]]
name = "local-bot"
description = "Long-running local program (e.g. bot CLI)"
kind = "command"
intent = "write"
long_running = true
command = "/usr/local/bin/your-local-bot"
args_template = ["run", "--goal", "{{goal}}"]
input_schema = { type = "object", properties = { goal = { type = "string" } }, required = ["goal"] }
```

## Device display names

Enrollment accepts optional `display_name` (1–64 printable ASCII). When omitted, the gateway defaults to the host hostname with collision suffixes per user. Identity remains the Ed25519 `device_id`.

- `GET /v1/devices` and MCP `list_devices` return `display_name` and `platform`.
- `POST /v1/devices/rename` (admin) renames a device (`fintether-cli device rename`).
- Tool calls accept canonical `device_id` or the caller’s own `display_name` in scope.

## JSON Schema and test vectors

```bash
cargo run -p fintether-protocol --bin export-schemas -- fintether-protocol/artifacts
```

Outputs `fintether-protocol/artifacts/schemas.json` and `test_vectors.json`.

## Extending and integrating

**Embed the device library** (`fintether-agent`): implement host traits in `fintether-agent::hosts`:

- `ToolProvider` — expose local tools with `ToolIntent` in descriptors
- `DelegateCatalog` / long-running declared tools — preferred path for delegated workloads on the device (instead of legacy `BotRunner` in tests)
- `ApprovalUi` — write/destructive/human gates
- `KeyStore`, `AuditSink`, optional `PolicySource`

Wire `Transport` (default WebSocket in `fintether-agent::transport`) to your gateway URL. Use `run_with_reconnect` for the reconnect loop.

**Embed or replace the gateway** (`fintether-server`): implement `Authority`, `PresenceStore`, `Notifier`, `AuditSink` (`fintether-server::traits`).

**Owner gateway extension hooks** (`fintether-server::operator_hooks`, unstable before 1.0). The Standard gateway installs none of these. A process that embeds the owner gateway builds `OperatorHooks::new(..)`, optionally adds `with_approval_gate(..)` and `with_owner_routes(..)`, and installs the result with `OwnerApp::install_operator_hooks` before the gateway starts listening. Hooks are read once at the start of each request. With no gate and no mount, the approval page, the approve and deny flows (form, JSON and signed assertion) and every unknown `/v1/<name>/` path behave exactly as without hooks.

- `ApprovalGate`: an optional check run before an owner approve decision is recorded. It is never called for deny. It runs after the existing session, CSRF and owner checks. An error refuses the decision (403); a panic or a call longer than `HOOK_TIMEOUT` (10 s) refuses it with 503. In every refusal case nothing is recorded. The gate receives `ApprovalGateInput`, which holds no secrets: the owner, an opaque `session_ref` (a hash, never the cookie value), the request id, the args digest, the channel (`Form`, `Json` or `SignedAssertion`) and `password_confirmed`.
  - When `requires_password_confirmation()` is true, the approval page shows a password field on the approve form only, and the deny form stays separate and never accepts a password. The gateway verifies the password before calling the gate, using the sign-in attempt limits for the requesting address. A missing or wrong password is refused with 403 and the gate is not called. A rate-limited password attempt is refused with 429 and the `password_unavailable` refusal reason, before any gate runs. Wrong approval passwords also count toward the existing account-wide sign-in limit, so repeated failures from one address can temporarily block approval attempts from other addresses too; the hooks do not change that limiter. JSON approvals always report `password_confirmed = false`, and the JSON decision body has no password field.
  - When `requires_password_confirmation()` is true, approvals submitted with a signed assertion are refused by the gateway without calling the gate.
  - A gate call runs to completion in its own task even if the client disconnects or the connection's 15 s deadline passes. If the gate allows while its request is still waiting, the same task records the decision, so the decision and any audit record about it complete even if the request is then dropped. A result that arrives after its request has ended never records a decision; the gateway writes an `approval_gate_orphaned` audit record instead (reason `timeout` or `disconnected`). The same record, with a fixed reason code (`expired`, `conflict`, `key_mismatch`, `store_error`, `session_invalid`), is written when the gate allowed an approve but the decision could not be recorded. Audit records are written only while the audit log is writable.
- Hook authors must not put request bodies, passwords or other secrets in panic messages. The gateway does not log hook panic payloads, but the process's default panic hook may print them to stderr, so embedders should install their own panic hook. The library does not install a process-wide panic hook.
- `OwnerRouteMount` / `OwnerRouteHandler`: owner-only JSON endpoints under a prefix chosen by the embedding process, for example `/v1/example/`. `OwnerRouteMount::new` accepts only `^/v1/[a-z][a-z0-9-]{1,31}/$` and refuses any segment used by a built-in route. Requests reach the handler only on the public TLS listener, as `POST` with `content-type: application/json` exactly, a matching `Origin`, no `Forwarded`/`X-Forwarded-*` or `Authorization` header, a body of at most 4096 bytes, a signed-in owner session (else 401) and the `x-csrf-token` header (else 403). The path is matched raw and case-sensitively. Paths containing `..`, `//`, `/./`, a backslash, encoded `.`, `/` or `\`, or control characters (raw or encoded) are refused with 404, as are case variants of the prefix. The handler returns an `OwnerRouteStatus` and a JSON body of at most 8 KiB. The gateway builds the response and sets every header itself. A handler error is a generic 500, a panic or timeout a 503, `Ok(None)` a 404 and an invalid reply a 500. `OwnerRouteContext` offers `verify_owner_password` (shares the sign-in attempt limits for the requesting address) and `record_audit`, which takes a fixed-schema `OwnerRouteAudit` record and writes nothing if any field is invalid. The gateway writes an `owner_route` receipt (prefix, status, outcome; no body, no session) for every handler call and never logs request bodies.
- At most `HOOK_TASK_LIMIT` (8) gate and handler calls run at once, counting calls that outlived their request. Further requests are refused with 503 without calling the hook. For an approve, the slot is taken before any password check, so a busy gateway answers 503 without using a sign-in attempt.

The gateway HTTP API in `gateway.rs` is a separate server and is not reachable on the owner listener. Its route names are still reserved so that a mount can never use them.

**Relation to other FinAI OS components** (as referenced in this repo only):

| Name | How this repo mentions it |
|------|---------------------------|
| **FinHub** | Intended production home for `fintether-server`; MCP bearer identity; Redis presence noted as future |
| **findesk-core / aioncore** | Intended embedder for `fintether-agent` |
| **FinClaw / Cursor** | Example MCP clients pointing at gateway `/mcp` |
| **FinShield execution guard** | Optional **`finsafe` execution** backend in `fintetherd` (see [finsafe-backend.md](finsafe-backend.md)); selected-but-missing fails closed. **No FinShield governance plugin ships.** Existing `PolicySource` reports local tool allowlist/version; it is not governance. |
| **FinDesk** | Explicitly not a dependency of the `fintether-agent` library |

## Running tests

In-process integration tests (no separate binaries):

```bash
cargo test -p fintether-integration --test integration
```

Process and MCP tests need release or debug binaries on `PATH` or under `target/debug`:

```bash
cargo build -p fintether-server --bin fintether-gateway -p fintetherd -p fintether-cli
cargo test -p fintether-integration
```

Hosted Actions (see `.github/workflows/ci.yml`):

- **Draft pull requests** (every push): Linux-only `cargo fmt --all -- --check` and `cargo clippy` on crates touched in the diff plus workspace members that depend on them (`scripts/ci/affected-crates.py`). **No tests** on draft pushes. A green **PR CI complete** on a draft confirms only that fmt/scoped-clippy path — not tests or other OSes.
- **Ready-for-review PRs**, **pushes to `main`**, and **tags**: full suite — cross-platform `fmt`/clippy/**tests**, integration binaries, compose and remote-control e2e when path filters match, plus `runtime-environments.yml` and `release-packaging-hygiene.yml` when their paths match.
- **Docs-only** diffs still skip workflows via `paths-ignore`. **PR CI complete** fails closed: it checks `detect changed paths`, requires `full_ci` to be set, and treats unexpected skipped jobs on the active path as failure.
- A **merge queue** is not enabled today; exact-SHA coverage comes from ready-for-review PR heads, `main`, and tags. If a merge queue is added later, reintroduce a `merge_group` trigger on the CI workflows and verify **PR CI complete** against queue runs.

Locally: `cargo test --workspace --exclude fintether-integration`, then build the three binaries, then `cargo test -p fintether-integration`.

Declared-tool unit tests that need a no-output success executable resolve `true` at runtime (`/usr/bin/true` on macOS, `/bin/true` on many Linux images) instead of hard-coding a single path.

One command locally:

```bash
make test-ci
```

## Docker Compose E2E (test-only harness)

`docker-compose.yml` is **not** a production stack. It is bound to loopback, uses **`FINTETHER_ADMIN_TOKEN`** inside the network for enrollment, and device daemons default to **policy** approval. The **e2e** service uses the `e2e` compose profile; CI merges `docker-compose.e2e.yml` for auto-approve on devices and host-side offline checks (stopping **device-b**—no queue/replay; expect `device_offline`).

Example `.env` (do not commit secrets):

```bash
FINTETHER_ADMIN_TOKEN=your-long-random-admin-token-here
FINTETHER_MCP_TOKENS_JSON='{"mcp-a":"device-a","mcp-b":"device-b"}'
```

```bash
docker compose up --build gateway init device-a device-b
./scripts/docker-compose-e2e.sh
```

## Project layout

| Path | Role |
|------|------|
| `fintether-protocol/` | Wire types, envelopes, errors; schema export binary |
| `fintether-agent/` | Device daemon embed library |
| `fintether-server/` | Gateway library + `fintether-gateway` binary |
| `fintetherd/` | Headless device daemon |
| `fintether-cli/` | Dev operator CLI over HTTP |
| `fintether-testkit/` | Fakes for tests and `--demo` |
| `fintether-integration/` | Integration and process E2E tests |
| `docs/` | Product and operator documentation |
| `scripts/` | `e2e-roundtrip.sh`, `test-ci-local.sh`, Docker helpers |
| `Makefile` | `make test-ci` |
| `fintether-protocol/artifacts/` | Generated JSON Schema and vectors |

## Design notes vs spec

| Topic | Choice in v1 |
|-------|----------------|
| MCP vs raw JSON-RPC | MCP-shaped `tools/call` inside signed envelope (reverse MCP) |
| Async `delegate_task` | Immediate `accepted`; HTTP `GET /v1/tasks/{call_id}` + WS `TaskResult` |
| Gateway API | Minimal HTTP for CLI/tests |
| Copied key | Monotonic `connection_count` on hello |
| Dev authority | `FileAuthority` when `FINTETHER_DATA_DIR` set; else in-memory `DevAuthority` |
| iroh (D18) | Not implemented; `Transport` trait reserved |

## Embedding in findesk-core (later)

1. Depend on crates.io or git tag of `fintether-agent` only.
2. Implement host traits (`ToolProvider`, long-running declared tools via `DelegateCatalog`, `ApprovalUi`, `KeyStore`, `AuditSink`, optional `PolicySource`).
3. Link the device library into aioncore; optional `fintetherd` binary for headless/IoT.
4. Point `Transport` at production FinHub gateway with production `Authority` / presence adapters.

FinHub deployment: ship `fintether-server` as the device gateway binary with thin FinHub adapters—not a second TS gateway implementation.

## Contributing

1. Fork and branch from `main`.
2. Run `cargo fmt --all`, `cargo clippy --workspace --all-targets`, and the test commands above before opening a PR.
3. When public protocol types change, rerun `export-schemas` and commit artifacts if the project expects them checked in.

### Standard implementation milestones (local, not v1 acceptance)

Protected bundled owner setup/login is opt-in; see [gateway-setup.md](gateway-setup.md) for TLS setup. It does not publish legacy admin/device/MCP endpoints as owner routes.

`FINTETHER_GOVERNANCE_SOURCE` must be unset or exactly `none`. Any other value, including empty/invalid text, selects a source that is not shipped and makes `fintetherd` refuse startup before creating identity state. This is fail-closed configuration handling, not an implementation of governance freshness/anti-rollback/signing or a FinShield plugin.


### Paired-owner Standard transport (`pair` / `connect`)

Owner commands accept `builtin` (default) or `finsafe` per process via
`--execution-backend` / `FINTETHER_EXECUTION_BACKEND`. Invalid values (`external`,
empty, unknown, non-UTF8) or flag/env conflict refuse with
`owner execution backend unavailable; no fallback` before identity/pin creation or
IPC startup; values are not echoed. With `finsafe`, the CLI must pass a startup
`--version` probe (≥ 0.11.19); missing or broken CLI never falls back to builtin.
`--environment-policy` with `finsafe` is unsupported on this path. See
[finsafe-backend.md](finsafe-backend.md#paired-owner-standard-transport-pair--connect).

Normal-binary proof covers default pairing plus unset/builtin authenticated WSS
startup/reconnect without an optional binary, and each unavailable selection
across all three owner commands with unchanged private files/enrollment counter,
no new identity directories/IPC and zero tool effects. This is the bounded
US-AC-2 startup floor ONLY: positive optional-protection execution/readiness, a
fresh publicly reachable packaged quickstart with a named compatible client and
actual browser verification remain separate original open requirements. It is
not full US-AC-2/FullStandard acceptance. No service/global startup installation
or user LaunchAgent was performed.
