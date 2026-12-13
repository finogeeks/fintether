# FinShield execution backend (`fintetherd`)

FinTether stays a standalone package: **no Rust dependency on FinShield**. When `FINTETHER_EXECUTION_BACKEND=finsafe`, `fintetherd` shells out to the **`finsafe` CLI** (FinShield). That binary is **not** part of FinTether's Apache-2.0 distribution — you **bring your own** install from [github.com/finogeeks/finsafe](https://github.com/finogeeks/finsafe) ([releases](https://github.com/finogeeks/finsafe/releases)) under FinSafe's separate terms:

```text
finsafe --json --policy <wrapper.yaml> run <program> [args...]
finsafe --json --policy <wrapper.yaml> self-confine <program> [args...]
finsafe --policy <wrapper.yaml> run --stdio <inherit|pipe-inherit> <mcp-server> [args...]
```

## Configuration

| Setting | CLI / env |
|--------|-----------|
| Backend | `--execution-backend finsafe` / `FINTETHER_EXECUTION_BACKEND=finsafe` |
| FinShield CLI (`finsafe`) | `--finsafe-bin` / `FINSAFE_BIN` |
| Generated wrapper policies | `--finsafe-policy-dir` / `FINSAFE_POLICY_DIR` (default: `<data-dir>/finsafe-policies`) |

If the `finsafe` backend is selected but the CLI is missing or returns an error, the daemon **fails closed** (clear error). It does **not** fall back to `builtin`.

## Built-in FS tools vs in-process

When `execution_backend=finsafe`, the device still exposes the same tool names; audit `execution_backend` reflects **how each call was actually executed**:

| Tool | Execution | Audit `execution_backend` |
|------|-----------|---------------------------|
| `surface_info` | In-process Rust (hostname / OS / uptime) | `builtin` (`selected_backend=finsafe`) |
| `fs_list` | FinShield-wrapped `ls` / `dir` | `finsafe` |
| `fs_read` | FinShield-wrapped `cat` / `type`. When the target root is the device sandbox (including identical read/write roots), policy `fs-sandbox-read` grants **read-only** access to the sandbox plus `cat` only—no `read_write_paths`, no `cp`/`rm`. Otherwise policy `fs-read` applies. | `finsafe` |
| `fs_write` | FinShield-wrapped `cp` into sandbox under policy `fs-sandbox`. Optional `expected_content_sha256` precheck hashes existing bytes via the same read-only `fs-sandbox-read` policy as sandbox `fs_read` (never the write policy). | `finsafe` |
| `fs_delete` | FinShield-wrapped `rm` / `del` | `finsafe` |

With `execution_backend=builtin`, all of the above run in-process via `safe_fs` and omit FinShield exec metadata.

## Declared tools

- **command** / **long_running**: short-lived tools use `finsafe run`; `long_running` wrappers use `program_mode: interactive` and `finsafe self-confine` (FinShield 0.11.x rejects `interactive` on `run`).
- **mcp_stdio**: must spawn under `finsafe run` with a platform-specific stdio mode when the `finsafe` backend is selected (wrapper `program_mode: short-lived`; FinShield 0.11.x rejects `interactive` on `run`). **Unix/Linux/macOS:** policy `stdio.mode: inherit` and CLI `--stdio inherit` (FinShield 0.11.12 treats `pipe` / `pipe-inherit` / `console-inherit` as Windows AppContainer-only). **Windows:** `stdio.mode: pipe-inherit` and `--stdio pipe-inherit`. `fintetherd` keeps piped Tokio stdio on the `finsafe` parent process; `inherit` forwards those fds into the confined MCP child on Unix. If spawn fails, the server is **not** started unsandboxed; spawn/rebuild denial is audited (`kind: mcp_stdio_finsafe`, `rebuild_ok` / `rebuild_failed` / `spawn_failed` / `denied`). `fintetherd` mirrors `--audit-log` into `FINTETHER_AUDIT_LOG`. Tool-call audit records `execution_backend=finsafe` only when FinShield actually spawned the server (check `resolved_command`).

## Wrapper policy shape

Generated policies match FinShield v0.11.x (`schema_version: 1`, `local-wrapper`, `network: host|none`, `deny_write_globs`, etc.). FinShield **0.11.12** rejects host-wide `deny_read_paths` globs such as `/etc/**` (compile fail-closed unless they match under `read_write_paths` — see upstream FinShield discussion #217). Fintether emits **sandbox-scoped** `deny_read_paths` only when a writable root is declared (e.g. MCP servers and `long_running` tools with a sandbox `read_write` root). MCP wrapper policies include the server **binary path** under `read_only_paths`. Other platform-specific wrapper fields in this backend: short-lived **command** tools use `stdio.mode: capture` (Unix) or `pipe` (Windows); **long_running** interactive tools use `stdio.mode: inherit` with `finsafe self-confine` on all OSes; MCP stdio uses `inherit` vs `pipe-inherit` as above; `read_only_paths` on macOS include `/opt/homebrew` for bare-name utilities when `PATH` is trimmed in the FinShield child env.

FinShield **0.11.12** also fails compile when a `deny_read_paths` glob matches **no existing path** under a writable root. `fintetherd` writes **`read_write_paths` and `deny_read_paths` using canonical filesystem paths** (on macOS, e.g. `/private/var/folders/…` not the `/var` symlink) so globs and writable roots share the same spelling FinShield uses when expanding globs.

Non-secret anchor files under `sandbox/.fintether/deny-read-anchor/` exist **only** so compile-time “glob must match something” checks pass when the sandbox is otherwise empty on FinShield **&lt; 0.11.17**. `fintetherd` skips creating anchors when `finsafe --version` is **≥ 0.11.17** (runtime deny globs without anchors). They are **not** credentials and **do not** extend protection to other files.

### Wrapper vs confined exit codes

`finsafe --json run` may exit **0** while the confined child failed. FinTether reads **`envelope.inner.exit_code`** from the JSON line the FinShield CLI prints (with a fallback to top-level `inner` for older shapes) and uses that for tool failure, audit `exit_code`, and `result.ok`. The `finsafe` wrapper exit is recorded as `finsafe_wrapper_exit_code` in exec metadata when it differs.

### `deny_read_paths` on macOS (observed, FinShield 0.11.12)

On real Seatbelt, FinShield appears to **expand `deny_read_paths` globs once at policy compile** (on the order of a handful of concrete paths that exist at that moment). Paths that **already match** those globs at compile time (including anchors) may be read-denied at runtime. **Paths created later** under the sandbox — e.g. `proj/.env`, `proj/.ssh/id_test`, nested `.env` — were **still readable** in bounded Mac probes even when the wrapper listed sandbox-scoped `**/.env` and `**/.ssh/**` denials. Do **not** treat sandbox `deny_read_paths` or anchors as a FinTether guarantee against MCP/long-running tools exfiltrating secret-shaped files they create at runtime. Product/architecture follow-up (FinShield upstream vs other controls) is pending; this doc does not prescribe a new enforcement design.

### macOS baseline (real FinShield 0.11.12, contract probe)

Direct `finsafe run` probes on Seatbelt showed that **even narrow `read_only_paths` (`/bin`, workspace)** can still allow `cat /etc/passwd` and `cat /private/etc/passwd` (exit 0 with content). That is **observed runtime behavior**, not proof of a generic “escape,” and not the same as intentional secret exfiltration guarantees. The `examples/remote-control` **`probe_host`** e2e still **expects deny**; on macOS it may fail until product/policy posture is decided — do not weaken the assertion to fake green.

### `long_running` / `self-confine` (macOS, uncovered)

`fintetherd` routes `program_mode: interactive` tools through `finsafe self-confine`. Bounded Mac CLI runs can exit 0 and show broker JSON, but **Seatbelt confinement and deny enforcement for long-running declared tools are not proven** here (no real-FinShield `long_running` integration test yet). Treat parity with Linux bubblewrap/Landlock as **unverified** on macOS.

## Platform notes

| OS | FinShield behavior (v0.11.x) | CI |
|----|----------------------------|-----|
| **Linux** | bubblewrap + Landlock when strict | **Mandatory** real FinShield CLI (pin v0.11.19 + sha256); `apt install bubblewrap zstd` |
| **macOS (arm64)** | Seatbelt (bare utilities need `PATH`) | **Mandatory** real FinShield tarball; `fintetherd` injects minimal `/usr/bin:/bin:…` into the FinShield child env only |
| **Windows** | AppContainer (installer-driven) | `finsafe_fake` only unless a silent install path exists |

Pinned download metadata: `scripts/finsafe-release.env` and `scripts/install-finsafe.sh` (convenience only; does not bundle FinSafe).

## Audit fields

Successful tool calls record `execution_backend`, `selected_backend`, `policy_digest`, and `resolved_command` in the device JSONL audit.

## Testing

| Suite | FinShield CLI (`finsafe`) |
|-------|----------------|
| Most integration tests | `finsafe_fake` when `FINSAFE_BIN` unset |
| `finsafe_e2e`, `finsafe_mcp_stdio_*` on Ubuntu/macOS CI | Real `FINSAFE_BIN` (`FINTETHER_REQUIRE_REAL_FINSAFE=1`) |
| `standard_access_e2e` (`real_finshield_confines_calls_end_to_end`), `fintetherd` `finsafe::standard` and `guarded_boundary::real_finshield` on Ubuntu CI | Real `FINSAFE_BIN`; skipped when `FINTETHER_REQUIRE_REAL_FINSAFE` is not `1` |
| Windows CI | `finsafe_fake` only |

## FinClaw remote-control CI

`remote-control-finclaw-e2e` job uses the real FinClaw CLI (`scripts/install-finclaw.sh`) against `examples/remote-control` — no HTTP curl substitution when FinClaw is required. **FinClaw** is a separately distributed product (bring your own); `install-finclaw.sh` only downloads a pinned release you choose to install.

### Paired-owner Standard transport (`pair` / `connect`)

The Standard signed owner transport (`fintetherd pair`, `bootstrap-proof`, `connect`) accepts an execution backend of **`builtin`** (default) or **`finsafe`** for each process:

- Select with `--execution-backend` and/or `FINTETHER_EXECUTION_BACKEND` (exact names; flag and env must agree when both are set).
- FinShield: `FINSAFE_BIN` / `--finsafe-bin`, wrapper dir `FINSAFE_POLICY_DIR` / `--finsafe-policy-dir` (default `<data-dir>/finsafe-policies`).
- `pair --execution-backend finsafe` runs the same CLI probe as **preflight only** (nothing persisted).
- `--environment-policy` may be combined with `--execution-backend finsafe`. Guarded workspace execution requires `"isolation_mode": "finsafe"` and `"allow_guarded_workspace": true` in that policy. Missing FinShield still fails closed with no fallback. Windows refuses guarded admission. See [workspace execution](workspace-execution.md).

**Fail-closed refusals** (message `owner execution backend unavailable; no fallback`; configured secret values are not echoed):

- `external`, empty, unknown, non-UTF8 backend values
- `finsafe` selected without a working CLI (`--version` exit 0, semver ≥ 0.11.19)
- `finsafe` without `--read-root` / `--policy-file` on `connect`
- CLI errors after startup (no silent `builtin` fallback)

Owner path covers built-in FS tools plus **declared command tools** from `tools.toml` (not MCP managed environments). On startup, `connect` prints `Execution backend: builtin|finsafe` and appends an `execution_backend` audit event.

Choosing `builtin` is an explicit operator choice to use in-process execution; it is never automatic recovery when `finsafe` was selected and fails.

### Standard `access.toml` path (`install` / `connect`)

When the data folder holds `access.toml`, `connect --execution-backend finsafe` runs every allow-list entry through FinShield. `--read-root` and `--policy-file` are not used on this path. Owner-facing guide: [FinShield and fintetherd](finshield.md). Design: [Standard path: device access control and FinShield confinement](design/2026-12-13_standard-path-device-access.md).

```text
finsafe --policy <data-dir>/finsafe-policies/standard-<entry>.yaml run /usr/bin/env NAME=VALUE … <program> [args...]
```

- **Policy per entry** (`fintetherd/src/finsafe/standard.rs`): `read_write_paths` are the entry's `in` and `write` folders; `read_only_paths` are the system folders, the resolved program and the entry's `read` folders; `deny_read_paths` is the device data folder as a literal path; `network` is `none` unless the entry sets `network = true`; `allow_fallback: false`; `stdio.mode: inherit`; resource limits `max` with `timeout_ms` set to the entry's timeout plus a grace period. On macOS, `deny_read_paths` also lists `/tmp`, `/private/tmp`, `/var/tmp` and `/private/var/tmp`. Seatbelt's platform profile allows writes there, and a read denial is also a write denial. A root is left out when a granted folder is inside it, because the denial is applied after the grant and would cancel it.
- **Write-deny globs.** FinShield makes a whole writable folder read-only when a `deny_write_globs` entry matches a file inside it. The Standard policy emits `<data-dir>/**` only when no writable folder contains the data folder. When one does (for example `in = ["~"]`), the literal read denial alone protects the data folder: on Linux FinShield mounts an empty overlay over it, so reads fail and writes are discarded.
- **Exit code.** `finsafe run` in inherit mode exits 0 whatever the command returned. `fintetherd` reads the command's result from FinShield's final stderr line (`finsafe: termination_reason=… exit_code=Some(N) timed_out=…`), removes FinShield's own lines from the stderr it passes on, and answers `confinement_failed` when that line is missing or FinShield reports a launch or policy failure.
- **Start-up self-test.** Before the first session `connect` runs one probe command through the same code path as a call. The device starts only if the probe could not read `access.toml`, could not create a file in the data folder, could write in its scratch folder, and its exit code came back. The probe leaves the data folder unchanged.
- **Stopping.** Timeout, cancel and revoke kill FinShield's process group. `fintetherd` then removes the empty `wrapper-<pid>` control group under `FINSAFE_HELPER_ALLOWED_CGROUP_ROOT`.
- **Side effects undone.** FinShield sets each writable folder to mode `1777` and creates empty `.env`, `.env.local` and `.env.production` there for its masks. After the run `fintetherd` restores the mode and removes the empty files that were not there before.
- **Audit.** `<data-dir>/standard-audit/events.jsonl` records `confinement: "finshield"` and the FinShield version.

Verified on Linux x86_64 with FinShield 0.11.48 and 0.11.90. The macOS job runs the same Standard and guarded real-FinShield tests against Seatbelt. The self-test still refuses to start if a confined command can read the allow-list, write the data folder, or write a file under the platform scratch roots.

These limits do **not** claim blanket isolation; see platform caveats above.