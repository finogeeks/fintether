# Workspace execution isolation modes (I05)

**Status:** Draft for architect review. This is not a final architecture decision.
**Issue:** [#22 — Define and enforce workspace execution isolation modes](https://github.com/finogeeks/fintether/issues/22)
**Coordinates with:** [#21 — I04, effective permissions and denial explanations](https://github.com/finogeeks/fintether/issues/21)
**Decision in this scope:** account-permission mode stays the default. Guarded mode (`isolation_mode: "finsafe"`) is now accepted when the policy sets `allow_guarded_workspace: true` and `connect` supplies a FinShield invoker. It is refused on Windows (`guarded_platform_unsupported`). See [section 11](#11-guarded-mode-as-implemented).

## 1. Problem

[Environment preparation](../environment-preparation.md) and [workspace execution](../workspace-execution.md) run interpreters, package probes, owner-registered profile steps and generated task programs as the daemon's OS account. Standard execution is not wired to FinShield. Before this change the contract had three gaps:

- The account-permission acknowledgement (`allow_account_permissions`) was the only mode statement. There was no explicit way to say which isolation mode an owner expected, and so no place to reject a mode that is not implemented.
- Replies carried `protection: "os_account_permissions"`, but nothing said which modes exist, which are unsupported, or that no OS sandbox is present.
- Protection claims from other tool paths (FinShield-wrapped declared tools, `safe_fs` path checks, workspace path validation) could be misread as covering generated code. They do not.

## 2. Names

This design reuses existing names wherever one exists.

| Name | Kind | Origin |
| --- | --- | --- |
| `os_account_permissions` | Isolation mode (implemented) | Existing `protection` value in discovery, plan, verification, inspection and execution replies |
| `finsafe` | Isolation mode (guarded; Linux and macOS when acknowledged) | Existing execution backend name in [finsafe-backend.md](../finsafe-backend.md) |
| `builtin` | Execution backend actually used | Existing backend name in [finsafe-backend.md](../finsafe-backend.md) |
| `isolation_mode` | **New** optional environment-policy field | This change |
| `isolation` | **New** reply object in `get_device_environments` and `inspect_device_workspace` | This change |
| `workspace_isolation` | **New** device audit event kind emitted by `connect` | This change |

"Guarded execution" is descriptive prose for the deferred FinShield-backed mode. It is not a second wire name.

## 3. Threat boundary

**In scope:** code that the device runs on behalf of a cloud client during preparation and workspace execution: managed interpreters and package tooling, imported third-party packages, owner-registered profile executables, and generated programs uploaded through MCP.

**Actors:**

- The *device owner* writes the private environment policy and task consent. They are trusted to configure the device.
- The *cloud client / agent* holds an OAuth grant with `environment:*` / `workspace:*` scopes. It can upload arbitrary code and run it inside the consented workspace, environments and expiry. Its code must be treated as untrusted.
- *Third-party packages* are frozen and integrity-checked, but importing them executes their code.
- The *gateway* routes signed requests and enforces OAuth and lease authority. It does not constrain what a program does once it runs on the device.

**What FinTether controls today** is *admission*: who may upload, publish, start and cancel, against which environment, until when, and under which policy digest. It does not control what an admitted program can reach.

## 4. Three distinct controls

Each control below is a separate mechanism. None of them substitutes for another.

| Control | Applies to | Filesystem reach | Credential reach | Network reach | Process containment |
| --- | --- | --- | --- | --- | --- |
| **Account-permission execution** (`os_account_permissions`, implemented) | Preparation probes/installers, profile steps, generated programs | Everything the daemon OS account can read/write, including outside the workspace | Everything the account can read: SSH keys, cloud CLI configs, browser profiles, keychains/agents reachable by that user, the daemon data directory itself | Whatever the host allows that account | Unix process group / Windows Job Object for cancellation and timeout only |
| **File-transfer restrictions** (workspace path validation; `safe_fs` for file tools) | The MCP upload/publish/read/artifact interface and built-in FS tools | Bounds which paths *the transfer interface* reads or writes | None. It does not hide files from programs | None | None. It is not an OS sandbox for programs |
| **Guarded execution** (`finsafe`, Linux/macOS when `allow_guarded_workspace` is set) | Preparation subprocesses and workspace execution | FinShield wrapper policy: scratch is writable; host runtime paths are read-only; daemon data and credential-shaped paths are denied in the wrapper | Depends on wrapper read denials; macOS `deny_read_paths` caveats in [finsafe-backend.md](../finsafe-backend.md) still apply. This is not an OS sandbox for the daemon process | Prep and HTTPS fetch are fixed (`none` / `host`). Task runs use `guarded_task_network` (`none` by default, or `host`) | FinShield's platform mechanism (bubblewrap/Landlock, Seatbelt). Windows AppContainer is unverified and admission is refused |

Process environments for workspace runs are cleared and rebuilt (native PATH, private temp, selected dependency resolution, owner-fixed profile variables). This reduces *accidental* inheritance of the daemon's environment variables. It is not credential isolation: a program can still read credential files the account can read.

## 5. Mode selection and owner acknowledgement

The environment policy gains an optional `isolation_mode` field:

```json
{
  "allowed_recipes": ["python", "node"],
  "allow_account_permissions": true,
  "isolation_mode": "os_account_permissions"
}
```

Rules (enforced in the single policy loader used at startup, on every admitted operation and by the once-per-second watchdog):

1. `isolation_mode` omitted or `"os_account_permissions"` selects account-permission execution. `allow_account_permissions: true` remains **required**; it is the owner's acknowledgement that programs run with the daemon account's reach. Omitting the field is kept for compatibility with existing policies. It is equivalent because the acknowledgement already names the mode.
2. `isolation_mode: "finsafe"` requires `allow_guarded_workspace: true`. Without that acknowledgement the loader refuses and does not fall back to account permissions. With it, the policy is refused unless a FinShield invoker was configured when `connect` started, and Windows refuses with `guarded_platform_unsupported`. This check runs at startup and on every later load.
3. Any other value, including different capitalization, an empty string or a non-string, is refused with `unknown workspace isolation mode; refusing without account-permission fallback`.
4. After validation the field is normalized away, so an explicit `"os_account_permissions"` keeps the same policy digest as an omitted field (no spurious cancellation of admitted work).
5. The mode and `guarded_task_network` are part of the policy digest. They are not cached from startup. Each admitted operation uses the policy it loaded. Each subprocess of an active job reloads the policy, requires the job's admitted digest, and builds its execution context (FinShield or builtin, task network) from that load. So every new subprocess uses the mode and network of the current policy. Account mode has one exception: processes that the runtime manager starts directly, without this per-spawn check, are stopped only by the policy watchdog. The watchdog runs about once per second, so such processes can keep running for up to about one second after a switch.

Where a refusal surfaces:

| When | Effect |
| --- | --- |
| `fintetherd connect --environment-policy FILE` startup | Startup fails with the message above. No environment service starts. |
| Policy edited to guarded mode while connected, FinShield invoker configured at startup | The next operation is admitted in guarded mode. Discovery reports `finsafe`, and its subprocesses run through FinShield. |
| Policy edited to guarded mode while connected, no invoker configured | Every subsequent environment/workspace operation replies `environment_policy_denied`. No new job or workspace is created. |
| Policy edited to an unknown mode, or guarded without acknowledgement | Every subsequent operation replies `environment_policy_denied`. |
| `guarded_task_network` changed while connected | The next task step uses the new value; no restart is needed. |
| Work already running when the policy changes | The watchdog sees a different digest, or a policy that no longer loads, and cancels the work with `policy_changed`. A subprocess about to start under the old digest is refused. |
| `connect --execution-backend finsafe --environment-policy FILE` | Allowed. The environment policy's `isolation_mode` selects account-permission or guarded workspace execution. Missing CLI still fails closed with no fallback. |

## 6. Capability reporting

`get_device_environments` and `inspect_device_workspace` replies keep `protection: "os_account_permissions"` and add:

```json
"isolation": {
  "selected_mode": "os_account_permissions",
  "effective_mode": "os_account_permissions",
  "execution_backend": "builtin",
  "os_sandbox": false,
  "owner_acknowledged": true,
  "supported_modes": ["os_account_permissions"],
  "unsupported_modes": [{"mode": "finsafe", "status": "requires_allow_guarded_workspace_and_finsafe_cli"}]
}
```

- `effective_mode` describes the path that actually runs programs, and the test suite asserts it equals `protection`. `selected_mode` equals it because any other selection is refused rather than downgraded. If a future mode can be selected but fall back, the two fields are where that would become visible. This design forbids such fallback.
- `execution_backend` reuses the audit field name from [finsafe-backend.md](../finsafe-backend.md) so I04 (#21) can present one vocabulary for "how was this actually executed".
- `os_sandbox: false` is explicit so clients do not infer protection from the presence of path validation.
- Execution records and verification details continue to carry `protection: "os_account_permissions"`.

Operator view: when `connect` loads an environment policy it prints

```text
Workspace execution: os_account_permissions (programs run as the daemon OS account; not an OS sandbox)
```

and appends a `workspace_isolation` audit event containing the same `isolation` object. The existing `Execution backend: builtin|finsafe` line continues to describe file and declared tools only.

## 7. Residual reach of account-permission execution

Under `os_account_permissions`, an admitted program, its dependencies or a malicious package can:

- read and modify any file the daemon account can, including other projects, dotfiles, credential stores and the daemon's own data directory (paired identity, audit logs, other workspaces' blobs);
- use any network the account can reach, including LAN services and cloud metadata endpoints;
- start long-lived or detached processes, schedule tasks, or alter shell profiles, within the account's rights;
- consume CPU, memory and disk beyond FinTether's protocol bounds, which limit stored records, not running programs.

Task consent, OAuth scopes, leases, idempotency and quotas narrow *who* can start such programs and *for how long*. They do not narrow what the programs can reach.

### Dedicated OS accounts and devices

The supported way to bound reach today is the host itself: run `fintetherd` as a dedicated, unprivileged OS account (or on a dedicated device/VM) that holds no personal credentials, has no access to sensitive mounts, and has network egress the owner is willing to grant to generated code. That account then *is* the boundary. FinTether documents this but does not create, verify or enforce it.

### Cancellation and containment limits

- Cancellation and timeout kill the runner's Unix process group or Windows Job Object. A program that deliberately leaves them (double fork with `setsid`, a new session, scheduling work through system services, or another process outside the job) is not stopped.
- Side effects that already happened (files written, network requests sent) are not rolled back by cancellation, revocation or timeout.
- A daemon or OS crash marks running records `interrupted` and never re-executes them. Effects and escaped processes from the crashed run remain uncertain.
- Revocation is lease-based (about 15 s plus 2 s skew), not instantaneous.

## 8. Work required before enabling or claiming guarded execution

Guarded execution must not be advertised, offered in UI/docs as available, or accepted in `isolation_mode` until all of the following are done and reviewed (a new Go is required to claim it):

1. **Wrapper policy design per path.** Define FinShield wrapper policies for (a) runtime download and extraction, (b) offline pip/npm installation, (c) readiness probes, (d) owner profile steps with pinned installed executables, and (e) generated workspace programs. Read-only runtime/snapshot paths, writable per-run scratch only, explicit `network` per path (installation needs none after pre-verified downloads; task runs need an owner choice).
2. **Routing.** Route every applicable preparation and execution step through `finsafe run` (or `self-confine` where required), including multi-step profiles, with no in-process or direct-spawn path remaining for those steps when the mode is selected.
3. **Fail closed.** Missing CLI, version below floor, policy compile failure, wrapper/inner exit mismatch or initialization errors must refuse admission or fail the job. Never fall back to `os_account_permissions`. Remove the current `--execution-backend finsafe` + `--environment-policy` refusal only once this exists.
4. **Credential reach.** Decide what "credential protection" can honestly mean given the observed macOS behavior (`deny_read_paths` compiled once; reads of `/etc/passwd` under narrow read-only paths) documented in [finsafe-backend.md](../finsafe-backend.md). Do not claim secret isolation that probes do not demonstrate.
5. **Containment and cancellation.** Verify that cancellation, timeout, lease expiry and policy change terminate confined descendants on each platform, and document what escapes.
6. **Reporting.** Report `effective_mode: "finsafe"` and `execution_backend: "finsafe"` only for runs FinShield actually spawned, per step, mirroring the declared-tool audit contract. Add a per-execution field so a mixed or failed wrap is visible.
7. **Platform matrix and tests.** Real-FinShield integration tests on Linux and macOS for each routed path, boundary probes (outside-workspace read/write, credential-shaped files, network egress) that assert denial, and explicit "unverified" status for Windows until a real AppContainer path is tested.
8. **Operator acknowledgement.** Define what the owner acknowledges for guarded mode (residual reach that remains, platform caveats) and how it differs from `allow_account_permissions`.
9. **Docs and I04 alignment.** Update environment/workspace docs, the operator view and I04's effective-permission presentation in the same change.

## 9. Checks in this change

- Startup refuses `isolation_mode: "finsafe"` (with and without the account acknowledgement) and unknown values; the acknowledgement is still required for `os_account_permissions`.
- An explicit `os_account_permissions` keeps the omitted-field policy digest.
- After switching the policy to `finsafe` while running, discovery and workspace creation reply `environment_policy_denied` and no job is created.
- Discovery reports `effective_mode == protection == "os_account_permissions"`, `execution_backend: "builtin"`, `os_sandbox: false`, and lists `finsafe` only as unsupported. Workspace inspection reports the same object.
- A wording check fails if the operator banner, [workspace-execution.md](../workspace-execution.md), [environment-preparation.md](../environment-preparation.md) or this document mention a sandbox on a line without a negation such as "not an OS sandbox". It is a lint for regressions, not proof of correct wording.

## 10. Open questions for review

- Should `isolation_mode` become **required** in a future policy version, so the mode is always written down rather than implied by `allow_account_permissions`? Kept optional here to avoid breaking existing policies.
- Should preparation (trusted frozen recipes) and generated-code execution eventually be able to select *different* modes? This design uses one mode for both.
- Should the gateway/owner web surface `isolation` in grant consent screens? Discovery and workspace inspection already return the `isolation` object (effective mode, backend, `guarded_task_network`, and `windows_guarded_status: "unverified"`). Presenting that object on grant consent screens remains an owner-web follow-up for I04 (#21).

## 11. Guarded mode as implemented

`allow_guarded_workspace: true` is the guarded acknowledgement. It is not the same statement as `allow_account_permissions`:

- Account-permission acknowledgement: programs run as the daemon OS account. Path checks are not an OS sandbox.
- Guarded acknowledgement: preparation and task **subprocesses** are launched through FinShield. The daemon process itself is not confined. Hash checks, receipt writes and installation rename stay in the daemon because they do not spawn a program. Wrapper policies set `allow_fallback: false`. A non-zero FinShield wrapper exit fails the job as `finsafe_wrap_mismatch` even if the inner status is success.

Network:

| Path | `network` |
| --- | --- |
| Runtime/recipe HTTPS fetch | `host` |
| Extract, install, probes | `none` |
| Workspace task steps | `guarded_task_network` (`none` when omitted, or `host`) |

Cancellation and timeout send `SIGKILL` to the FinShield process group (Windows: `taskkill /T`). A program that leaves the group (`setsid`, a new session, or a service outside the job) is not stopped. Side effects already performed are not rolled back.

Credential reach is only what the wrapper policy denies. Most probes in `guarded_boundary` use `finsafe_fake`, which enforces deny globs and is not an OS sandbox. Real FinShield on Linux and macOS is still the production boundary; Windows guarded execution is unverified and refused at startup.

### Boundary against real FinShield (13 Dec)

Running the guarded path against the real FinShield binary on Linux (0.11.48 and 0.11.90) showed two defects that the `finsafe_fake` probes could not see:

- **A run folder that already held a file was read-only.** FinShield makes a whole writable folder read-only when a write-deny glob matches a file inside it. The policies listed `<run-folder>/**` and `<data>/**` as write-deny globs, and guarded runs work inside the data folder, so both matched.
- **A task could read the device key, the device token, both audit logs and other workspaces.** Nothing denied reads of the data folder. A single denial over the data folder is not possible, because the run folder is inside it and FinShield then fails to start (exit 126).

The generator now works from a list of protected paths (`PolicyRoots::protected`) that the environment service builds for each run:

- every entry of the device data folder except the environment store;
- every entry of the environment store except `runtimes`, `snapshots` and `tmp`;
- never an ancestor of the run folder.

On Linux and macOS each protected path gets a literal read denial. On Linux that is an empty overlay for a folder and a refusal for a file. On macOS Seatbelt denies both reads and writes of the path, after the path allows, so the denial wins. On every platform each protected path also gets a write-deny entry. A policy with a writable run folder no longer emits a write-deny glob that covers it. Read-only policies keep `<run-folder>/**` and `<data>/**`. The managed `runtimes` and `snapshots` folders are named in `read_only_paths`. Seatbelt allows a read only when the policy names the path; Landlock still allows other reads that are not denied.

`guarded_boundary::real_finshield` runs a task, a preparation step and the network choice through the service against real FinShield (Linux and macOS, `FINTETHER_REQUIRE_REAL_FINSAFE=1`). CI runs it. Without the fix the tests fail with the key, token and audit canaries printed, and on macOS the task's stdout is only `out` because it cannot read the runtime or the snapshot.

Limits that remain:

- The protected list is taken when the policy is generated. A file that appears in the data folder during a run is not covered by a read denial.
- On Linux, other snapshots, managed runtimes and the run folders of concurrent tasks under `tmp` stay readable. On macOS only the paths the policy names are readable, which are the managed runtimes, the frozen snapshots and the task's own run folder.
- The policies still carry `**/.ssh/**` and `**/id_rsa*`. A run folder that contains a `.ssh` folder or a file named `id_rsa*` is therefore read-only under FinShield.
- Before this change the Linux CI job ran its integration tests against `finsafe_fake`: the step wrote `FINSAFE_BIN` to `$GITHUB_ENV`, which only reaches later steps. The step now exports the variables itself.

Per-step reporting: preparation `verification.subprocess_execution` and workspace `steps` include `finsafe_wrapped` and a compact `execution` object (`execution_backend`, `exit_code`, `duration_ms`, `program`, `arg_count`). `program` is the executable basename and `arg_count` is the number of arguments; argument text is not recorded. `execution_backend` is `finsafe` only when FinShield spawned the step.
