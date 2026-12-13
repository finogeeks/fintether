# Generate, run, debug and retrieve task code through MCP

This extends [environment preparation](environment-preparation.md) with dynamically uploaded source, immutable revisions, asynchronous registered actions, diagnostic logs and binary artifact retrieval. Planning and repairs remain the external agent's job. FinTether does not ship an LLM or require registration of each generated script.

## Authorization

The paired daemon still uses `connect --environment-policy FILE`. Keep that policy private. Old policies and grants do not authorize task execution.

| OAuth scope | Capability |
| --- | --- |
| `environment:read` / `environment:prepare` | Existing preparation lifecycle |
| `workspace:read` | Inspect this grant's workspace, executions, content and artifacts |
| `workspace:write` | Upload content and publish source revisions |
| `workspace:execute` | Start/cancel an action, subject to separate local owner consent |

An owner authorizes an entire changing task workspace, specific environments and an expiry. This is explicit task consent, rather than approval of a single script. It permits new code revisions and repeated executions during the authorized interval. Device policy must contain the exact Principal/device/client/grant binding returned by environment planning, the workspace ID and allowed environment IDs:

```json
{
  "allowed_recipes": ["python", "node", "python-pptx", "node-pptx"],
  "allow_account_permissions": true,
  "workspace_execution": {
    "authorizations": [{
      "binding": {
        "owner": {"tenant_id": "<tenant>", "issuer": "<issuer>", "subject": "<owner>"},
        "device_id": "<paired-device>",
        "client_id": "<registered-OAuth-client>",
        "grant_id": "<explicit-grant>"
      },
      "workspace_id": "<workspace-ID>",
      "environment_ids": ["<prepared-environment-ID>"],
      "expires_at": 1800000000000,
      "max_timeout_seconds": 120
    }],
    "profiles": []
  }
}
```

IDs must be real values from the preceding MCP calls; the sample expiry is illustrative. The cloud client cannot write this policy through a workspace operation. First create the workspace and prepare/discover the environment through MCP, then have the device owner add this bounded consent. Inspecting the workspace reports current matching consent. No local environment-preparation CLI is needed.

Removing consent, changing the policy, expiry, gateway authorization lease expiry, grant revocation and disconnect request cancellation of active work. The local watchdog checks once per second; gateway leases use the existing fifteen-second contract. Device admission permits at most two seconds of request-clock difference; gateway request deadlines and authorization checks stay strict on the gateway clock. Native executable resolution/hashing runs in the background job so it cannot stall the short signed RPC reader. Changing any policy semantics cancels all work admitted under the previous policy digest. JSON formatting alone does not change it. Revoking OAuth authority also prevents content retrieval; already downloaded files cannot be revoked.

In account-permission mode, execution uses the daemon's OS account. Arbitrary programs can access other files, credentials and networks available to that account. Workspace path validation protects the file-transfer interface; it is not an OS sandbox for programs. Only guarded mode (below) routes these programs through FinShield. Select a dedicated OS account/device when that is the intended boundary. Existing per-operation file-tool approval behavior is unchanged; these new scopes and task consent do not reinterpret legacy write permissions.

The default **production** isolation mode is `os_account_permissions`. Selecting `"isolation_mode": "finsafe"` or an unknown mode is refused unless the policy includes the matching owner acknowledgement; there is never a silent fallback to account permissions.

**Guarded mode (`isolation_mode: "finsafe"`):** set `"allow_guarded_workspace": true` in the environment policy. That acknowledgement is separate from `allow_account_permissions`: it says subprocesses go through FinShield, not that the daemon process is confined. This is not an OS sandbox for the daemon. Connect with `connect --execution-backend finsafe`, the FinShield CLI, and `--environment-policy` together. Startup fails closed if the FinSafe invoker is missing. Guarded mode is refused on Windows (`guarded_platform_unsupported`); `isolation.windows_guarded_status` is `unverified` on platforms that admit the mode.

Optional `"guarded_task_network": "none"` (default) or `"host"` chooses network for workspace task steps only. Preparation installs and probes use `network: none`. Pinned HTTPS fetches use `network: host`. Wrapper policies set `allow_fallback: false`. A FinShield run that returns no parseable `RunOutputV1` envelope fails with `finsafe_invoke_failed`, even if FinShield exited 0.

**Policy changes while connected:** the isolation mode and `guarded_task_network` are read from the policy file on every operation and again before every subprocess. They are not fixed when `connect` starts. Each subprocess of a running preparation or task uses the mode and network of the current policy, and is refused with `policy_changed` if the policy no longer matches the one the work was admitted under. Running work is cancelled by the watchdog within about a second (`policy_changed`). Switching to `"finsafe"` takes effect only if `connect` was started with the FinShield invoker; otherwise every operation replies `environment_policy_denied` until the policy is changed back or `connect` is restarted with `--execution-backend finsafe`. Switching back to account permissions requires `allow_account_permissions: true` as usual.

In this mode **pinned HTTPS fetches**, **runtime archive extract and the interpreter self-test during preparation**, **the interpreter self-test that runtime inspection runs** (after a guarded preparation and before a task that uses a managed runtime), **recipe install/probe commands**, and **workspace task runs** are routed through FinShield. Receipt writing, installation rename, and hash verification stay in the daemon because they do not spawn a program. Guarded preparations include a compact `verification.subprocess_execution` (at most 12 entries; `subprocess_execution_omitted` counts the rest) so the device reply stays within its 10 KB limit. Each entry, and each workspace task step, includes `finsafe_wrapped` and a compact `execution` object: `execution_backend`, `exit_code`, `duration_ms`, `program`, and `arg_count`. `program` is the executable basename and `arg_count` is the number of arguments. Argument text is not part of the trace. `execution_backend` is `finsafe` only when FinShield spawned the step. Preparation failures use stable `error_code` values when possible (`finsafe_invoke_failed`, `finsafe_policy_failed`, `finsafe_wrap_mismatch`, `guarded_platform_unsupported`). Cancellation kills the FinShield process group; a program that leaves that group is not stopped. `finsafe_fake` tests enforce deny globs and are not an OS sandbox. Real FinShield remains the production boundary on Linux and macOS.

**What a guarded run can reach (Linux and macOS, checked against real FinShield):** it can write in its run folder and read the managed runtimes and frozen snapshots. It cannot read the device key, the device token, the audit logs, the environment policy or other workspaces, and cannot write outside its run folder. The list of protected paths is taken when each step starts, so a file that appears in the data folder during a step is not covered. On Linux, other snapshots and the run folders of tasks running at the same time stay readable because Landlock allows reads that the policy does not deny. On macOS, Seatbelt allows a read only when the policy names the path, so those other run folders are not readable; the managed runtimes and frozen snapshots are named and stay readable. A run folder that contains a `.ssh` folder or a file named `id_rsa*` is read-only under FinShield. Details: [isolation modes § 11](design/2026-12-04_workspace-execution-isolation-modes.md#11-guarded-mode-as-implemented).

## Effective access and denied operations

Three layers must all allow a workspace operation, in this order. Each one enforces its own decision on the execution path; nothing here is a permission editor.

| Layer (`denial.layer`) | Where it is enforced | What it checks |
| --- | --- | --- |
| `gateway_grant` | Gateway, before dispatch and again after the device replies | The caller's live OAuth grant: owner, client, grant, the device in the grant, and the scope the operation needs |
| `device_policy` / `device_binding` | Device, which reads the policy file again on every call | The local environment policy is present, private and valid; allowed recipes; the workspace or execution belongs to the exact calling binding |
| `device_task_consent` | Device, run admission only | A matching owner task-consent entry: binding, workspace, environment, expiry, and maximum timeout |

`inspect_device_workspace` returns `effective_access` for the calling client on the named device, computed when the call runs:

- `binding`: the caller's own `device_id`, `client_id` and `grant_id`. `gateway_grant` adds the owner subject, the grant's `scopes`, `access_token_exp` (Unix seconds) and `state: "active"`. The gateway adds this section only after its recheck following the device reply succeeds. A revoked or expired grant returns `authorization_ended` instead, so a stale grant is never shown as effective access.
- `device_policy`: allowed recipes and `allow_account_permissions` from the policy file the next admission will read.
- `task_consent.state`: `active`, `expired`, `missing` or `binding_mismatch`, with the refusal code the next run would get (`denial_code`) and the latest expiry configured for this binding. It is computed by the same matcher that admits runs. A run can still be refused for a specific environment or timeout while the state is `active`.
- `execution_backend` and `protection` match the active isolation mode (`builtin` / `os_account_permissions` by default; `finsafe` / `finsafe` when guarded mode is selected).
- `directory_limits.os_execution_boundary` is `false` for account-permission mode and `true` when `isolation_mode` is `finsafe`; path rules still apply to the file interface regardless.
- `enforcement`: policy is read on every call; running work is rechecked every 1000 ms; gateway leases last `gateway_lease_ms`.

The view is valid as of `checked_at`. Revocation, consent expiry and policy changes take effect on the next call, and stop admitted work within the bounds above.

Refused environment and workspace calls keep their existing `error_code` and add a `denial` object `{layer, reason}`. This object is derived only from the code that the enforcing layer returned:

| `error_code` | `denial.layer` | `denial.reason` |
| --- | --- | --- |
| `grant_denied` | `gateway_grant` | `missing_scope` (with `required_scope`), or `binding_mismatch` when the device is not the one in the grant |
| `authorization_ended` | `gateway_grant` | `grant_revoked_or_expired` |
| `environment_policy_denied` | `device_policy` | `local_policy_unavailable` |
| `environment_denied` | `device_policy` | `recipe_or_plan_rejected`: the recipe is not allowed, or the saved plan does not match this workspace or binding. The response does not say which |
| `workspace_denied`, `execution_denied`, `preparation_denied` | `device_binding` | `not_found_or_binding_mismatch`: a missing record and another binding share this code, so the response cannot be used to probe whether another principal's resources exist |
| `workspace_execution_approval_required` | `device_task_consent` | `task_consent_missing` |
| `workspace_execution_consent_expired` | `device_task_consent` | `task_consent_expired` |
| `workspace_execution_consent_binding_mismatch` | `device_task_consent` | `binding_mismatch`: consent for this workspace names the same owner and device but another client or grant, for example after re-authorization. The other values are not returned |
| `workspace_execution_environment_not_consented` | `device_task_consent` | `environment_not_consented` |
| `workspace_execution_timeout_exceeds_consent` | `device_task_consent` | `timeout_exceeds_consent` |
| `device_unavailable`, `environment_device_unavailable` | `device_session` | `device_unavailable` |
| `device_busy` | `device_session` | `device_busy` |
| `timed_out` | `device_session` | `timed_out` |
| `content_stale` | `device_policy` | `content_stale` on a rooted `fs_write` whose `expected_content_sha256` does not match the file |

Denied `call_device_tool` results use the same `denial` object inside the tool JSON (`error_code` stays). `grant_denied` is `missing_scope` with `required_scope` set to the tool name, or `binding_mismatch` when `device_id` is not the grant's device. `list_devices` entries include `target_prelude` (`enforcement: advisory`) with `device_id`, `display_name`, and `workspace_roots` metadata (`read_root_id` / `read_root_label`, plus optional write-root id/label when the grant includes `fs_write` — labels are derived on the gateway; those fields never carry absolute host paths over MCP). Tool stdout/stderr, logs, and file bodies may still contain paths as data. File tool paths stay relative to the granted root. Absolute directories remain visible on owner UI only. File tools are not blocked when that prelude has not been shown. `get_workspace_execution`, `get_environment_preparation`, and `list_workspace_artifacts` add `target` and `data_provenance` when the reply carries `stdout`, `stderr`, `artifacts`, or `logs`.

The last four codes are new. Before this change all of these cases returned `workspace_execution_approval_required`. Consent entries for other owners or devices are never reported; a caller only sees `task_consent_missing`.

### Presets

**Read-only inspection.** Grant only `workspace:read` (plus `environment:read` for discovery), and add no `workspace_execution.authorizations` entry for the binding. The caller can inspect, read content and poll its own executions. Uploads are refused with `missing_scope` and runs with `missing_scope` or `task_consent_missing`. Limitation: "read-only" describes this interface only. Content already downloaded cannot be revoked, and it does not limit any other access the caller has.

**Bounded task.** Grant `workspace:read`, `workspace:write` and `workspace:execute`, then add one consent entry with the exact binding, one workspace, only the environment IDs needed, a short `expires_at` and a small `max_timeout_seconds` (see the policy example above). Limitations: within that interval, any revision of the workspace can run any number of times. Programs run with the daemon's OS account (`os_account_permissions`), which is not a hardened sandbox. Use a dedicated OS account or device when that account must be the boundary.

## One common MCP development loop

All tools use the authenticated gateway `/mcp` endpoint, normal initialization and `tools/call`. New devices advertise `workspace_execution_v1`; gateways refuse workspace requests to older devices. The existing signed owner-channel RPC carries the additive typed operations. There is one coordinated socket reader/writer.

1. Use `get_device_environments`, `create_device_workspace`, `plan_workspace_environment`, `prepare_workspace_environment` and `get_environment_preparation` to obtain a workspace and verified environment. Get local owner task consent as above.
2. Generate task code/resources. Compute each file's SHA-256 and upload it using `put_workspace_content` with `device_id`, `workspace_id`, `sha256`, `size`, `offset`, `data_base64`. Send at most 1,024 raw bytes per chunk. Continue at `next_offset`; `complete: true` means the full digest was verified. Exact chunk redelivery is safe. Empty content uses one empty chunk with SHA-256 of empty bytes.
3. Call `publish_workspace_revision` with a complete `files` manifest (`path`, `sha256`, `size`) and `base_revision: null` initially. Later publications must identify the current base revision. It returns `revision`, `base_revision`, `file_count` and `manifest_digest`. Repeating the exact publication returns the same revision. Missing/partial/corrupt contents and stale bases are refused.
4. Start `run_workspace_action` with the `request` object below. The response returns an `execution_id` promptly; installation is never implicit in a run request.
5. Poll `get_workspace_execution` with the workspace/execution IDs. Read `stdout` and `stderr` content IDs using `read_workspace_content`; retain nonzero exits and actual diagnostics as feedback. Generate another code version, upload it, publish against the preceding revision and run with a fresh idempotency key.
6. Write user outputs below the run directory's `artifacts/`. Use `list_workspace_artifacts` with `offset: 0`, following `next_offset` until `complete`. Each item includes relative name, media type, size and SHA-256. Use `read_workspace_content` to download each artifact and verify the final size/digest before delivering it to the user. A file existing remotely is not delivery.
7. Registered rendering/inspection profiles use the same action contract. Download the generated presentation, publish it as a resource in a further revision, run the renderer, retrieve slide images, and use that real feedback to revise the generator again.

```json
{
  "name": "run_workspace_action",
  "arguments": {
    "device_id": "<paired-device>",
    "request": {
      "workspace_id": "<workspace-ID>",
      "revision": "<published-revision>",
      "environment_id": "<verified-environment-ID>",
      "action": "run",
      "entrypoint": "src/my presentation.py",
      "args": ["--title", "A title with spaces"],
      "timeout_seconds": 120,
      "idempotency_key": "4a631d20-21e4-4e71-9334-05f9408be21b"
    }
  }
}
```

The `request` is independent of Python/Node/other languages and Windows/macOS/Linux. The device resolves absolute executable paths and native argument handling; no shell interpolation is added. Paths use `/` and reject traversal, aliases, Windows streams/device names and ambiguous path components on all hosts. Case-insensitive manifest collisions are rejected even on a case-sensitive host; native exclusive file creation also detects filesystem-specific aliases.

Each run materializes the exact committed sources into separate writable scratch. It does not mutate published sources or another run's outputs. Source state persists through revisions; generated outputs remain available by content ID. To feed an output into another run, include its returned content ID in the next revision manifest. Scratch is removed after collection. Managed Node task scratch sits under its frozen project snapshot, so normal CJS and ESM resolution can find installed dependencies without copying mutable dependencies into source. Python uses the selected runtime/venv with user-site/environment injection disabled and permits task-local imports.

## Additional languages and inspection programs

Register trusted executables/actions locally in `workspace_execution.profiles`. These are owner configuration, never caller-supplied install commands. `inspect_device_workspace` returns an opaque environment ID for each profile, bound to its complete definition and this workspace/binding. Add that ID to task consent. Changing the definition changes its ID.

For example a C build/run profile can use:

```json
{
  "profile_id": "native-c",
  "description": "Native C compiler and produced program",
  "actions": [{
    "name": "build-run",
    "steps": [
      {"program": {"source": "installed", "path": "/absolute/path/to/clang", "sha256": "<actual-executable-SHA-256>"},
       "args": ["{entrypoint}", "-o", "program"]},
      {"program": {"source": "workspace", "path": "program"}, "args": ["{args}"]}
    ]
  }]
}
```

Use an actual native compiler and digest; installation is not assumed. On Windows use the installed compiler path and an appropriate output name such as `program.exe`. A build failure stops the action and preserves compiler stderr. The first step must be a pinned installed executable. A later step may run a generated workspace executable after checking its native path. Source files cannot occupy the expected compiled-output path. The same mechanism can register Rust, Go, Java or renderers once their native prerequisites/invocations are configured and tested. These languages are not automatically provisioned by the initial four environment recipes.

Owner-defined argument templates support exact `{entrypoint}`, `{workspace}` and `{args}` tokens; `{args}` expands to separate original arguments. A static argument may also contain `{workspace}` (for example a renderer's private-profile URI). These substitutions do not invoke a shell. Process environments are cleared; the initial implementation supplies a native executable PATH, private temporary directories, selected dependency resolution and required Windows SystemRoot. Arbitrary client environment variables are not accepted. An owner profile may add a bounded `environment` object with fixed variables, including its native PATH; values may contain `{workspace}` for private HOME/cache directories. These values participate in the profile digest and are not returned in discovery. Explicit profile variables take precedence over defaults.

## Results, retries and bounds

States distinguish `running`, `succeeded`, `program_failed`, `launch_failed`, `timed_out`, `cancelled`, `interrupted` and `artifact_failed`. Process results include per-step exit code, duration, timeout and cancellation. Program failure is a structured observation, not a permission error. These new tools preserve the existing `get_task`, `cancel_task` and legacy declared-command result contracts. Logs are available after completion, capped at 128 KiB per stream across all steps; `logs_truncated` explicitly reports discarded bytes. All retained bytes can be paged through the content API. Live log streaming and retrieving bytes discarded beyond that limit are not implemented.

### Execution status, reasons and liveness

`run_workspace_action` and `get_workspace_execution` return one execution view. The device's durable record is the only source of execution progress:

| Field | Meaning |
| --- | --- |
| `execution_id`, `device_id`, `workspace_id`, `revision`, `environment_id`, `action` | Stable identity and target. The execution ID is derived from the binding, workspace and idempotency key. |
| `created_at`, `updated_at` | Device milliseconds for admission and the last durable transition. Records written before this field existed report `created_at: null`. |
| `observed_at`, `observed_by` | When and where this answer was produced: `device`, or `gateway` if the device could not be reached. |
| `state` | One of the states above, or `unknown` from the gateway. |
| `reason` | Why a record is `cancelled` or `interrupted`; `null` otherwise. |
| `liveness` | `leased`: `running` and the daemon holds a live authority lease until `lease_expires_at`. `unknown`: the record says `running` but no live job backs it. `terminal`: no further transitions. |
| `external_effects` | `in_progress`, `completed` when the program ran to exit (`succeeded`, `program_failed`, `artifact_failed`), otherwise `uncertain`. FinTether never claims exactly-once effects or rollback. |
| `automatic_retry`, `retry_requires` | Always `false` and `new_idempotency_key`. |
| `idempotent_replay` | Run responses only: `true` when an exact retry returned an existing execution. |

Cancellation reasons: `cancel_requested` (`cancel_workspace_execution`), `connection_lost` (the paired connection ended), `authority_revoked` (gateway lease revocation, for example grant or token revocation), `authority_lease_expired` (the gateway stopped renewing), `consent_expired` (local task consent expired), `policy_changed` (local policy semantics changed or consent was removed) and `authorization_ended` (no live authority remained for another reason). The first cause observed is kept. Interrupted records use `daemon_restarted`.

Approval waits never appear as execution states. A run without matching local consent is refused with `workspace_execution_approval_required` and creates no record; legacy `get_task` approval polling is a separate surface. Gateway connectivity and device presence are not task progress. When `get_workspace_execution` passes grant and live-authority checks but the device cannot be reached (`environment_device_unavailable`, `device_unavailable`, `device_busy`, `timed_out`), the gateway returns `state: unknown` with that code as `reason`, `liveness: unknown` and `external_effects: uncertain`. It never invents a terminal state. Expired or revoked authority still returns an error and no execution data.

### Reconnecting and retrying

After a client or device reconnects, poll the saved `execution_id`, or repeat the exact `run_workspace_action` request with the same idempotency key. Both return the original execution and any available results; neither creates new work. Disconnection requests cancellation, so work active at that moment normally reports `cancelled` with `connection_lost`. Work unfinished when the daemon stopped reports `interrupted` with `daemon_restarted` after restart. Neither is resumed or replayed. If `external_effects` is `uncertain`, inspect the target before deciding to rerun; a rerun is an explicit new request with a fresh key under currently valid OAuth authority and local consent.

An idempotency key binds the complete run request and binding. Exact retries return the saved job, including terminal/interrupted results. Changed source/environment/action/argv with the same key is refused. A fresh key intentionally starts new work. Recovery marks unfinished records `interrupted` and never automatically re-executes them. A hard crash can leave external side effects or escaped processes uncertain; account-permission execution cannot promise exactly-once effects or universal containment. Cancellation/timeout kill the runner's supported Unix process group or Windows Job Object; programs deliberately escaping those mechanisms are outside the builtin isolation contract.

Current storage bounds are 16 MiB per content/revision and collected output set, 64 MiB combined blob/upload bytes per workspace, 512 content/upload records per workspace, 64 files per manifest, 32 revisions per workspace, 64 executions per binding, two concurrent device preparation/execution jobs, and at most 600 seconds requested run time (further limited by consent). There is no eviction API yet; quota exhaustion requires a new workspace or owner-managed cleanup after stopping the daemon. These are protocol/collection bounds, not hard OS disk/memory/network quotas for arbitrary code. Artifact pages contain at most eight entries. Durable execution records are capped at 32 KiB; oversized artifact metadata returns `artifact_failed` instead of leaving a successful-looking unrecorded result. Existing gateway HTTP/signed-frame size limits still apply; use small manifests and argument arrays when they exceed a single request's transport budget. Large source/log/artifact contents use chunking.

## Verification and remaining acceptance

Unit tests in `fintetherd/src/environment_service/workspace.rs` (`interruption_recovery_tests`) cover connection loss, gateway revocation, lease expiry, explicit cancellation, a restart after an effect, exact replay, a changed request and a refused rerun under expired consent. A marker file shows no unauthorized replay. `fintether-server/src/owner_web/environments.rs` tests the gateway's `unknown` mapping.

Run `FINTETHER_WORKSPACE_SMOKE=1 python3 scripts/mcp-environment-smoke.py` with its normal gateway/daemon prerequisites. The controller generates source at run time, transports it only through MCP, deliberately fails and fixes Python/Node/C programs, downloads artifacts and verifies bytes. Set `FINTETHER_WORKSPACE_SMOKE_COMPILER` for another installed C compiler. Set both `FINTETHER_WORKSPACE_SMOKE_RENDERER` and `FINTETHER_WORKSPACE_SMOKE_RASTERIZER` to real native LibreOffice and pdftoppm executables for the presentation/image feedback loop. Wrapper scripts requiring additional PATH entries are not sufficient.

This is a deterministic reference client. Successful reference tests do not establish interoperability with a real external cloud-agent client. Standard Windows pairing/connection remains a separate prerequisite; the portable workspace module and runtime catalog do not establish Windows MCP acceptance. See the dated [testing report](testing/2026-11-26_workspace-execution.md) for observed results and outstanding #59 gates.
