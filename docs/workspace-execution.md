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

Execution uses the daemon's OS account. Arbitrary programs can access other files, credentials and networks available to that account. Workspace path validation protects the file-transfer interface; it is not an OS sandbox for programs. This implementation does not wire Standard execution to FinShield. Select a dedicated OS account/device when that is the intended boundary. Existing per-operation file-tool approval behavior is unchanged; these new scopes and task consent do not reinterpret legacy write permissions.

The only supported isolation mode is `os_account_permissions`. Guarded (FinShield-backed, `finsafe`) workspace execution is deferred and unsupported: a policy with `"isolation_mode": "finsafe"` or an unknown mode is refused at startup and on every later operation, and never falls back to account permissions. `inspect_device_workspace` and `get_device_environments` return an `isolation` object (`effective_mode`, `execution_backend: "builtin"`, `os_sandbox: false`, supported and unsupported modes). See the [isolation modes design](design/2026-12-04_workspace-execution-isolation-modes.md) for the residual reach of account-permission execution and the work required before guarded execution can be offered.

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

An idempotency key binds the complete run request and binding. Exact retries return the saved job, including terminal/interrupted results. Changed source/environment/action/argv with the same key is refused. A fresh key intentionally starts new work. Recovery marks unfinished records `interrupted` and never automatically re-executes them. A hard crash can leave external side effects or escaped processes uncertain; account-permission execution cannot promise exactly-once effects or universal containment. Cancellation/timeout kill the runner's supported Unix process group or Windows Job Object; programs deliberately escaping those mechanisms are outside the builtin isolation contract.

Current storage bounds are 16 MiB per content/revision and collected output set, 64 MiB combined blob/upload bytes per workspace, 512 content/upload records per workspace, 64 files per manifest, 32 revisions per workspace, 64 executions per binding, two concurrent device preparation/execution jobs, and at most 600 seconds requested run time (further limited by consent). There is no eviction API yet; quota exhaustion requires a new workspace or owner-managed cleanup after stopping the daemon. These are protocol/collection bounds, not hard OS disk/memory/network quotas for arbitrary code. Artifact pages contain at most eight entries. Durable execution records are capped at 32 KiB; oversized artifact metadata returns `artifact_failed` instead of leaving a successful-looking unrecorded result. Existing gateway HTTP/signed-frame size limits still apply; use small manifests and argument arrays when they exceed a single request's transport budget. Large source/log/artifact contents use chunking.

## Verification and remaining acceptance

Run `FINTETHER_WORKSPACE_SMOKE=1 python3 scripts/mcp-environment-smoke.py` with its normal gateway/daemon prerequisites. The controller generates source at run time, transports it only through MCP, deliberately fails and fixes Python/Node/C programs, downloads artifacts and verifies bytes. Set `FINTETHER_WORKSPACE_SMOKE_COMPILER` for another installed C compiler. Set both `FINTETHER_WORKSPACE_SMOKE_RENDERER` and `FINTETHER_WORKSPACE_SMOKE_RASTERIZER` to real native LibreOffice and pdftoppm executables for the presentation/image feedback loop. Wrapper scripts requiring additional PATH entries are not sufficient.

This is a deterministic reference client. Successful reference tests do not establish interoperability with a real external cloud-agent client. Standard Windows pairing/connection remains a separate prerequisite; the portable workspace module and runtime catalog do not establish Windows MCP acceptance. See the dated [testing report](testing/2026-11-26_workspace-execution.md) for observed results and outstanding #59 gates.
