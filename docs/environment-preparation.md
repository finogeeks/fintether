# Prepare device environments through MCP

FinTether prepares execution environments as part of the remote task workflow. A cloud MCP client requests a plan and starts preparation; the paired daemon downloads the native runtime, installs locked project dependencies and verifies the result. The client does not need to run `fintetherd env` locally or install Python/Node on the device first.

This is the initial MCP implementation for #59. It supplies managed environments and opaque environment IDs. The [workspace execution API](workspace-execution.md) adds source upload, user-program execution, registered inspection actions and artifact retrieval. The generated PPTX described below is a readiness probe, not a user-authored presentation delivered by a cloud agent.

## Device configuration and authorization

Use the [Standard quickstart](standard-quickstart.md) to build the gateway/daemon, configure TLS and pair the device. Current Standard pairing/connection remains Unix-only; native Windows end-to-end support is not established by the cross-platform runtime catalog.

The owner enables specific environment recipes in a private device policy file. On Unix it is opened without following symlinks and validated through that open file descriptor. Equivalent JSON formatting preserves its semantic policy digest:

```json
{
  "allowed_recipes": ["python", "node", "python-pptx", "node-pptx"],
  "allow_account_permissions": true
}
```

On Unix the policy must be owned by the daemon account and inaccessible to other users, normally mode `0600`. The daemon data directory remains private. This is a one-time permission/configuration step; it does not prepare any runtime.

Start the normal paired connection with this policy:

```text
fintetherd connect --data-dir /path/to/device-data --environment-policy /path/to/environment-policy.json
```

File read/write roots are optional. An environment-only device can connect and provision environments without granting `fs_read` or `fs_write`. Omitting the environment policy leaves environment operations disabled. The owner must separately authorize the OAuth client for the target device and these explicit permissions:

| Permission | Allows |
| --- | --- |
| `environment:read` | Discover providers/prepared environments and poll preparation status |
| `environment:prepare` | Create an environment workspace, plan/prepare an allowed recipe and cancel the grant's own preparations |

The recommended client grant contains both. These colon-namespaced permissions are reserved explicitly by grant validation and cannot be ordinary declared-command tool names. Existing file-write scopes, similarly named legacy command scopes and default grants do not confer these permissions. Device policy can still refuse a recipe even when the OAuth scope is present.

`allow_account_permissions` acknowledges account-permission execution: interpreter probes, project installation tools and dependency imports run as the daemon OS account. Package hooks are disabled, but importing a package still executes third-party code. Private storage and dependency separation do not provide syscall/filesystem/network isolation from that account. That mode is not an OS sandbox.

The policy may state the mode explicitly with `"isolation_mode": "os_account_permissions"`; omitting it means the same thing, and `allow_account_permissions: true` is required either way. `"isolation_mode": "finsafe"` selects guarded execution when `allow_guarded_workspace` is true and FinShield is configured; unknown values are refused. There is no fallback to account permissions. Startup fails on Windows for guarded mode. The mode and `guarded_task_network` come from the policy currently loaded: each operation and each preparation subprocess re-reads it, and running work admitted under a different policy is cancelled (`policy_changed`). A change to `"finsafe"` while connected applies to the next operation if `connect` started with the FinShield invoker; without it, operations reply `environment_policy_denied`. When the policy loads, `connect` prints a workspace execution line and records a `workspace_isolation` audit event. Discovery replies include the matching `isolation` object. See [workspace execution](workspace-execution.md) and the [isolation modes design](design/2026-12-04_workspace-execution-isolation-modes.md).

Guarded preparation replies include `verification.subprocess_execution` after a subprocess runs. Each entry names the `phase` and an `execution` object with `execution_backend`, `exit_code`, `duration_ms`, `program`, and `arg_count`. `program` is the executable basename. `arg_count` is how many arguments were passed. The argument text is not included. At most 12 entries are returned; `subprocess_execution_omitted` counts the rest. Task steps use the same `execution` fields; see [workspace execution](workspace-execution.md).

## MCP flow

All requests below use normal authenticated `tools/call` on the gateway's `/mcp` endpoint. JSON-RPC initialization, OAuth and tool discovery follow the Standard gateway contract. The gateway forwards typed operations through the existing pinned, signed device connection. It does not spawn a shell or wrap the local environment CLI.

1. Call `get_device_environments` with `device_id`. It returns permitted provider recipes, native platform/runtime versions and existing verified snapshots for this owner/client/grant/device binding.
2. Call `create_device_workspace` with `device_id` and a UUID `idempotency_key`. Save the opaque `workspace_id`.
3. Call `plan_workspace_environment` with `device_id`, `workspace_id` and a discovered `recipe_id`. Save `plan_id` and `plan_digest`. Planning freezes the runtime archive, project lock/integrity metadata, policy, platform, binding and expiry. It downloads/executes no package hooks or runtime installer.
4. Call `prepare_workspace_environment` with the two plan values and a fresh UUID `idempotency_key`. It returns a `preparation_id` promptly, before installation completes.
5. Poll `get_environment_preparation` with `device_id` and `preparation_id`. Stage/log/error fields describe actual device work. A completed verified job returns `state: ready`, an `environment_id` and verification details.
6. Use `cancel_environment_preparation` with the same device/preparation IDs to request cancellation. Poll until terminal; requesting cancellation is not a claim that prior effects were rolled back.

Example preparation request, using values returned by preceding calls:

```json
{
  "jsonrpc": "2.0",
  "id": "prepare-1",
  "method": "tools/call",
  "params": {
    "name": "prepare_workspace_environment",
    "arguments": {
      "device_id": "selected-device",
      "plan_id": "64-lowercase-hex-characters-from-plan",
      "plan_digest": "64-lowercase-hex-characters-from-plan",
      "idempotency_key": "50c72c42-a5cd-49c9-96ba-72b394179511"
    }
  }
}
```

The operation input schemas are discoverable with `tools/list`. Protocol recipe identifiers are extensible strings; language names, native executable paths and shell syntax are not embedded in individual preparation endpoints.

## Initial recipes and package trust

| Recipe | Prepared components | Verification |
| --- | --- | --- |
| `python` | Managed CPython 3.13.18 | Interpreter version/architecture and core libraries |
| `node` | Managed Node.js 24.22.3 | Runtime version/architecture and core modules |
| `python-pptx` | Managed Python, a project venv, frozen `python-pptx` and its complete dependency set | Import dependencies and generate/validate a one-slide PPTX |
| `node-pptx` | Managed Node, a separate project install using a frozen npm lock | Load `pptxgenjs`, generate/validate a one-slide PPTX |

Runtime versions and archives come from the compiled [runtime catalog](../fintether-runtime/src/catalog.json). Recipe implementation versions, runtime catalog entries and lock/integrity metadata are rechecked against a frozen plan before starting new installation work; an upgrade cannot substitute changed packages under an old approval. Project locks and package integrity metadata are reviewed resources under `fintetherd/src/environment_service/recipes/`.

Python wheel downloads are verified before an offline, hash-required, wheel-only pip install with dependency resolution disabled. Node tarballs are integrity-checked before they populate a private npm cache; installation uses offline `npm ci` with package scripts/audit/funding requests disabled and separate configuration/cache paths. No global packages or system PATH changes are made.

The initial implementation accepts these frozen recipes, not arbitrary caller-supplied package manifests/version ranges, package URLs, install commands, native build hooks or renderer requests. General manifest resolution and owner-defined provider registration remain extensions. The initial remote recipes use managed runtimes; local CLI registration of existing interpreters is not yet a remotely selectable provider. Additional providers can use the same protocol, but need an implemented and tested device adapter. Discovery reports whether the current platform has the recipe's package set; a runtime catalog entry alone does not establish dependency availability.

Snapshots are bound to the owner, OAuth client/grant, device and workspace. Runtime downloads are serialized per language and cached; project preparation is serialized per snapshot. Reusing an environment rechecks its interpreter and project probe. Changing recipe/lock/runtime produces another snapshot. Ordinary cleanup cannot replace a snapshot while its preparation guard is held; a comprehensive eviction/removal API and execution-use leases remain part of the later execution integration.

## Lifecycle and failure behavior

- The daemon runs at most two preparations concurrently. Runtime archives, extraction, package downloads, output capture, storage record sizes, workspace/plan/job counts and command durations are bounded. Those workspace, plan and job caps are per owner/client/grant/device binding. Discovery returns at most 16 of the newest ready environments, further trimmed to fit the complete 10,000-byte serialized reply, and says when the list was truncated. Before applying the 64-live-plan quota, expired unreferenced plans are removed. Expired plans referenced by retained jobs remain available for idempotent retries; they are bounded by the job cap and do not consume the live-plan quota. A binding that has filled its job cap with failed, cancelled or interrupted records reclaims the oldest of those so a later preparation can start. Ready and running jobs are kept.
- Each job has a ten-minute ceiling. Signed RPCs remain short; downloads/hash checks/extraction and subprocess work do not occupy the request lifetime. CPU-heavy archive/executable hashing is offloaded from Tokio's control-message executor.
- The gateway rechecks live token/grant authority while a job runs, renewing a signed lease every two seconds. Device authority leases last fifteen seconds, plus two seconds of clock skew so a slightly fast gateway can renew. A lease the device refuses is audited and does not drop the paired connection or its file tools. Revocation sends a stop; if renewal stops, the device cancels on expiry. Connection loss also requests cancellation. There is no zero-latency revocation claim.
- Positive leases bind the complete owner/device/client/grant, preparation and plan digest. An ended lease cannot revive a cancelled job. The device also checks local policy independently.
- Cancellation/timeouts stop supported subprocesses using Unix process groups or Windows Job Objects in the existing command runner. Dropping an unfinished Unix runner also kills its owned process group. A daemon/OS hard crash may leave uncertain external effects; recovery marks running records interrupted and never automatically re-executes them.
- Workspace creation and preparation are idempotent. A preparation key cannot be rebound to another plan. Terminal redelivery returns its saved result. A fresh explicit operation is needed to retry failed/cancelled/interrupted work.
- Installation uses staging and real probes before a verified snapshot is published. Incomplete snapshots do not appear as ready. An interrupted, unverified private snapshot can be replaced by a newly authorized preparation after acquiring its exclusive snapshot guard.
- Progress exposes a bounded log tail and a truncation indication. Full paginated provisioning logs are not implemented in this slice. General-purpose logs, credentials and owner keys are not returned.
- Device job transitions and gateway routing/authority events enter their local hash-chained audit logs. Snapshots and job status live under the private device data directory; terminal status survives daemon restart.

## Reproducible verification

The reference client uses real owner setup/login, PKCE OAuth, device pairing, signed WSS and MCP requests. It starts with empty managed-runtime storage, prepares both presentation environments, validates their actual PPTX probes, and checks scope separation, idempotency, cancellation, restart and revocation. It is a deterministic protocol client, not a cloud LLM.

```text
cargo build --locked -p fintetherd --bin fintetherd
python3 scripts/mcp-environment-smoke.py
```

The script also needs Docker and a compatible Linux gateway binary at `target/docker-linux/debug/fintether-gateway`. Its default image is the local maintainer image `finsafe-unix-linux-test:dev`. Override `FINTETHER_ENV_SMOKE_GATEWAY_BIN` and `FINTETHER_ENV_SMOKE_GATEWAY_IMAGE` for another compatible Linux build/image. The container image needs Python 3 for the loopback-only owner setup controller; that interpreter is not used to prepare the native device environments. The dedicated GitHub Actions job documents a clean Ubuntu image/build route.

The script retains private local logs/results under ignored `target/run-check/`, stops its daemon and removes its own gateway container/state volume. It leaves unrelated containers alone. Current observed results belong in the [testing reports](testing/), distinct from CI/native-platform coverage that has not been observed.
