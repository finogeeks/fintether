# Windows alignment review — `fintetherd`

**Verdict: the direction is right, but the proposed order is not sufficient to deliver a working Windows device.** Step 2 is substantially larger than described, step 3 has a crate dependency problem, and step 4 proposes executable resolution that contradicts the existing computer-use contract.

I reviewed the checked-out `main` at `93228ba`, including the implementation, protocol validation, documentation, and Windows CI configuration. No code was changed, and no Windows runtime behavior was assumed from compilation.

## 1. The biggest issue: there are two different `connect` paths

The proposal treats guided pairing, owner-mode connection, Standard allow-list execution, and workspace execution as one continuous path. They are not.

`fintetherd/src/main.rs:171-180` selects a connection implementation based on whether `access.toml` exists.

| | Standard allow-list connection | Signed owner connection |
|---|---|---|
| Entry point | `pairing_cli::standard_connect` | `pairing_cli::connect` |
| Implementation | `standard_session.rs` | `connection.rs` |
| Configuration | `access.toml` + `access.approved` | Policy, roots, declared tools, environment policy |
| Execution | `access::execute_with` | `Reader`, host tools, declared tools, environment service |
| Authorization | Locally approved allow-list | Signed session, policy, grants, approvals |
| Computer use | Yes, through allow-list | Not through the allow-list runner |
| Windows process support today | Missing | Some underlying runners already supported |

This distinction changes the acceptance criteria.

In particular:

- `pair` publishes pairing pins but does **not** create `access.toml`.
- `install` publishes pins, writes `access.toml`, records its approval, and writes the device profile.
- `connect` without an access file enters the signed owner connection, not `standard_session`.
- The Standard dispatch constructs a new argument list containing only `--data-dir`; it does not carry the other owner connection flags into that session.

References: `fintetherd/src/pairing_cli/mod.rs:251-403`, `fintetherd/src/pairing_cli/install.rs:224-229`, `fintetherd/src/main.rs:116-180`.

**I would make Standard `install → connect → call_device_tool` the first Windows acceptance journey.** Treat signed owner-mode `pair → connect → approved file and workspace operations` as a separate delivery milestone.

Otherwise, it is possible to complete all five proposed steps and still have a Windows device that cannot perform the existing owner workspace journey.

## 2. Step 2 is blocked by considerably more than pairing storage

Removing the top-level Unix gates after implementing `PairingPins` will not produce a functioning Windows CLI.

These are actual dependencies in the current source:

| Component | Current dependency | Required Windows behavior |
|---|---|---|
| `pairing_cli/private_identity.rs` | Unix filesystem extensions, `flock`, raw file descriptors, Unix open flags | Private identity storage, exclusive operation locking, durable publication |
| `pairing_cli/terminal.rs` | Unix signals, `termios`, `poll`, raw stdin | Interactive console, hidden input, cancellation, terminal restoration |
| `pairing_cli/device_profile.rs` | Explicit non-Unix refusal | Private profile persistence and rename |
| `pairing_cli/bootstrap_ipc.rs` | Unix sockets, peer credentials, Unix filesystem operations | Separate Windows implementation or explicitly unavailable capability |
| `pairing_cli/connection.rs` | Bootstrap IPC, private audit files, connection counter | Signed owner connection lifecycle |
| `pairing_cli/connection/*` | Unix-only ledger, roster, signer and terminal-result storage | Trusted persistent state and recovery |
| `finsafe/mod.rs` | `StandardConfinement` exported only on Unix | Compile-independent refusal for unsupported confinement |

There are additional module-level gates: `pairing_cli::connect` itself is Unix-only, and `main.rs` also gates `governance`.

### Three particularly important blockers

**A. Interactive pairing is a platform feature of its own.**

`terminal.rs:18-106` implements hidden pairing-code input, signal handling, cancellation and terminal restoration using Unix APIs.

A Windows implementation must preserve those behaviors. Replacing it with ordinary echoed line input would not be equivalent.

**B. `install` can reach a late platform refusal.**

Look at `install.rs:224-228`:

1. Publish pairing pins.
2. Write access file.
3. Record approval.
4. Write display name.

But `device_profile.rs:62-74` explicitly refuses non-Unix writes.

If the earlier operations are ported without this one, installation can fail after durable enrollment state has already been published. Retrying may then encounter an already-paired device.

The installation journey needs a defined recovery story for partial completion, not just successful-path testing.

**C. The FinShield refusal must exist before opening the guided dispatch.**

`standard_session.rs:91-123` directly references `crate::finsafe::StandardConfinement`, which is exported only under `#[cfg(unix)]` in `finsafe/mod.rs:22-23`.

Furthermore, `owner_backend.rs:314-324` performs backend preflight before the guided command is dispatched. The existing non-Unix candidate lookup and validation functions are not themselves an unconditional Windows refusal.

A Windows-specific refusal must happen before attempting that backend's preflight, including when it is selected through the environment. Do not silently select builtin instead.

**Conclusion:** split step 2 into command-specific capabilities. Do not enable the entire `pairing_cli` subtree at once.

## 3. Reusing `ProcessJob` is correct — but reuse the primitive, not the declared-tool runner

There is a dependency issue the proposal missed.

`ProcessJob` currently lives in:

- `fintetherd/src/declared_tools/windows_job.rs`
- Declared as a private module in `fintetherd/src/declared_tools/mod.rs:7-8`

Meanwhile, `fintetherd` depends on `fintether-agent`, not the other way around.

The agent cannot simply import the daemon's private implementation. Making the module public alone would not solve that dependency direction.

I would extract the existing Windows process-ownership primitive into a shared lower-level module or crate that both runners can consume. Alternatively, put it in the agent crate and have the daemon consume it.

**One Job Object implementation, multiple execution policies.**

### Do the flags change owner-visible behavior?

| Flag | Assessment |
|---|---|
| `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` | Correct and desirable. It matches the existing Standard lifecycle requirement that background descendants do not survive a completed call. |
| `CREATE_SUSPENDED` | Correct. Establish process ownership before allowing the executable to run. Assignment or resume failure must fail the launch. |
| `CREATE_NO_WINDOW` | Reasonable for noninteractive commands, but not behaviorally neutral. Console-dependent applications can behave differently. It does not guarantee whether graphical applications have access to an interactive desktop. |

The first two should be retained. The third needs native compatibility tests, particularly for computer-use executables.

### Do not reuse `run_command_tool` wholesale

The declared-tool runner and Standard runner have different contracts.

| Behavior | Declared tools | Standard allow-list |
|---|---|---|
| Output | Buffered, truncation indicated | Incrementally streamed, limit stops execution |
| Arguments | Declared tool templates | Allow-list placeholders and validation |
| Environment | Explicit declared environment | Base environment plus approved names |
| Nonzero exit | May become `command_failed` in owner reader | Native exit code returned |
| Output limit | Truncates captured bytes | `output_limit` |
| Computer-use MCP | Not the same lifecycle | One server per action, piped stdin |
| Results | `ExecResult` | `RunOutput` |

References: `fintetherd/src/declared_tools/process.rs:136-354`, `fintether-agent/src/access/mod.rs:950-1063,1165-1343`.

There is also an ordering difference worth preserving: the Unix Standard runner calls `group.finish()` **before** draining remaining output at `access/mod.rs:1281`. The declared Windows runner retains its job on ordinary completion while joining its output drains.

For Standard, terminate remaining descendants promptly when the primary process exits, then perform bounded output draining. Otherwise a descendant retaining a pipe can delay completion or change captured output.

The shared process primitive should cover:

- Launch and assignment failure.
- Cancellation before launch.
- Timeout.
- Explicit cancellation.
- Session disconnection.
- Output-limit termination.
- Successful parent exit with surviving children.
- Dropped execution future.
- Cleanup after a computer-use action.

`TerminateJobObject` being called is not evidence that the required lifecycle completed. The existing `terminate_all()` also ignores its API return value (`windows_job.rs:53-57`).

This is consistent with the design's explicit requirement in §4.2 to verify child termination natively.

## 4. Refusing `shell = true` is the right decision

**There is no existing promise that an approved Standard workspace provides an interchangeable shell on every OS.**

Three pieces of evidence:

1. `docs/standard-contract.md:3` explicitly limits the current Standard device contract to Mac and Linux.
2. `access/mod.rs:1034-1036` constructs `/bin/sh -c` directly.
3. The multilingual execution design, §2.1–2.2, treats a shell as an optional, separately authorized capability, not an implicit fallback.

A Windows shell is not a portable implementation of the same command language. The quoting, expansion, pipelines, builtins and failure behavior differ.

I recommend:

- Keep parsing the existing format where needed to explain its contents.
- Do not offer workspace-shell selection during Windows `install`.
- Explain unsupported entries during `approve-access`.
- Do not advertise unsupported shell entries as working capabilities.
- Return a distinct `shell_unsupported` result if an approved shell entry is directly requested.
- Continue to distinguish an unlisted tool as `not_allowed`.

`**shell_unsupported**` would be a **new Standard error code**, not an existing code.

For mixed allow-lists, I would allow supported named commands and computer-use entries to remain available, with a clear local notice about omitted entries. If there are no usable entries, refuse startup with an actionable explanation rather than advertising an apparently functional device.

### Another correction: `program` and `run` are not synonyms

At `fintether-agent/src/access/mod.rs:424-506`, the parser distinguishes three mutually exclusive entry kinds:

- `run = [...]` → named argv command.
- `shell = true` → workspace shell.
- `program = "..."` → computer-use entry.

Step 3 should say **`run` entries**, not `program / run`.

Step 4 owns `program`, and it must preserve the separate action schemas and restrictions.

## 5. The private-storage scope is much larger than `pairing.json`

Step 1 should be a reusable private-storage foundation rather than a special-case Windows implementation for a single JSON file.

Also, the Unix pairing implementation does more than check mode and UID. It checks the parent directory, opens without following links, validates the opened file, bounds record size, publishes without overwriting an existing identity, and requires an authenticated removal transition.

Strictly speaking, its mode check rejects group/other permission bits; it does not require exactly `0600` in every case.

See `fintether-agent/src/pairing_state.rs:173-262`.

### Required for Standard `install` and `connect`

| File or directory | Why it matters |
|---|---|
| Device data directory | Protects the namespace containing trusted state |
| `.pairing.lock` | Serializes identity and enrollment operations |
| `device.key` | Device private signing key |
| `pairing.json` | Includes the device token, identity, owner and gateway pins |
| `access.toml` | Defines authorized operations |
| `access.approved` | Records the owner-approved SHA-256 digest |
| `device_profile.json` | Owner-selected device identity label |
| `standard-audit/events.jsonl` | Standard session and call audit |
| Rotated audit segments | Same requirements as the active audit file |
| Temporary and staged files | Must be private throughout publication, not just after rename |
| Computer-use screenshot directory/files | May contain sensitive screen contents |

The device token is **already inside `pairing.json`** for the guided Standard path. It is not a separate token file in this path.

The standalone `FINTETHER_DEVICE_TOKEN_FILE` handling in `main.rs:224-242` belongs to the other daemon startup path. Its permission check is Unix-only and should also get Windows treatment, but it is not a prerequisite for Standard `connect`.

### Required additionally for signed owner-mode support

- `connection.count`
- `trusted-gateway-roster.json`
- `owner-grant-signer.json`
- `owner-wss-audit/events.jsonl`
- `execution-ledger/history.jsonl` and `format`
- `terminal-results/results.json`
- `workspace-root-ids.json`
- Owner policy, declared tools and environment policy files
- Associated private directories, locks and staged records

The owner grant signer is an enrolled **public verification key**, not the owner's private signing key. Its integrity is essential. The existing behavior distinguishes a genuinely absent signer from a present but unreadable or invalid signer. That distinction must remain.

References: `pairing_cli/connection/owner_grant_signer.rs:35-68,105-134`, `pairing_cli/connection/read.rs:847-862,1205-1221`.

### There is already Windows ACL code in the repository

`fintether-runtime/src/lib.rs:333-401` defines protected owner/SYSTEM DACLs and `apply_private_dacl()`.

Use it as an implementation precedent. Do not mistake it for a complete private-storage validator:

- It applies an ACL.
- It does not establish that an existing file is owned by the current user.
- It is not equivalent to validating the existing file and refusing loose permissions.
- Its definition includes SYSTEM, so the proposed meaning of “owner-only” needs to be explicit.

Other relevant gaps:

- `access/mod.rs:635-649` — `secure()` effectively succeeds without checking permissions on Windows.
- `access/mod.rs:787-805` — non-Unix private writes are ordinary `std::fs::write`.
- `fintether-audit/src/chain.rs:159-183` — private permission handling is Unix-only, including newly opened rotation segments.
- `declared_tools/config.rs:148-165` — `secure_owner_read()` performs no Windows ownership check.

One important distinction: `access.toml` and `access.approved` have to be protected together. Checking only one does not preserve the existing approval model.

## 6. Windows `safe_fs` is a separate, real acceptance blocker

The proposal correctly identifies `check_write`, but understates the consequences.

### Approved writes currently cannot reach approval

The actual flow is:

1. `Reader::rooted()` calls `safe_fs::check_write()`.
2. The non-Unix implementation returns an error.
3. `Reader::execute()` converts the failed rooted check into `read_refused`.
4. No approval request is created.

References:

- `fintetherd/src/safe_fs.rs:715-726`
- `fintetherd/src/pairing_cli/connection/read.rs:497-508`
- `fintetherd/src/pairing_cli/connection/read.rs:954-984`

So the current owner-visible result for an otherwise valid Windows write would be **`read_refused`**, not `"approved write preflight unsupported"`.

The latter is an internal I/O error message.

There is already a direct Windows `write_at()` implementation. That does **not** satisfy approved-write preflight: the preflight must inspect without creating directories, creating files, truncating files or otherwise applying the operation.

### Other filesystem differences

| Area | Current Windows behavior |
|---|---|
| Root identity | `RootDir` stores a path rather than the Unix pinned directory handle |
| Path checks | `is_reparse()` only checks `is_symlink()` |
| Existing file checks | Not equivalent to the Unix regular-file and hard-link checks |
| File-size preflight | Uses metadata length without all the Unix target checks |
| Write | Includes parent creation before completing the component checks |
| Delete preflight | Explicitly unsupported on non-Unix |
| Root-prefix checks | `daemon_root_layout::walk_rejects_symlink_prefix()` returns `Ok(())` on non-Unix |
| Portable naming | The generic normalizer is not the complete Windows naming policy described by the workspace design |

References: `safe_fs.rs:7-72,549-695,752-761`, `daemon_root_layout.rs:92-95`.

The delete distinction matters: `preflight_delete` is currently used by the FinShield filesystem path. The signed owner reader advertises `fs_read` and optionally `fs_write`, not a general `fs_delete` operation. I would not make guarded delete preflight a blocker for the first Standard Windows milestone.

**Do not conflate `safe_fs` with the allow-list process runner.** `standard_session` does not route named commands through `Reader::rooted`. The filesystem gap blocks signed owner file-operation parity, not execution of every Standard named command.

## 7. Computer use: drop production PATH lookup

This is the most direct contradiction between the proposal and the code.

`fintether-agent/src/access/computer.rs:146-155` requires the expanded program path to be absolute.

`docs/standard-contract.md:76` says the same thing.

Therefore:

- **Production:** retain the owner-configured absolute executable path.
- **Tests:** locate installed Python using PATH, resolve it to an absolute native path, and put that path in the test fixture.

Those are different operations.

The current test helper at `access/mod.rs:2007-2013` assumes `/usr/bin/python3` or `python3`. Neither assumption is a sufficient Windows fixture implementation.

The existing parser test already acknowledges this distinction by using `C:/Tools/usecomputer.exe` on Windows (`access/mod.rs:2020-2027`).

### Computer use also has two separate runners

`computer.rs:626-649` dispatches to:

- `run_cli()` — a command-line action.
- `run_mcp()` — a one-action MCP server lifecycle.

Both use the Unix-only `spawn_group` implementation today.

The shared Windows primitive must accommodate both:

- Null stdin for CLI actions.
- Piped stdin for MCP.
- Binary stdout and image decoding.
- Bounded MCP messages.
- Explicit MCP shutdown after the action.
- Private screenshot storage and cleanup.

A screenshot CLI test passing does not establish that MCP computer use works.

### Environment handling needs a Windows definition

`access/mod.rs:30-31,917-931` uses a Unix-oriented environment list and case-sensitive Rust string comparisons.

Windows alignment must define the minimal native equivalents, particularly:

- `SystemRoot`
- `PATH` / `Path` casing
- Temporary-directory variables
- Home-directory resolution for `~/`
- Native executable suffix and argument handling

Preserve the cleared-environment policy. Do not make Windows work by inheriting the entire daemon environment.

Finally, access to an interactive desktop is a separate prerequisite. A process successfully launched under a Windows service account or noninteractive CI runner is not evidence that real screen capture and keyboard/mouse actions work.

## 8. What should remain different, and what should the owner see?

I would preserve the existing result vocabulary wherever possible.

| Condition | Result or behavior | Status |
|---|---|---|
| Approved native argv command | Native `exit_code`, streamed output | Existing Standard contract |
| Native program exits nonzero | Preserve nonzero `exit_code` | Existing Standard contract |
| Unlisted command/action | `not_allowed` | Existing |
| Invalid arguments or placeholders | `invalid_args` | Existing |
| Changed or missing approval digest during a call | `access_file_changed` | Existing |
| Invalid/insecure access configuration during a call | `access_file_invalid`, according to existing mapping | Existing |
| Audit unavailable before execution | `audit_unavailable` | Existing |
| Program unavailable or launch/job setup fails | `unavailable` | Existing fallback |
| Timeout | `timed_out`, `timed_out: true`, no exit code | Existing |
| Cancellation with active listener | `cancelled` | Existing |
| Text output exceeds limit | `output_limit` | Existing |
| Screenshot exceeds limit | `image_limit` | Existing |
| Windows `shell = true` | `shell_unsupported` | **Proposed new Standard code** |
| Computer use requested with confinement | `confinement_failed` | Existing |
| Guarded Windows workspace execution | `guarded_platform_unsupported` | Existing platform refusal |
| Invalid enrolled owner grant signature or untrusted signer record | `approval_denied` | Existing signed owner contract |
| Unsupported approved-write preflight today | `read_refused` | Existing behavior, misleading name |
| Unsupported guided command or invalid private storage before connection | Nonzero CLI exit and actionable local diagnostic | No result frame exists yet |

Two important qualifications:

**First, there is not always a wire result.** When `connect` refuses startup, there is no established session in which to return a tool result. Likewise, a lost session may produce `offline` at the gateway, even though the daemon correctly cancels its child.

**Second, the result protocols are different.** Standard's gateway forwards the result frame (`fintether-server/src/owner_web/standard_access.rs:1266-1269`). Signed owner `ReadResult` has a restricted error-code vocabulary in `fintether-protocol/src/owner_read.rs:450-476`.

Do not introduce a new signed owner filesystem error code without updating the protocol validation and its consumers.

For FinShield specifically:

- Preserve `guarded_platform_unsupported` for guarded workspace platform refusal.
- Preserve `windows_guarded_status: "unverified"`.
- Keep guided FinShield selection a startup refusal with no fallback.
- Do not advertise builtin execution as confined.
- Keep computer-use discovery at `confined: false`, `finshield: "unverified"`.

One documentation discrepancy deserves attention: `docs/workspace-execution.md:48` describes connecting with both the FinShield backend and environment policy, while `pairing_cli/connection.rs:173-177` currently rejects that combination before opening the environment service. The code wins. That discrepancy should not become an assumption in Windows acceptance.

## 9. Recommended delivery order and falsification tests

I would replace the proposed five sequential steps with two independent foundations followed by separate acceptance journeys.

| Order | Deliverable | Test that falsifies the milestone |
|---|---|---|
| **1A** | Shared Windows private storage, identity, locking and approval persistence | A loose or foreign-owned record is accepted; a second enrollment overwrites identity; an interrupted publication leaves accepted partial state; concurrent operations both acquire the lock |
| **1B** | Extract the existing Windows Job Object primitive | A suspended child runs before assignment, a failed assignment leaves a process, or descendants survive normal completion, timeout, cancellation or dropped execution |
| **2** | Windows `run` execution through the shared primitive | Arguments change meaning, cwd is wrong, unrelated environment values appear, output is not streamed, an output limit merely truncates, or a nonzero exit becomes a generic launch error |
| **3** | Windows Standard `install`, `approve-access`, profile and `connect` | A native terminal cannot complete installation; the gateway never receives `hello`; an approved call does not execute; an edited unapproved file still executes; reconnection does not publish newly approved tools |
| **4** | Windows computer-use CLI and MCP | An action selects a different program, unsupported arguments execute, screenshots appear as text, oversized images are retained, MCP servers survive the action, or cancellation leaves a child alive |
| **5** | Signed owner pairing, connection and persistent recovery | A real paired device cannot complete its signed session, handle reconnect, enforce enrolled grant signatures, or preserve authenticated removal and recovery semantics |
| **6** | Owner filesystem and account-permission workspace parity | A valid approved write never reaches approval; preflight mutates files; a stale approval executes; the same authorized workspace request cannot complete on a native Windows device |

**1A and 1B can proceed independently.** Step 2 does not depend on pairing being implemented.

This is why I would move argv execution **before** exposing the Windows Standard connection publicly. A successful connection that advertises approved tools but returns `unavailable` for all of them is not a useful alignment milestone.

### CI should accompany every step, not come last

The existing Windows job in `.github/workflows/ci.yml:383-418` already:

- Builds `ftest_sleep.exe` and `ftest_tree.exe`.
- Exports their Windows-native executable paths.
- Runs tests for `fintetherd`, `fintether-agent`, runtime, protocol, audit and testkit.
- Produces a release smoke build.

The missing tests are primarily excluded by Rust `#[cfg(unix)]`, not by a missing agent test command in CI.

I would reuse `ftest_tree` rather than build another process-tree fixture. It already supports writing both parent and child PIDs to a file (`fintether-testkit/src/bin/ftest_tree.rs:14-32`).

The existing declared-tool tests at `process.rs:692-783` are a useful precedent, but I would require stronger evidence for the new runner: demonstrate that the specific child was created, then verify that the specific child terminated. Merely checking that no process with the executable's name appears afterwards is weaker.

For screenshots, retain the Unix `os.fork()` tests and add portable fixtures for:

- PNG/JPEG file output.
- Raw binary stdout.
- Base64 images larger than the text cap.
- Oversized images.
- Invalid action arguments.
- CLI and MCP cancellation.
- One-action MCP lifecycle.
- Paths containing spaces and non-ASCII characters.
- Screenshot cleanup.
- Real interactive-desktop acceptance outside ordinary headless fixture tests.

A separate Windows end-to-end gate should demonstrate an actual gateway-connected device, not just `access::execute_with()` in isolation. The existing Windows job does not run the full server/integration journey.

## 10. What I would drop from the original proposal

- **Drop** production PATH resolution for computer-use programs.
- **Drop** the assumption that implementing private pairing pins unblocks every guided command.
- **Drop** the grouping of `program` and `run` as the same entry type.
- **Drop** the assumption that the declared-tool runner's result and output semantics are interchangeable with Standard's.
- **Drop** CI as a final standalone step.
- **Defer** bootstrap-proof, signed owner recovery and associated IPC if the first release is explicitly scoped to Standard allow-list operation.
- **Keep** the refusal of implicit Windows shell execution.
- **Keep** one shared Job Object implementation.
- **Keep** FinShield unsupported on Windows, without fallback.

## Bottom line

I would define the first Windows release claim narrowly:

> A Windows user can install and approve a Standard device, connect it to the gateway, execute approved native argv commands, and invoke individually approved computer-use actions under the device's OS account. Process trees are owned and stopped by Windows Job Objects. POSIX workspace-shell entries and guarded execution are not supported.

That is a coherent and testable milestone. It does not imply signed owner filesystem parity, guarded execution, or full workspace-environment parity.

The original proposal is a good starting point for that milestone, but **private identity and terminal support, the shared process dependency boundary, and native end-to-end acceptance are the missing prerequisites.**
