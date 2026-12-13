# Standard path: device access control and FinShield confinement

**Status:** Draft for owner review. Sections 4 to 9 describe what is implemented and tested. Section 11 lists decisions that are still open; the first one (per-call approval) needs an owner decision. Section 12 describes computer use, which is implemented on this path and is not run through FinShield.
**Scope:** the path that v0.2.0 ships: `fintetherd install`, `access.toml`, `fintetherd connect`, and the gateway tools `list_devices` and `call_device_tool`. Field-level rules are in the [Standard contract](../standard-contract.md).
**Relation to earlier specs:** the [21 Nov spec](2026-11-21_remote-approval-and-finshield-governance.md) describes the owner path (`fintetherd pair`, grants, per-call approval on the owner page). In that document "Standard" means the owner path. Since v0.2.0 "Standard" means the `access.toml` path described here. The owner path still exists in the code and is not changed by this document.

## 1. Problem

The Standard path had a contract but no design spec, and it left out the safety controls that the earlier specs treat as goals. A review of v0.2.0 on a Linux device found:

- `fintetherd connect --execution-backend finsafe` started normally and then ran every command unconfined. The flag was checked and dropped.
- A workspace entry let the agent append a new entry to `access.toml`. The next call used it, with no restart and no owner action. The same entry could read the device token and the device key.
- A running command could not be stopped. It kept running after the agent disconnected and after the bind was revoked, and a revoked call still returned its output.
- Neither side kept a record of calls.
- A placeholder value such as `--output=<path>` became an option of the named command.
- Commands inherited the whole environment of `fintetherd`.

## 2. Goals and non-goals

Goals:

1. The owner decides on the device what an agent may run. Nothing the agent can do through a listed entry changes that decision.
2. When the owner asks for FinShield, every command runs confined or does not run. There is no silent fallback.
3. A call stops when its agent stops waiting, when its bind is revoked, or at its time limit, together with every process it started.
4. Both sides keep a tamper-evident record of who ran which entry, when, and how it ended.
5. The agent can see whether a device confines its entries.

Non-goals in this document:

- Per-call owner approval. See [section 11](#11-open-decisions).
- Windows devices. The Standard contract covers macOS and Linux.
- Confining the `fintetherd` process itself.

## 3. Actors and trust

- The **device owner** runs `fintetherd` under their own account, writes `access.toml`, and is trusted to configure the device.
- The **agent** holds an OAuth token for the gateway. Everything it sends is untrusted: tool names, placeholder values and workspace command lines.
- The **gateway** authenticates the agent and relays calls. It does not hold the allow-list and cannot add an entry. A gateway that is compromised can call listed entries on bound devices and nothing more.
- **Commands** started by an entry run as the device owner's account. Without FinShield they can reach whatever that account can reach.

## 4. Allow-list and owner approval

`access.toml` is the allow-list. The device reads it again on every call.

The owner approves the file's content, not its path. `fintetherd install` records a SHA-256 digest of the file it wrote in `<data-dir>/access.approved` (mode `0600`). From then on:

- `fintetherd connect` refuses to start when the file does not match the record.
- A call made while the file does not match is refused with `access_file_changed` and starts no process.
- `fintetherd approve-access` shows a summary of every entry (what it runs, where, its time limit, network setting, extra folders and passed-on variables) and asks for a yes at a terminal. It refuses to run without one. It reads the file again after the yes, so an edit made during the prompt is not approved unseen.
- A running `connect` looks for a new approval every 5 seconds while idle and reconnects to publish the new entries.

This holds without FinShield against the edit the review demonstrated: a command that rewrites `access.toml` cannot make the device use the result. It does not hold against a command that can also rewrite `access.approved`; both files sit in the data folder, which only FinShield keeps out of reach. Without FinShield a workspace entry still runs with the owner's full account. The approval record is a tripwire for that case, not a wall. The warning `install` prints for a workspace entry still applies: a command can reach anything the account can reach.

Existing v0.2.0 devices have no approval record. After the upgrade `connect` refuses to start until the owner runs `approve-access` once.

## 5. Confinement with FinShield

`fintetherd connect --execution-backend finsafe` (or `FINTETHER_EXECUTION_BACKEND=finsafe`) runs every entry through `finsafe run` with a wrapper policy generated per entry. The flag and the variable are honoured on this path; they are no longer ignored.

Per entry the policy grants:

| What | Rule |
|---|---|
| Writable | The entry's `in` folders and the folders in `write`. Each must exist, must not be `/`, and must not be inside the device data folder. |
| Readable | The system folders that exist out of `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64` and `/etc`, the program the entry runs, and the folders in `read`. On Linux FinShield also lets a command read the top-level tree that holds its writable folder, apart from its built-in credential list. |
| Never readable | The device data folder (token, key, allow-list, approval record, audit log, generated policies). On macOS, also `/tmp`, `/private/tmp`, `/var/tmp` and `/private/var/tmp`, unless a granted folder is inside that root. |
| Network | Off. `network = true` on the entry turns it on. |
| Resource limits | None beyond the entry's `timeout`. FinShield requires the `resources` section, so the policy sets `max`. |
| Fallback | `allow_fallback: false`. |

Two properties of FinShield shaped the policy. Both were found by running the real binary.

- **A write-deny glob that matches a file inside a writable folder makes the whole folder read-only.** The policy therefore never emits a glob that reaches into a writable folder. The data folder is protected by a literal read denial, which FinShield implements on Linux as an empty overlay: reads fail, and writes land in the overlay and are discarded. When the data folder sits inside a writable folder (for example `in = ["~"]`), the write-deny glob over the data folder is left out for that reason, and the overlay alone protects it.
- **macOS Seatbelt allows writes under `/tmp` and `/var/tmp` from its platform profile**, including the `/private` spellings of those paths. `deny_write_globs` only apply inside a granted folder, so they cannot close this. The policy lists those four roots in `deny_read_paths`. FinShield turns each of those into a read denial and a write denial, and emits them after the granted-folder allows. A root that contains a granted folder is left out, because that denial would also deny the grant. A command whose folder is `/tmp/job` can still write elsewhere in `/tmp`.
- **`finsafe run` exits 0 whatever the command returned.** `fintetherd` runs FinShield with inherited output so stdout and stderr still stream, drops FinShield's own lines from stderr, and takes the command's exit code from FinShield's final status line. If that line is missing, or FinShield reports a launch or policy failure, the call fails with `confinement_failed`. The command's output is never passed on as a success in that case.

**Fail closed.** Three checks keep an unconfined run from happening when the owner asked for FinShield:

1. `connect` exits if the FinShield binary is missing, a symbolic link, not executable, writable by other users, not owned by the user, or older than 0.11.19.
2. Before the device goes online, `connect` runs one test command through the same code path as a real call. The command tries to read `access.toml`, tries to create a file in the data folder, tries to create a file under `/tmp` and `/var/tmp` (and their `/private` spellings), writes a file in its own scratch folder, and exits with code 7. The device starts only if the reads and outside writes failed, the scratch write worked and 7 was reported. The probes change nothing when they do get through: the allow-list is only read, and any planted file is removed.
3. Each call that cannot be confined (for example a folder that no longer exists) returns `confinement_failed` and starts no process.

**Environment.** Every command starts with a cleared environment, with or without FinShield: `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LANGUAGE`, `TZ`, `TERM`, `TMPDIR`, `LC_*`, and the names the entry lists in `env`. FinShield has no pass-through setting, so under FinShield the values travel as `/usr/bin/env NAME=VALUE …` arguments and are visible in the process list of that device for the lifetime of the command. `env` should not name secrets on a shared computer.

**What the agent sees.** Each tool in `list_devices` carries `confined` (`true` or `false`) and, when confined, `network`.

## 6. Placeholder values

A named command's argv is fixed by the owner; the agent fills `{placeholders}`. A value that starts with `-` is refused with `invalid_args` when the placeholder begins an argv element, because the program would read it as an option. `["grep", "--regexp={pattern}"]` still accepts any value, since the value cannot start a new option there.

## 7. Stopping a call

Each command starts in its own process group. The device kills the group when:

- the entry's `timeout` is reached (`timed_out`);
- a stream passes 1 MiB (`output_limit`);
- the gateway sends `cancel` for the call (`cancelled`);
- the device's session to the gateway closes while the call runs.

The gateway sends `cancel` when the agent's request ends before the result (the HTTP connection or event stream closed), when the bind is revoked, and at the gateway's own call cap. On revoke the agent's call is answered with `revoked`, the device session is closed, and output that arrives later is discarded.

Under FinShield the group is FinShield's, and killing it ends the confined processes. `fintetherd` then removes the empty cgroup FinShield leaves behind.

A device runs one call at a time. A dropped or revoked call frees the device as soon as its processes are gone.

## 8. Audit

Both logs are hash-chained JSON lines (`fintether-audit`). Neither stores command lines, placeholder values or output. Arguments appear only as a digest.

| Where | File | Records |
|---|---|---|
| Device | `<data-dir>/standard-audit/events.jsonl` | `standard_start` (confinement, FinShield version, allow-list digest), `standard_call_started` (call id, entry, argument digest, confinement), `standard_call_finished` (duration, exit code, error code, output sizes) |
| Gateway | `<gateway-data-dir>/owner-audit.jsonl` | `standard_call` with `dispatched` and then one of `completed`, an error code, `offline`, `cancelled` or `revoked`; `standard_revoke` |

The gateway refuses a call (`audit_unavailable`) when it cannot write the `dispatched` record. The device refuses a call when it cannot write the start record. `call_id` is the same on both sides.

## 9. Guarded workspace mode

The owner path's guarded workspace mode ([4 Dec spec](2026-12-04_workspace-execution-isolation-modes.md)) generated its policies with the two defects described in section 5, and was tested only against `finsafe_fake`. Against real FinShield a run folder that already held a file was read-only, and a task could read the device key, the token and both audit logs. The generator now lists what to protect entry by entry, because the run folder sits inside the data folder and one rule over the data folder would cover it. Details are in section 11 of that spec.

## 10. Verification

All of the following run in CI on Linux against the pinned FinShield release. They were also run locally against FinShield 0.11.48 and 0.11.90.

| Test | What it shows |
|---|---|
| `fintether-integration/tests/standard_access_e2e.rs` | Real gateway and real `fintetherd`: `install` and `approve-access` on a pseudo-terminal, `connect`, calls through `/mcp`. Builtin and FinShield runs, a control that shows the escape probes succeed without FinShield, refusal to start with a missing or non-confining FinShield, cancel, revoke, both audit chains. |
| `fintetherd` `finsafe::standard` | Policy shape, exit code and stderr handling, self-test, network, timeout and cancel under real FinShield, a data folder inside a workspace. |
| `fintetherd` `guarded_boundary::real_finshield` | Guarded workspace task and preparation steps under real FinShield. |
| `fintether-agent` `access` | Parser, approval record, cleared environment, placeholder rule, process-tree kill. Computer-use entry, image result, refusals, one-shot MCP, and the FinShield refusal. |
| `fintether-server` `standard_access` | Cancel frames, revoke during a call, gateway audit records. Image content is assembled from `image/png` and `image/jpeg` frames and is not stored. |
| `fintetherd` `approve_access`, `standard_session` | Computer-use approval summary. Image frames are not written to the device audit; the record has `action` and `image_bytes`. |

Linux and macOS both run the Standard confinement tests and the guarded real-FinShield tests when `FINTETHER_REQUIRE_REAL_FINSAFE=1`. The Standard-path self-test refuses to start a device if the confined command can read the allow-list, write the data folder, or write under the platform scratch roots.

## 11. Open decisions

1. **Per-call owner approval.** The earlier specs make "the owner approves risky calls from a separate channel" a goal. The Standard path has no such step: a listed entry runs when called, including while the owner is away. Nothing in this change adds one. The options:
   - **Keep it as is.** The allow-list is the approval. Simplest, and what the contract says today. A workspace entry then means standing permission for any command in its folders.
   - **Per-entry confirmation on the device.** An entry could carry `confirm = true`; the device would hold the call until the owner says yes at the device (terminal or desktop prompt). It needs a channel to reach an owner who is not at a terminal, a queue with expiry, and an answer for unattended devices.
   - **Reuse the owner path's approvals.** Route flagged entries through the owner web page that already exists. It brings back a gateway-side owner login, which the Standard path was designed to avoid.

   This is a product decision about how much standing permission an entry should carry. It needs the owner's call before any design work. Computer use (section 12) does not add a confirmation step. A listed action still runs when called.
2. **Device proof of identity.** The device authenticates its session with a bearer token. The owner path proves possession of the device key and verifies signed gateway messages. Bringing that to the Standard session would close token replay from a stolen `pairing.json`.
3. **One call at a time per device.** Kept for now. Parallel calls need a per-call cancel map on the device and a decision on shared folders.
4. **macOS scratch roots.** A granted folder that sits under `/tmp` or `/var/tmp` leaves the rest of that root writable. Closing the rest without also denying the grant needs a Seatbelt rule FinShield's policy fields cannot express.
5. **Isolation between entries.** Two entries with the same folders share them. Under FinShield an entry can also read other folders in the same top-level tree unless FinShield's built-in list denies them.
6. **FinShield side effects.** FinShield hides `.env`, `.env.local` and `.env.production` at the top of each writable folder from the command (the same names in subfolders stay readable). To do that it creates the files that are missing, and it sets each writable folder to mode `1777`. `fintetherd` restores the mode and removes the empty files it did not find before the run. A cleaner fix belongs in FinShield.

## 12. Computer use

A computer-use entry is its own kind in `access.toml`. The owner names one installed program (`program`, an absolute path) and the actions it may perform (`screenshot`, `click`, `type`, `key`). The agent calls `list_devices`, then `call_device_tool` with `{entry}_{action}`. It does not choose the program and it does not pass a shell command. A workspace shell command is not computer use. `tools.toml` is unchanged.

`interface` is `cli` (default) or `mcp`. For a CLI, `[allow.argv]` is the owner-fixed argument template, with placeholders `{output}`, `{x}`, `{y}`, `{button}`, `{text}` and `{key}`. For MCP, the device starts the program with `mcp_args`, sends one newline-delimited `tools/call` (the name in `[allow.mcp_tool]`, or the action name), and then stops the process group. One call is one action. The program does not stay running.

A screenshot is PNG or JPEG: the `{output}` file, raw image stdout, base64 image stdout, or the first MCP image block. It is a separate result from text, capped at 8 MiB (`image_limit`). Text streams stay at 1 MiB. The gateway adds an MCP image content block. Neither audit log stores the image. The device record has `action` and `image_bytes` (the length).

`DISPLAY` and `WAYLAND_DISPLAY` are passed only when the entry lists them in `env`.

FinShield is not used. A test of whether a confined process can capture the screen and send input has not been run, so that result is unverified. When `connect` is started with FinShield, a computer-use call returns `confinement_failed` and starts nothing. It is not run unconfined as a fallback. Without FinShield it runs as the device user's account. `list_devices` marks these tools `confined: false` and `finshield: "unverified"`.

There is no per-call owner confirmation. Open decision 1 is unchanged.
