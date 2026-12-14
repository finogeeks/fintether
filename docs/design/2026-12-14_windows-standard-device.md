# Windows device on the Standard path

**Status:** Stages 1–4 are implemented. `fintetherd install`, `approve-access`, and `connect` run on Windows for an `access.toml` device. Signed owner pairing stays unavailable.
**Scope:** `fintetherd` on Windows for the `access.toml` path described in [Standard path: device access control](2026-12-13_standard-path-device-access.md). The signed owner path (`fintetherd pair`, `safe_fs`, bootstrap IPC) is out of scope.

## 1. Target

The first Windows release makes one claim:

> A Windows user can install and approve a Standard device, connect it, run approved `run` commands, and call approved computer-use actions as the device's own account. A job object owns every process a call starts and stops them all. Workspace entries and FinShield are not supported on Windows; they return `shell_unsupported` and `guarded_platform_unsupported`.

Anything outside that sentence keeps the behaviour it has today. Where Windows cannot do what Mac and Linux do, the call gets a distinct result code. It does not get a weaker version of the call.

## 2. Differences from Mac and Linux

| Area | Mac and Linux | Windows |
| --- | --- | --- |
| Process tree | Process group, `SIGKILL` to the group | Job object with `KILL_ON_JOB_CLOSE`; the child starts suspended and is assigned before it runs |
| `run` entry | argv, no shell | argv, no shell. A `.bat` or `.cmd` program is refused with `shell_unsupported`, because Windows starts it through `cmd.exe` |
| Workspace entry (`shell = true`) | `/bin/sh -c` | Refused with `shell_unsupported`. Nothing starts |
| Placeholder value as an option | A value that starts with `-` is refused | A value that starts with `-` or `/` is refused |
| Base environment | `PATH`, `HOME`, `USER`, ... | `PATH`, `PATHEXT`, `SystemRoot`, `USERPROFILE`, `TEMP`, ... Names match without regard to case |
| `~/` in paths | `HOME` | `HOME`, then `USERPROFILE` |
| FinShield | Confines entries | Refused (`guarded_platform_unsupported`) |

## 3. Stages

Stages 1–4 are in place together: the runner is reachable only after private storage, install, and connect exist. Stage 5 stays out of this release.

1. **Command runner.** Done. The job object lives in `fintether-agent` (`win_job`). `run` entries execute on Windows through it, with the same output streaming, 1 MiB output limit, time limit and cancel as on Unix. A name that Windows would start through `cmd.exe`, including trailing dots or spaces (`job.bat.`), is refused before a process starts. Dropping the call kills the job. Tests in `access::tests::windows_runner` run in the Windows CI job against the testkit binaries.
2. **Private storage.** Done. New files are created with an owner-and-SYSTEM DACL. An existing file or directory whose DACL grants anyone else, or whose owner is not the current user, is refused and left unchanged. That covers the data directory, `.pairing.lock`, `device.key`, `pairing.json`, `access.toml`, `access.approved`, `device_profile.json`, `standard-audit/` and its segments, staged temp files, and the computer-use screenshot directory. `secure()` performs this check, so connect does not start on a loose allow-list.
3. **Install, approve-access and connect.** Done. The console hides input, polls so cancel works mid-line, and restores the console mode. Install offers named commands only. If `pairing.json` exists but the allow-list or the device profile does not, install finishes those local files and does not enroll again. If both exist, install says the device is already paired. Connect advertises no workspace entries. If nothing usable remains, connect refuses. `connect --execution-backend finsafe` refuses with `guarded_platform_unsupported` before FinShield preflight. `pair`, bootstrap, diagnose, and signed owner connect stay unavailable.
4. **Computer use.** Done. CLI and MCP actions run through the same job object. The child starts suspended, without `CREATE_NO_WINDOW`, and is assigned before it runs. The `program` path stays absolute. A `.bat` or `.cmd` program is `shell_unsupported`. Cancelling the call, or dropping it, stops the process tree.
5. **Owner path.** Signed pairing, bootstrap IPC and `safe_fs` parity. Not part of this milestone.
