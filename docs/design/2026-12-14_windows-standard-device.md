# Windows device on the Standard path

**Status:** In progress. Stages 1 and 2 are implemented. The Standard contract still covers macOS and Linux only, and `fintetherd install` and `connect` still refuse to start on Windows.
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

Each stage is one pull request. A stage does not make Windows reachable before the stages it depends on are done.

1. **Command runner.** Done. The job object moved from `fintetherd` into `fintether-agent` (`win_job`), and both the declared-tools runner and the `access.toml` runner use it. `run` entries execute on Windows through it, with the same output streaming, 1 MiB output limit, time limit and cancel as on Unix. Computer-use entries return `unavailable` until stage 4. Tests in `access::tests::windows_runner` run in the Windows CI job against the testkit binaries.
2. **Private storage.** Done for the files the Standard path reads. `access.toml`, `access.approved`, `pairing.json` and the audit chain (`events.jsonl` and a rotated segment) are written with a protected owner-and-SYSTEM DACL. A file whose DACL grants anyone else, including Administrators, is refused the way a group- or world-readable file is refused on Unix. `secure()` performs that check. The device key file (`device.key`) is still created by the Unix-only pairing code, so its Windows DACL arrives with install and connect.
3. **Install, approve-access and connect.** The console flow and `standard_connect` build on Windows. `connect --execution-backend finsafe` refuses with `guarded_platform_unsupported`.
4. **Computer use.** CLI and MCP runners through the same job object. The `program` path stays absolute; there is no `PATH` lookup.
5. **Owner path.** Signed pairing, bootstrap IPC and `safe_fs` parity. Not part of this milestone.
