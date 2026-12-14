# User-facing changelog

Short notes for operators and first-time installers. Engineering release automation is in [releasing.md](releasing.md).

## Unreleased

- **Owner-signed writes.** On the owner approval page, Approve signs `{request_id, args_digest, device_id, expires_at, nonce}` in the browser. Run `fintetherd enroll-owner-grant-key` on the device and type `enroll`. After that, the device refuses the write if the signature is missing, wrong, or expired. A password does not replace the signature. Until a key is enrolled, the device still accepts the gateway's decision.
- **Signed grants expire.** A grant created on the owner grants page carries the same signature and an expiry of at most 24 hours. Unsigned grants (including OAuth consent) do not expire. An expired signed grant is no longer live.
- **Device posture.** `fintetherd device-posture` and `GET /v1/device-posture` report the file-backed key and that tool payloads are plaintext. `fintetherd hardware-device-key` and `GET /v1/hardware-device-key` report that no hardware module is enrolled.
- **Tool arguments stay plaintext.** The gateway can read tool arguments and results. Encrypted payloads are specified and are not accepted on a live tool call.

## v0.4.0 (2026-12-14)

Remote computer use on the Standard path. An existing device keeps working. Computer use stays off until you add an entry to `access.toml` and run `fintetherd approve-access`.

- **The README leads with remote computer use.** Screenshot, click, type, and key are the first thing an agent can be allowed to do, next to workspaces and named commands. Setup steps stay in [Remote computer use](computer-use.md).
- **Computer use on the Standard path.** An `access.toml` entry can name one installed program and the actions it may perform (`screenshot`, `click`, `type`, `key`). The agent calls `{entry}_{action}` through `list_devices` and `call_device_tool`. It cannot choose the program or pass a shell command. One call runs one action and then stops the program, including a local MCP server started for that call. A screenshot comes back as an image (PNG or JPEG, 8 MiB cap, `image_limit`), not as command text. The device audit records the action and the image length, not the screenshot. `install` does not write this entry; edit `access.toml` and run `approve-access`. `tools.toml` is unchanged. Computer use is not run through FinShield: with `--execution-backend finsafe` those calls return `confinement_failed` and start nothing, because screen capture and input under confinement are unverified. There is still no per-call owner confirmation. → [Remote computer use](computer-use.md) · [Standard contract](standard-contract.md#computer-use)

## v0.3.0 (2026-12-13)

Device access control on the Standard path (`access.toml`). Design: [Standard path: device access control and FinShield confinement](design/2026-12-13_standard-path-device-access.md).

**Action needed when you upgrade a device from v0.2.0:** run `fintetherd approve-access --data-dir <folder>` once. Until you do, `fintetherd connect` refuses to start ([updating](updating.md#update-fintetherd-on-a-device)).

- **FinShield now confines `access.toml` entries.** `fintetherd connect --execution-backend finsafe --finsafe-bin <path>` runs every entry through FinShield: writes only in the entry's folders, no access to the device data folder, no network unless the entry sets `network = true`. Before, the option was accepted on this path and then ignored. The device refuses to start if FinShield cannot confine a test command. On macOS, Seatbelt's own profile allows writes under `/tmp` and `/var/tmp`; the generated policy denies those roots unless a granted folder is inside one of them. → [FinShield and fintetherd](finshield.md)
- **An edited `access.toml` needs your approval.** The device records what you approved at install. A changed file is refused (`access_file_changed`) until you run `fintetherd approve-access` at a terminal. Before, an edit took effect on the next call, including an edit made by a command the agent ran.
- **Calls can be stopped.** A command stops when the agent stops waiting for it and when its bind is revoked, together with everything it started. Before, it ran to its time limit.
- **Calls are recorded.** The device (`<data-dir>/standard-audit/events.jsonl`) and the gateway (`owner-audit.jsonl`) each keep a hash-chained log of calls. Command lines, argument values and output are not recorded.
- **Commands start with a cleared environment.** They get a short base set plus the names an entry lists in `env`, not the environment of `fintetherd`.
- **Placeholder values cannot become options.** A value that starts with `-` is refused when the placeholder is a whole argument.
- **New `access.toml` fields:** `network`, `read`, `write`, `env`. New result codes: `access_file_changed`, `confinement_failed`, `cancelled`, `revoked`, `audit_unavailable`. `list_devices` tools carry `confined` and `network`. → [Standard contract](standard-contract.md)
- **Guarded workspace mode** (owner path) holds its boundary against real FinShield on Linux and macOS: a non-empty run folder is writable, a task can read the managed runtimes and frozen snapshots, and it cannot read the device key, token or audit logs. → [workspace execution](workspace-execution.md)

Not included: per-call owner approval on the Standard path. A listed entry still runs when called. This is an open decision in the design document.

## v0.2.0 (2026-12-07)

Published Standard release: [GitHub release v0.2.0](https://github.com/finogeeks/fintether/releases/tag/v0.2.0).

Highlights for setup:

- **`install-gateway.sh`** is shipped as a [release asset](https://github.com/finogeeks/fintether/releases/tag/v0.2.0) (not only via `raw.githubusercontent.com`). Download `SHA256SUMS` from the same page and verify before running.
- **Gateway setup host** stays **`http://127.0.0.1:8790`**. In Docker, publish **`127.0.0.1:8790:8790`**; host port 8790 cannot be remapped the way HTTPS 8788 can.
- **Hermes** should use **`auth: oauth`** with default CIMD/DCR; you do not need `cimd: false` on v0.2.0. Finish `fintetherd install` within about a minute while the sign-in page is open.
- **Device installs:** macOS arm64 and Linux x64. A Windows `fintetherd` zip is on the release for convenience; Windows is not part of Standard support.

Changes since v0.1.2 that matter to installers but were easy to miss in the published GitHub release notes:

- [#97](https://github.com/finogeeks/fintether/pull/97) — raised the CIMD redirect-URI cap (Hermes default CIMD works without disabling CIMD).
- [#98](https://github.com/finogeeks/fintether/pull/98) — leftover owner consent handling for some CIMD authorize paths.
- [#99](https://github.com/finogeeks/fintether/pull/99) — `install-gateway.sh` added to release assets.