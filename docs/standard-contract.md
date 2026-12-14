# FinTether Standard contract

This is the contract for device access in FinTether Standard. It covers Mac, Linux, and Windows. On Windows, a workspace shell entry and a `.bat` or `.cmd` program are refused with `shell_unsupported`, and FinShield guarded execution is refused with `guarded_platform_unsupported`. Signed owner pairing, bootstrap, owner filesystem access, and `fintetherd rename` are not part of the Windows device.

The device is the allow-list. The gateway authenticates the agent and relays calls. It does not decide which commands exist on the device, and it cannot add one.

## Agent identity

- An agent is an OAuth 2.1 public client of the gateway (MCP authorization), with PKCE `S256`. The resource is `{gateway-origin}/mcp`. The scope is `fintether.device`.
- **Preferred: Client ID Metadata Documents (CIMD).** If the agent can serve a stable public HTTPS metadata document, it uses that document's URL as `client_id`. The gateway fetches the document at authorize time (or from the short-lived HTTP cache), requires an exact `client_id` string match to the URL, and requires the requested `redirect_uri` to be listed in the document. CIMD proves only that someone can serve that JSON at that URL. The sign-in page and the device prompt show the URL (and its host) and must label the client **unverified, self-asserted metadata, not first-party**. A `client_name` in the document must not look verified. Self-asserted `first_party` / `verified` fields are ignored. The fetch must not mint a token.
- **Fallback: dynamic client registration (DCR).** If the agent cannot present a public HTTPS URL the gateway is allowed to fetch (no public document, or a private / loopback / same-server address), it registers with `POST /oauth/register`. The gateway returns a stable `client_id` that starts with `agent_`. Registration does not mint a token. Sign-in and device prompts must label the client **self-registered**, and must show the `agent_*` id and the registered `redirect_uri`. They must never look verified. A self-registered `client_name` is not a trust signal.
- Clients that support both SHOULD use CIMD. The gateway advertises both `client_id_metadata_document_supported: true` and `registration_endpoint` so a client that cannot do CIMD can still register.
- Knowing a `client_id` is not enough to get a token. A device owner approves every sign-in on a device (see [Sign-in approval](#sign-in-approval)).
- A caller with no valid access token is refused (`401` and a `WWW-Authenticate` challenge pointing at the protected-resource metadata).
- Access tokens last **1 hour**. Refresh tokens rotate. Reuse of a spent refresh token drops that client's tokens.

## Sign-in approval

- `GET /oauth/authorize` for Standard (`resource` = `{gateway-origin}/mcp`) does not require an owner login on the gateway and must not redirect the owner to `/owner`. It does not redirect to the agent right away. It shows a page with the agent's name, its `client_id`, the registration label above, and a one-time **sign-in code** (same format as a binding code). The page reloads every few seconds and stays on the same code for the same request.
- If `client_id` is a CIMD URL, the gateway validates the document before showing that page. Invalid or mismatched metadata is refused locally with an error page (HTTP 400). A transient fetch failure is HTTP 503. The gateway must not redirect to the claimed `redirect_uri` in those cases. Private, loopback, and link-local metadata URLs are refused (they are not CIMD; the agent should use DCR).
- If `client_id` is unknown and is not a valid CIMD URL, refuse locally (HTTP 400). Do not ask the owner to sign in at `/owner` to complete a Standard authorize.
- The code is single-use and lasts **10 minutes**. At most 32 sign-in pages per agent can be open at once; more get `429`.
- **Agent with no devices yet:** the owner types the sign-in code into `fintetherd install`. The device says the agent is signing in, shows the same id / name / label, and asks for a yes. A yes binds that device and approves the sign-in.
- **Agent that already has devices:** `fintetherd install` refuses the code on a new computer (`409`, `agent_has_devices`). The owner runs `fintetherd approve-signin` on a computer already bound to that agent and types the code. The device shows how many devices the agent can reach, the same id / name / label, and asks for a yes: an approved sign-in reaches all of them.
- After a yes, the page redirects to the agent's `redirect_uri` with `code`, `state`, and `iss`. The agent redeems the code at `POST /oauth/token` with its PKCE verifier. After a no, or when the code expires, the redirect carries `error=access_denied`.
- A device bound to a different agent cannot approve the sign-in.

Device endpoints for `approve-signin` (JSON, no bearer token; the device proves itself with its device token):

| Endpoint | Body | Reply |
|---|---|---|
| `POST /v1/agent-signins` | `device_token`, `code` | `claim_id`, `agent` (`client_id`, `client_name`, `client_kind`, `redirect_uris`), `devices` |
| `POST /v1/agent-signins/confirm` | `device_token`, `claim_id` | `approved: true` |
| `POST /v1/agent-signins/cancel` | `device_token`, `claim_id` | `approved: false` |

## Device-binding code

- The authenticated agent mints a code with `POST /v1/device-binding-codes`.
- The code is 16 characters from the Crockford alphabet, shown as `XXXX-XXXX-XXXX-XXXX`.
- It is **single-use** and lasts **10 minutes** (`600` seconds) from mint.
- The device owner types it into `fintetherd install` on that computer (with a chosen **display name**, via the install prompt or `--name`). The device shows the agent's name and `client_id` and asks for a yes before it stores the bind.
- The gateway records `client_id` ↔ `device_id` so it can route. That directory is not the allow-list.
- A second device uses a new code from the same agent. Widening what the agent may run, or binding a different agent, is done on the device again.
- The agent may drop its own directory row (`POST /v1/device-binds/revoke`). That stops calls, including one that is running: the device stops the command, the waiting call is answered with `revoked`, and the device session is closed. It does not add commands.

## Allow-list file

Path: `<data-dir>/access.toml`, mode `0600`, owned by the user running `fintetherd`. The device re-reads it on every call and uses it only while it matches the content the owner approved (see [Owner approval of the file](#owner-approval-of-the-file)).

### Device display name

- At install, the owner sets a **display name** (`fintetherd install --name …` or the `Name this device` prompt). It is stored locally in `device_profile.json` and sent to the gateway at enroll and on each `connect`.
- `list_devices` returns it as `display_name`. Agents may show it to the owner; **`call_device_tool` still uses `device_id` only**.
- Names are 1–64 Unicode characters after trimming; control characters are rejected. Duplicate display names for one agent are allowed; use `device_id` to tell devices apart.
- Rename on the device only: `fintetherd rename --name …` with the same `--data-dir` as install. Restart `fintetherd connect` so the next hello publishes the new name (the Standard session has no mid-session name update). There is no gateway or `/owner` rename.

`fintetherd install` offers three choices: workspace, named commands, or both. On Windows it offers named commands only. The file must contain at least one entry and at most 32.

A named command or a workspace entry is one tool on that device. A computer-use entry is one tool per allowed action. There is no built-in tool catalog. A name that is not in the file is refused on the device, including when the gateway forwarded the call.

### Fields

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | Tool name. `[A-Za-z0-9_-]`, 1–64 characters, unique in the file. |
| `description` | yes | Shown to the agent. 1–512 characters. |
| `run` | named command | Exact argv. 1–32 strings. Use `{arg}` for a value the agent fills in. |
| `shell` | workspace | `true` means a workspace entry. Mutually exclusive with `run`. |
| `in` | workspace: yes. Named command: optional | Starting directory. A string, or for a workspace an array of 1–16 strings. `~/` expands to the device user's home when the file is loaded. |
| `timeout` | no | Duration: `[1-9][0-9]{0,3}[smh]`, at most `24h`. Default **`30m`**. |
| `args` | when `{arg}` appears | Map of placeholder name → description. Every placeholder needs an entry, and every entry must be used. |
| `env` | no | Up to 16 names of environment variables the command receives from the daemon's environment, in addition to the base set (see [Environment](#environment)). |
| `network` | no | Only used when the device confines commands with FinShield. `true` lets the command use the network. Default `false`. |
| `read` | no | Only used when the device confines commands. Up to 16 extra folders the command may read. Absolute or `~/` paths. |
| `write` | no | Only used when the device confines commands. Up to 16 extra folders the command may read and write. Absolute or `~/` paths. |
| `program` | computer use | Absolute path of the installed program, or `~/…` expanded when the file is loaded. Not a shell. Mutually exclusive with `run` and `shell`. |
| `actions` | computer use | One or more of `screenshot`, `click`, `type`, `key`. No duplicates. |
| `interface` | no | `cli` (default) or `mcp`. Only with `program`. |
| `argv` | no | CLI only. Table of action → argument template (1–16 strings). See [Computer use](#computer-use). |
| `mcp_args` | no | MCP only. Fixed arguments after the program, at most 16. Not a shell command. |
| `mcp_tool` | no | MCP only. Map of action → that server's tool name. Default is the action name. |

Named command:

```toml
[[allow]]
name = "build_app"
description = "Build my app"
run = ["make", "build"]
in = "~/code/app"
timeout = "30m"

[[allow]]
name = "search_notes"
description = "Search my notes"
run = ["rg", "{query}"]
in = "~/Notes"
args = { query = "text to search for" }
```

Workspace (the agent supplies the command line; the owner does not list every build tool):

```toml
[[allow]]
name = "app_workspace"
description = "Build, test and edit my app"
shell = true
in = ["~/code/app"]
timeout = "30m"
```

A workspace tool's arguments are fixed:

| Argument | Required | Meaning |
|---|---|---|
| `command` | yes | Command line. The device runs it as `/bin/sh -c`. |
| `cwd` | no | Starting directory. Must be one of the entry's `in` paths. Defaults to the first. |

A placeholder value that starts with `-` is refused with `invalid_args` when the placeholder begins an argv element (`"{query}"`), because the program would read the value as one of its own options. A placeholder inside an element (`"--regexp={pattern}"`) accepts any value.

Without FinShield, `in` is a starting directory. It is not a confinement wall. A shell or workspace command can still reach anything that user account can reach. `fintetherd install` prints that warning once when the file contains a workspace entry, and then accepts the owner's choice. FinShield, a separate product, confines commands when `fintetherd connect` is started with it (see [Confinement](#confinement)).

Listed entries run when called, including while the owner is away from the device. Unlisted calls do not run. There is no per-call owner approval on this path.

### Computer use

A computer-use entry names one installed program and the actions that program may perform. It is separate from a named command and from a workspace. The agent cannot choose the program and cannot pass a shell command. `fintetherd install` does not offer this entry; add it by editing `access.toml`, then run `approve-access`. The owner path's `tools.toml` is not a fallback and has no computer-use kind. The gateway still only relays `list_devices` and `call_device_tool`.

The program's file name must not be a shell (`sh`, `bash`, `zsh`, `dash`, `ksh`, `fish`, `csh`, `tcsh`, `pwsh`, `powershell`, `cmd`, `cmd.exe`). `argv` and `mcp_args` reject those names and the flags `-c`, `--command`, `-lc` and `-ic`.

`DISPLAY` and `WAYLAND_DISPLAY` are not in the base environment. List them in `env` when the program needs the graphical session.

One call runs one action, then the device stops that process group, including anything the program started. A command-line program is expected to exit. When `interface` is `mcp`, the device starts the program with `mcp_args` for that call, writes one JSON-RPC `initialize`, one `notifications/initialized`, and one `tools/call` as newline-delimited JSON on stdin, reads the matching result, and then stops the process. It does not leave the server running.

`list_devices` advertises `{entry}_{action}` (for example `desk_screenshot`). The entry's own `name` is not a tool: calling it returns `not_allowed`. Each advertised tool has `computer: true`, `shell: false`, `confined: false`, `finshield: "unverified"`, `action`, and a fixed `input_schema`. An argument the schema does not list, including `program` or `command`, returns `invalid_args` and starts nothing. A placeholder that is a whole argument cannot start with `-`.

| Action | Arguments |
|---|---|
| `screenshot` | none (`{}`) |
| `click` | `x` and `y`, integers from 0 to 100000; optional `button`: `left`, `right`, or `middle` |
| `type` | `text`, 1–4000 characters, no NUL |
| `key` | `key`, 1–64 characters of `[A-Za-z0-9_+-]` |

For `interface = "cli"`, `[allow.argv]` is the argument list the installed program expects. Placeholders are `{output}`, `{x}`, `{y}`, `{button}`, `{text}` and `{key}`, and only those that belong to that action. Click must include `{x}` and `{y}`; type must include `{text}`; key must include `{key}`. If the template contains `{button}` and the agent omits it, the device sends `left`. If the template has no `{button}`, sending `button` is `invalid_args`. `{output}` is a file the device creates for that call under its temp directory and deletes when the call ends. When `argv` is omitted, the defaults are `screenshot --output {output}`, `click --x {x} --y {y}`, `type --text {text}` and `key --key {key}`. Those defaults are not a match for every program; set `argv` to the flags that program accepts.

For `interface = "mcp"`, `[allow.mcp_tool]` names the server's tool for each action. The device sends `screenshot` with `{}`, `click` with `x`, `y` and `button` (default `left`), `type` with `text`, and `key` with `key`.

A screenshot is an image, not command text. The device accepts PNG or JPEG from the `{output}` file, from raw image bytes on stdout, from a stdout that is entirely the base64 of a PNG or JPEG, or from the first image block in an MCP result. Those bytes are not also returned as text. Other stdout, such as JSON next to a file screenshot, stays text. An image is capped at 8 MiB. Past that the call stops with `error_code: "image_limit"` and the image is discarded. Text streams stay at 1 MiB (`output_limit`).

Image bytes travel in `output` frames whose `stream` is `image/png` or `image/jpeg`. The device's result frame does not carry them. The gateway checks the magic bytes and the 8 MiB cap, then adds an MCP content block `{ "type": "image", "data": "<base64>", "mimeType": "image/png" }` or `image/jpeg` beside the text result. The text result does not contain that base64. The gateway audit does not store the image.

The device audit adds `action` to `standard_call_started`. `standard_call_finished` adds `action` and `image_bytes` (the length, including 0). It does not store the screenshot.

Computer use is not run through FinShield. Whether a confined process can capture the screen and send input has not been shown. When `connect` is started with FinShield, a computer-use call returns `confinement_failed` and starts nothing. Without FinShield it runs as the device user's account, like any other unconfined entry. This does not add per-call owner confirmation.

```toml
[[allow]]
name = "desk"
description = "This screen"
program = "/usr/local/bin/usecomputer"
actions = ["screenshot", "click", "type", "key"]
env = ["DISPLAY"]
timeout = "30s"

[allow.argv]
screenshot = ["screenshot", "{output}", "--json"]
click = ["click", "-x", "{x}", "-y", "{y}"]
type = ["type", "{text}"]
key = ["press", "{key}"]
```

```toml
[[allow]]
name = "hands"
description = "This screen, one MCP call at a time"
program = "/usr/local/bin/open-computer-use"
actions = ["screenshot"]
interface = "mcp"
mcp_args = ["mcp"]

[allow.mcp_tool]
screenshot = "capture_display"
```

`mcp_tool` must be a tool that server actually publishes. `capture_display` is a macOS tool of one particular server, not a FinTether name. On Linux, that server's whole-desktop capture is the CLI command `screenshot`, which is an `interface = "cli"` entry. How to install that program, or usecomputer, and call it from an agent: [Remote computer use](computer-use.md).

### Owner approval of the file

- `fintetherd install` records a SHA-256 digest of the file it wrote in `<data-dir>/access.approved` (mode `0600`).
- A call made while `access.toml` does not match that record is refused with `access_file_changed`. No process starts. `fintetherd connect` refuses to start in the same state.
- `fintetherd approve-access --data-dir …` prints what every entry allows and asks for a yes. It needs a terminal. A running `connect` picks the approval up within a few seconds and reconnects so `list_devices` shows the new entries.
- A device set up before this rule has no record. Run `approve-access` once after upgrading.
- Without FinShield, a workspace command runs with the owner's account and could rewrite both files. The record stops an edit to `access.toml` alone from taking effect; it is not a substitute for confinement.

### Environment

A command does not inherit the environment of `fintetherd`. It receives `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LANGUAGE`, `TZ`, `TERM`, `TMPDIR`, every `LC_*` variable, and the names in the entry's `env`, each only if set for the daemon. A name in `env` is 1–64 characters of `[A-Za-z0-9_]` and does not start with a digit.

When FinShield confines the command, the values are passed as arguments of `/usr/bin/env` and are visible in the device's process list while the command runs.

### Confinement

`fintetherd connect --execution-backend finsafe --finsafe-bin <path>` (or `FINTETHER_EXECUTION_BACKEND=finsafe` and `FINSAFE_BIN`) runs every entry through FinShield. Without the flag, commands run unconfined and `connect` says so.

Under FinShield a command:

- may write only in the entry's `in` folders and its `write` folders;
- may read system folders, the entry's `read` folders and, on Linux, the rest of the top-level tree that holds its writable folders, except what FinShield's built-in credential list hides;
- cannot read or change the device data folder (`access.toml`, `access.approved`, the device token and key, the audit log);
- has no network unless the entry sets `network = true`.

Rules for the folders: each must exist, none may be `/`, and none may be inside the device data folder. FinShield also hides `.env`, `.env.local` and `.env.production` at the top of each writable folder from the command; the same names in subfolders stay readable.

The device fails closed:

- `connect` exits when FinShield is missing or unusable.
- Before going online, `connect` runs one test command through FinShield and exits unless the command was kept out of the data folder, could write in its own folder, and had its exit code reported.
- A call that cannot be confined returns `confinement_failed`. It is never run unconfined instead.
- A computer-use entry is not confined. When this flag is set, those calls return `confinement_failed` and start nothing. See [Computer use](#computer-use).

Each tool in `list_devices` says whether it is confined (see [MCP](#mcp)). Setup and limits: [FinShield and fintetherd](finshield.md).

### Time limit, output, exit code

- Each run stops at its `timeout`. The result is `error_code: "timed_out"`, `timed_out: true`, and any output captured before the stop.
- A run starts in its own process group. When the run exits, times out, hits the output limit or is cancelled, the device stops the whole group, including background jobs the command started. A command cannot keep a call open by leaving a background process behind.
- A call is cancelled when the agent stops waiting for it (its HTTP request or event stream to the gateway ends), when the bind is revoked, or when the device loses its session to the gateway. The gateway tells the device, and the device stops the command. A cancelled call that still has a listener ends with `error_code: "cancelled"`.
- A device runs one call at a time. Other calls for that device wait their turn.
- stdout and stderr are sent to the agent while the process is still running (MCP `notifications/message` on the tool-call response stream). The final result repeats the captured output and includes `exit_code` when the process exits. A timeout has no exit code.
- Output is UTF-8 text. A character split across reads is kept whole; bytes that are not valid UTF-8 become `U+FFFD`.
- Each text stream is capped at 1 MiB. Past that the run stops with `error_code: "output_limit"`. The cut falls on a character boundary.
- A computer-use image is capped at 8 MiB, separately from the text streams. Past that the call stops with `error_code: "image_limit"`. See [Computer use](#computer-use).
- Between the device and the gateway, output travels only in streamed frames of at most 4 KiB of text each; the device's final frame carries the status, not the output. The gateway rebuilds the final result from the frames. Serialized `args` larger than 48,000 bytes are refused with `invalid_args`.

## MCP

The agent calls `{gateway-origin}/mcp` with its bearer token.

`tools/list` advertises two gateway tools:

- `list_devices` — every device registered to this agent, including offline ones. Each item has `device_id`, `display_name`, `status` (`online` or `offline`), `last_seen_unix_ms`, and `tools` from the last time the device connected. Each tool has `name`, `description`, `input_schema`, `shell`, and `confined`: `true` when the device runs it through FinShield. A confined tool also has `network` (`true` or `false`). A computer-use tool also has `computer: true`, `action`, and `finshield: "unverified"`, and its `confined` is always `false`.
- `call_device_tool` — one device. Arguments: `device_id`, `tool` (an allow-list `name`, or `{entry}_{action}` for computer use), `args` (object).

Results:

| Situation | `error_code` |
|---|---|
| This agent has no bind for that device | `unbound` |
| The device has no live session, or its session ended before a result arrived | `offline` |
| The name is not in `access.toml` | `not_allowed` |
| The run reached its time limit | `timed_out` |
| Arguments do not match the entry | `invalid_args` |
| The run produced more than 1 MiB on one text stream | `output_limit` |
| A computer-use image is larger than 8 MiB | `image_limit` |
| `access.toml` on the device is missing or does not parse | `access_file_invalid` |
| `access.toml` changed since the owner approved it | `access_file_changed` |
| FinShield could not confine the command, or did not report its result | `confinement_failed` |
| The call was stopped before it finished | `cancelled` |
| The bind was revoked while the call ran | `revoked` |
| The gateway or the device could not write its audit record | `audit_unavailable` |
| The device could not start the program | `unavailable` |
| A Windows workspace entry, or a `.bat` or `.cmd` program, was called | `shell_unsupported` |

`call_device_tool` does not fan out. To use several devices, the agent calls each `device_id`.

## Audit

Both sides keep a hash-chained JSON-lines log. Neither log holds command lines, placeholder values or output; arguments appear as a digest. `call_id` is the same on both sides.

| Where | File | Records |
|---|---|---|
| Device | `<data-dir>/standard-audit/events.jsonl` | `standard_start` (confinement, FinShield version, digest of the allow-list), `standard_call_started` (`call_id`, `tool`, `args_digest`, `confinement`; computer use also has `action`), `standard_call_finished` (`duration_ms`, `exit_code`, `timed_out`, `error_code`, output sizes; computer use also has `action` and `image_bytes`, the image length only) |
| Gateway | `owner-audit.jsonl` in the gateway data folder | `standard_call` with `result` `dispatched`, then one of `completed`, an error code, `offline`, `cancelled` or `revoked`; `standard_revoke` |

A call is refused with `audit_unavailable` when the gateway cannot write the `dispatched` record or the device cannot write the start record.
