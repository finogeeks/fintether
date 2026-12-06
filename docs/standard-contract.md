# FinTether Standard contract

This is the contract for device access in FinTether Standard. Mac and Linux only. A Windows device daemon is not part of this contract.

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
- The agent may drop its own directory row (`POST /v1/device-binds/revoke`). That stops calls. It does not add commands.

## Allow-list file

Path: `<data-dir>/access.toml`, mode `0600`, owned by the user running `fintetherd`. The device re-reads it on every call.

### Device display name

- At install, the owner sets a **display name** (`fintetherd install --name …` or the `Name this device` prompt). It is stored locally in `device_profile.json` and sent to the gateway at enroll and on each `connect`.
- `list_devices` returns it as `display_name`. Agents may show it to the owner; **`call_device_tool` still uses `device_id` only**.
- Names are 1–64 Unicode characters after trimming; control characters are rejected. Duplicate display names for one agent are allowed; use `device_id` to tell devices apart.
- Rename on the device only: `fintetherd rename --name …` with the same `--data-dir` as install. Restart `fintetherd connect` so the next hello publishes the new name (the Standard session has no mid-session name update). There is no gateway or `/owner` rename.

`fintetherd install` offers three choices: workspace, named commands, or both. The file must contain at least one entry and at most 32.

Each `[[allow]]` entry is one tool on that device. There is no built-in tool catalog. A name that is not in the file is refused on the device, including when the gateway forwarded the call.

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

`in` is a starting directory. It is not a confinement wall. A shell or workspace command can still reach anything that user account can reach. FinShield, a separate product, can confine commands. `fintetherd install` prints that warning once when the file contains a workspace entry, and then accepts the owner's choice.

Listed entries run when called, including while the owner is away from the device. Unlisted calls do not run.

### Time limit, output, exit code

- Each run stops at its `timeout`. The result is `error_code: "timed_out"`, `timed_out: true`, and any output captured before the stop.
- A run starts in its own process group. When the run exits, times out, or hits the output limit, the device stops the whole group, including background jobs the command started. A command cannot keep a call open by leaving a background process behind.
- stdout and stderr are sent to the agent while the process is still running (MCP `notifications/message` on the tool-call response stream). The final result repeats the captured output and includes `exit_code` when the process exits. A timeout has no exit code.
- Output is UTF-8 text. A character split across reads is kept whole; bytes that are not valid UTF-8 become `U+FFFD`.
- Each stream is capped at 1 MiB. Past that the run stops with `error_code: "output_limit"`. The cut falls on a character boundary.
- Between the device and the gateway, output travels only in streamed frames of at most 4 KiB of text each; the device's final frame carries the status, not the output. The gateway rebuilds the final result from the frames. Serialized `args` larger than 48,000 bytes are refused with `invalid_args`.

## MCP

The agent calls `{gateway-origin}/mcp` with its bearer token.

`tools/list` advertises two gateway tools:

- `list_devices` — every device registered to this agent, including offline ones. Each item has `device_id`, `display_name`, `status` (`online` or `offline`), `last_seen_unix_ms`, and `tools` (name, description, and input schema from the last time the device connected).
- `call_device_tool` — one device. Arguments: `device_id`, `tool` (an allow-list `name`), `args` (object).

Results:

| Situation | `error_code` |
|---|---|
| This agent has no bind for that device | `unbound` |
| The device has no live session | `offline` |
| The name is not in `access.toml` | `not_allowed` |
| The run reached its time limit | `timed_out` |
| Arguments do not match the entry | `invalid_args` |
| The run produced more than 1 MiB on one stream | `output_limit` |
| `access.toml` on the device is missing or does not parse | `access_file_invalid` |

`call_device_tool` does not fan out. To use several devices, the agent calls each `device_id`.
