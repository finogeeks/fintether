# FinTether Standard contract

This is the contract for device access in FinTether Standard. Mac and Linux only. A Windows device daemon is not part of this contract.

The device is the allow-list. The gateway authenticates the agent and relays calls. It does not decide which commands exist on the device, and it cannot add one.

## Agent identity

- An agent is an OAuth 2.1 public client of the gateway (MCP authorization).
- The agent registers with `POST /oauth/register` (dynamic client registration). The gateway returns a stable `client_id` that starts with `agent_`.
- The agent then uses the authorization-code grant with PKCE `S256`. The resource is `{gateway-origin}/mcp`. The scope is `fintether.device`.
- Registration does not ask the device owner to visit the gateway to name tools. A caller with no valid access token is refused (`401` and a `WWW-Authenticate` challenge pointing at the protected-resource metadata).
- Access tokens last **1 hour**. Refresh tokens rotate. Reuse of a spent refresh token drops that client's tokens.

## Device-binding code

- The authenticated agent mints a code with `POST /v1/device-binding-codes`.
- The code is 16 characters from the Crockford alphabet, shown as `XXXX-XXXX-XXXX-XXXX`.
- It is **single-use** and lasts **10 minutes** (`600` seconds) from mint.
- The device owner types it into `fintetherd install` on that computer. The device shows the agent `client_id` and asks for a yes before it stores the bind.
- The gateway records `client_id` ↔ `device_id` so it can route. That directory is not the allow-list.
- A second device uses a new code from the same agent. Widening what the agent may run, or binding a different agent, is done on the device again.
- The agent may drop its own directory row (`POST /v1/device-binds/revoke`). That stops calls. It does not add commands.

## Allow-list file

Path: `<data-dir>/access.toml`, mode `0600`, owned by the user running `fintetherd`. The device re-reads it on every call.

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
- stdout and stderr are sent to the agent while the process is still running (MCP `notifications/message` on the tool-call response stream). The final result repeats the captured output and includes `exit_code` when the process exits. A timeout has no exit code.
- Each stream is capped at 1 MiB. Past that the run stops with `error_code: "output_limit"`.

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

`call_device_tool` does not fan out. To use several devices, the agent calls each `device_id`.
