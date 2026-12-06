**English** · [简体中文](connect-an-agent.zh-Hans.md)

# Connect an agent

Any AI agent that can use a **remote MCP server over HTTPS with OAuth** can work through FinTether. The agent can run in the cloud or on any computer; it only needs to reach your gateway's address.

You always do three things:

1. **Register** the agent with your gateway once (a script, about one minute).
2. **Configure** the agent with your gateway's MCP address: `https://<your-gateway>/mcp`.
3. **Sign in** from the agent: you approve it in your browser and type which tools it may use.

Using dsh, Codex, Hermes, OpenCode or pi? [coding-agents.md](coding-agents.md) has tested configs and the flags each one needs.

Why the extra registration step? Your gateway only talks to agents you have introduced it to. FinTether does not let unknown programs register themselves.

## Step 1: register the agent

You need a copy of this repository (for the script), `curl`, `python3` and `jq`. Run it from any computer that can reach the gateway:

```sh
bash scripts/register-oauth-client.sh \
  https://gw.example.com:8788 \
  '<callback address for your agent>' \
  '<a client ID, written as an https URL>' \
  '<a display name>'
```

It asks for your owner password once (not shown, not stored by the script), registers the agent, and prints `client_id` and `redirect_uri`. That password is the one you chose at setup, described below. The client ID is just a unique name in URL form; it does not need to be a real website. The callback address must be the one your agent really uses; the sections below give it for each agent.

For a private or test CA, first `export FINTETHER_TLS_CA_FILE=/path/to/ca.pem`.

## The owner password

You create this password. On the one-time page `http://127.0.0.1:8790/setup`, choose at least 15 characters and confirm. Use an SSH tunnel if the gateway is on another machine. FinTether does not invent a password, email it, or show it again. After you submit, that page closes (HTTP 410).

Use that same password when this script asks, and when the browser asks at `https://<your-gateway>/owner`. Cursor's MCP sign-in opens that page if you are not already signed in.

The normal setup page does not save a password file. A password file exists only if you used the optional terminal steps in [standard-quickstart.md](standard-quickstart.md). Those steps write `$FT/owner-password.txt` (mode 0600). Read that file. Do not paste it into chat.

Sign in at `https://<your-gateway>/owner` before you start the agent's sign-in. The consent page needs that browser session. If the authorization page says **Request refused**, sign in at `/owner`, then start the agent's sign-in again.

On the signed-in owner page, **Verify password again** asks for this same password. It is not a second account and it does not change the password. It refreshes about 15 minutes of freshness. Pairing codes and later approvals need that freshness.

Lost the password? `--owner-reset` sets a new one and revokes every agent grant. It does not look the old password up. See [gateway-setup.md](gateway-setup.md).

Do these in order: choose the owner password at setup, sign in at `/owner`, pair the device, register the agent, start MCP sign-in, then approve one device and the tools you type, such as `fs_read`.

## What the agent can call

Your gateway offers these MCP tools:

| Tool | Use |
|---|---|
| `list_devices` | See which devices this agent may use, and whether they are online |
| `call_device_tool` | Run a tool on a device: `{"device_id": …, "tool": "fs_read", "args": {"path": "hello.txt"}, "intent": "read"}` — paths are relative to the device read or write root; `list_devices` `workspace_roots` metadata uses gateway-derived `read_root_id` / `read_root_label` (not absolute host paths in those fields) |
| `get_task`, `cancel_task` | Follow up on a call that is waiting for your approval |
| Workspace and environment tools | Managed workspaces on a device (advanced; see [workspace-execution.md](workspace-execution.md)) |

Device tools are `fs_read` (intent `read`), `fs_write` (intent `write`), and any [declared commands](fintetherd.md#4-choose-what-the-device-shares) you added. Declared commands are not listed one by one, so tell your agent their names and arguments, for example in its instructions.

A good first prompt: *"Using the fintether MCP tools, list my devices, then read hello.txt on my device."*

Do that read only after the device, the shared directory, and the tool name `fs_read` are visible. The order, the v0.1.2 pins, and the manual Cursor check are in [first-task.md](first-task.md). Type `fs_read` on the consent page. Do not grant every tool to finish the first read.

## Cursor (desktop and Cursor CLI)

Tested with the Cursor CLI on Linux (Cursor CLI 2026.11.22). The desktop app reads the same `mcp.json`; its sign-in button has not been tested yet.

1. Register, with Cursor's fixed callback address:

   ```sh
   bash scripts/register-oauth-client.sh https://gw.example.com:8788 \
     'http://localhost:8787/callback' 'https://cursor.local/client.json' 'Cursor'
   ```

2. Add to `~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project):

   ```json
   {
     "mcpServers": {
       "fintether": {
         "url": "https://gw.example.com:8788/mcp",
         "auth": {
           "CLIENT_ID": "https://cursor.local/client.json",
           "scopes": ["fintether.device"]
         }
       }
     }
   }
   ```

3. Sign in: in the CLI run `agent mcp login fintether`; in the desktop app, use the sign-in control for the server in MCP settings. If the browser asks for a password, enter the owner password from setup (see [The owner password](#the-owner-password)). You should already be signed in at `https://<your-gateway>/owner`. Open the page it shows, pick one device, type the tools (for example `fs_read`), and approve. The browser should leave the consent page for `http://localhost:8787/callback` so Cursor can finish sign-in. If the page says **Request refused**, sign in at `/owner` and start this sign-in again. If the page stays on **Authorize this client?** after Approve, the gateway accepted the decision but the browser blocked the callback; use a gateway build that allows that registered redirect. Do not turn off certificate checks.
4. Check: `agent mcp list` shows `fintether: ready`.

Notes:

- Cursor listens on local port **8787** for the sign-in callback. If sign-in hangs, something else is using that port.
- Private or test CA: start Cursor with `NODE_EXTRA_CA_CERTS=/path/to/ca.pem`. Do not turn off certificate checks.

## Cursor Cloud Agents

Cloud Agents run on Cursor's servers, so your gateway must be reachable from the internet with a public certificate, and Cursor's cloud will hold the agent's token.

1. Register a **separate** client for Cloud Agents (never add this callback to your desktop client):

   ```sh
   bash scripts/register-oauth-client.sh https://gw.example.com:8788 \
     'https://www.cursor.com/agents/mcp/oauth/callback' \
     'https://cursor-cloud.local/client.json' 'Cursor Cloud Agents'
   ```

2. Use the same `mcp.json` shape as above with `"CLIENT_ID": "https://cursor-cloud.local/client.json"`, and sign in from Cursor's web/Cloud Agents MCP settings.
3. Grant the fewest tools needed, and revoke the grant on `/owner/grants` when you are done. Signing out of the desktop app does not sign out Cloud Agents.

*Status: this configuration follows Cursor's documented callback for Cloud Agents and has not yet been tested end to end against a FinTether gateway.*

## Codex CLI

Tested sign-in with Codex CLI 0.172.0 on Linux.

1. Register, with Codex's loopback callback:

   ```sh
   bash scripts/register-oauth-client.sh https://gw.example.com:8788 \
     'http://127.0.0.1/callback' 'https://codex.local/client.json' 'Codex'
   ```

2. Add to `~/.codex/config.toml`:

   ```toml
   [mcp_servers.fintether]
   url = "https://gw.example.com:8788/mcp"
   scopes = ["fintether.device"]

   [mcp_servers.fintether.oauth]
   client_id = "https://codex.local/client.json"
   callback_url = "http://127.0.0.1/callback"
   ```

   Set `client_id` explicitly. Without it, Codex tries to identify itself with a ChatGPT-hosted client document, and the gateway currently refuses that sign-in (HTTP 400).

3. Sign in: `codex mcp login fintether`. Open the printed link, pick the device, type the tools, approve. You should see `Successfully logged in`.
4. Check: `codex mcp list` shows `fintether … enabled  OAuth`.

Private or test CA: run Codex with `SSL_CERT_FILE` pointing to a file that contains your system's CA bundle plus your CA.

*Status: sign-in and token exchange are tested with 0.172.0. Tool calls (`list_devices`, `fs_read`) were tested end to end with Codex CLI 0.174.0 using a static bearer token; that run needed the settings in [coding-agents.md](coding-agents.md#codex-cli).*

## Any other MCP client

Your agent must support:

- **Remote MCP over HTTPS ("Streamable HTTP"), POST only.** The gateway answers each JSON-RPC request with one JSON response. It does not offer a server-sent event stream (`GET /mcp` returns 503) and does not accept batches.
- **MCP protocol versions** `2025-06-18`, `2025-03-26` or `2024-11-05`.
- **OAuth 2.1 authorization code with PKCE (S256)** as a public client, with a **pre-registered client ID** (FinTether has no dynamic client registration). It must send `resource=https://<your-gateway>/mcp` and `scope=fintether.device`.
- A callback that is either `https://…` (matched exactly) or a loopback address `http://127.0.0.1:<any port>/…`, `http://[::1]:…` or `http://localhost:…`. Custom schemes such as `myapp://` are not accepted.

Discovery documents are at `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`.

**Clients that cannot do OAuth** can send a token you obtained another way: `Authorization: Bearer <access_token>`. Access tokens expire after 1 hour, so this is for testing only.

**Scripted test with curl:** [standard-quickstart.md § 10](standard-quickstart.md) shows every request (register, authorize, token, `initialize`, `list_devices`, `fs_read`, approved `fs_write`). `scripts/standard-quickstart-helpers.sh` wraps them.

*Claude Desktop, Claude Code and other clients have not been tested yet. If your client works (or does not), please open an issue.*

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Sign-in page is refused | Not signed in as owner, or the session expired | Sign in at `/owner`, then start the agent's sign-in again |
| Redirect / callback rejected | Callback not registered, or a custom scheme | Register the exact callback; use https or loopback |
| Codex sign-in returns HTTP 400 | No explicit `client_id` in `config.toml` | Add the `[mcp_servers.fintether.oauth]` block above |
| `grant_denied` | The agent called a tool you did not grant | Sign in again and add the tool, or keep it denied |
| `unsupported_protocol_version` | Client uses an unsupported MCP version, or sends an unsupported `MCP-Protocol-Version` header (Hermes sends `2025-11-25`) | Update the client, or set the header to `2025-06-18` ([Hermes](coding-agents.md#hermes-agent)) |
| `device_offline` | `fintetherd connect` is not running | Start it on the device |
| Agent asks to sign in again after a week | Refresh tokens end after 7 days | Sign in again |
