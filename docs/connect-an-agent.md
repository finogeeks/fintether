**English** · [简体中文](connect-an-agent.zh-Hans.md)

# Connect an agent

Any AI agent that can use a **remote MCP server over HTTPS with OAuth 2.1** can work through FinTether. The agent can run in the cloud or on any computer; it only needs to reach your gateway's address.

You do three things:

1. **Give the agent a client ID.** Preferably a public HTTPS metadata URL. Otherwise, register once with your gateway (`POST /oauth/register`).
2. **Configure** the agent with the MCP address `https://<your-gateway>/mcp` and that `client_id`.
3. **Sign in** from the agent. The sign-in page shows a one-time code, and you approve it **on a device** with `fintetherd install` (first device) or `fintetherd approve-signin` (an agent that already has devices).

You never grant tools on a gateway page. What the agent may run is the `access.toml` on each device.

## Step 1: give the agent a client ID

**Preferred: a public HTTPS metadata document** (Client ID Metadata Document, CIMD). If the agent can serve a small JSON document at a public `https://` URL, use that URL as `client_id`. No registration call is needed. The URL must use port 443 and a path (not just `/`), and it must not redirect. The gateway refuses private, loopback and link-local addresses, so the document has to be on a public host. Its `client_id` must equal its own URL exactly, and its `redirect_uris` must list the callback the agent uses:

```json
{
  "client_id": "https://agent.example.com/fintether/client.json",
  "client_name": "My agent",
  "redirect_uris": ["http://127.0.0.1:53682/callback"]
}
```

The gateway fetches the document when the sign-in starts. Serving it proves only that someone controls that URL, so the sign-in page labels the client **unverified, self-asserted metadata**. The sign-in still needs your approval on a device ([Step 2](#step-2-sign-in)).

**Fallback: register with `POST /oauth/register`.** Use this when the agent cannot present a public HTTPS metadata URL the gateway may fetch. Examples are an agent on the same server as the gateway, a headless agent, or an agent whose metadata would be a private or loopback address. Agents that support dynamic registration do this by themselves. Otherwise, register once with `curl` from any computer that can reach the gateway:

```sh
curl -sS -X POST https://gw.example.com:8788/oauth/register \
  -H 'Content-Type: application/json' \
  -d '{"client_name":"My agent","redirect_uris":["http://127.0.0.1:53682/callback"]}'
# add --cacert /path/to/ca.pem for a private CA
```

The reply contains a `client_id` that starts with `agent_`. Rules for `redirect_uris` (at least one; the same rules apply to a metadata document):

- `https://…`, or a loopback address `http://127.0.0.1:<port>/…`, `http://[::1]:<port>/…`, or `http://localhost:<port>/…`. Custom schemes such as `myapp://` are refused.
- The `redirect_uri` the agent sends at sign-in must equal one you registered, **including the port**. Register the exact callback your agent uses.

Registering again creates a new `client_id`. A new `client_id` is a new agent with no devices.

## Step 2: sign in

The agent sends you to the gateway's `/oauth/authorize` page with PKCE (`S256`), `resource=https://<your-gateway>/mcp` and `scope=fintether.device`. The page shows:

> Agent **My agent** (`agent_…`) wants to sign in. On the computer you want it to use, run `fintetherd install` and enter this code: **`XXXX-XXXX-XXXX-XXXX`**

The code works once and **expires in 10 minutes**. Leave the page open; it continues by itself. While the page stays open, finish **`fintetherd install`** (first device) or **`fintetherd approve-signin`** (later sign-ins) on a device **within about one minute** — that is a separate, shorter window from the 10-minute code lifetime.

The page also says how the gateway knows the client. A metadata URL is labelled **unverified, self-asserted metadata** and shows its host. An `agent_…` ID is labelled **self-registered** and shows its ID and redirect URI. The client name shown on the page is not a trust signal.

| The agent has… | On the device |
|---|---|
| No device yet | Run `fintetherd install`, type the **sign-in code**, choose what the agent may run, and say yes. That binds the device and approves the sign-in ([Getting started § 4](getting-started.md#4-install-fintetherd-on-the-device)) |
| One or more devices, and this is a **new OAuth sign-in** (same agent, new session) | Run `fintetherd approve-signin` on a computer already bound to that agent, type the **sign-in code**, and say yes. The new session reaches all of that agent's devices, each within its own `access.toml` |
| You want **another computer** for the same agent | Do not sign in again. Mint a **binding code** with `POST /v1/device-binding-codes` and this agent's access token, then run `fintetherd install` on the new computer with that code. Not an MCP tool — see [Add another computer](pairing-and-approvals.md#add-another-computer) |

After a yes, the page redirects to the agent's callback with `code`, and the agent redeems it at `/oauth/token` with its PKCE verifier. After a no, or after 10 minutes, the callback carries `error=access_denied`.

Access tokens last 1 hour. Refresh tokens rotate when used. If the agent loses its refresh token, it signs in again and you approve it with `approve-signin`.

## What the agent can call

The gateway MCP server exposes **only** these tools. There is no MCP tool to mint binding codes or manage devices; adding another computer uses `POST /v1/device-binding-codes` over HTTP with the access token ([walkthrough](pairing-and-approvals.md#add-another-computer)).

`tools/list` advertises two tools:

| Tool | Use |
|---|---|
| `list_devices` | Every device registered to this agent, including offline ones: `device_id`, `display_name`, `status` (`online` or `offline`), `last_seen_unix_ms`, and the `tools` the device advertised when it last connected |
| `call_device_tool` | Run one `access.toml` entry on one device: `{"device_id": "…", "tool": "<entry name>", "args": {…}}` |

A workspace entry takes `args.command` (run as `/bin/sh -c`) and, optionally, `args.cwd` set to one of the entry's folders. A named command takes the placeholders declared in its `args`, or `{}`.

`call_device_tool` answers as a stream (`text/event-stream`): stdout and stderr arrive as `notifications/message` while the process runs, then the result with `exit_code`, or an `error_code`. Error codes: `unbound`, `offline`, `not_allowed`, `timed_out`, `invalid_args`, `output_limit`, `access_file_invalid` ([meanings](standard-contract.md#mcp)).

To use several devices, the agent calls each `device_id`; there is no fan-out call.

A good first prompt: *"Using the fintether MCP tools, list my devices, then call `read_hello` on my device."* ([First task](first-task.md)).

## Requirements for any MCP client

- **Remote MCP over HTTPS ("Streamable HTTP"), POST.** Send `Accept: application/json, text/event-stream`. Most requests get one JSON response; `call_device_tool` gets an event stream.
- **OAuth 2.1 authorization code with PKCE (S256)** as a public client, with the client ID from Step 1. Send `resource=https://<your-gateway>/mcp` and `scope=fintether.device`.
- A callback registered exactly as above, or listed in the metadata document's `redirect_uris`.
- Discovery documents are at `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`.

A public HTTPS metadata URL and an `agent_…` ID both go through the same device sign-in in Step 2. Neither gets a token by itself.

**Static bearer, for testing.** A client that cannot do OAuth can send `Authorization: Bearer <access_token>` with a token you obtained through the flow once (see the [Local trial](standard-quickstart.md#6-finish-the-agents-sign-in-agent-terminal)). Tokens expire after 1 hour.

## Cursor (desktop and Cursor CLI)

1. Register with Cursor's local callback, `http://localhost:8787/callback` (the Step 1 fallback; a metadata URL that lists this callback also works as `client_id`):

   ```sh
   curl -sS -X POST https://gw.example.com:8788/oauth/register -H 'Content-Type: application/json' \
     -d '{"client_name":"Cursor","redirect_uris":["http://localhost:8787/callback"]}'
   ```

2. Add to `~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project), with the `client_id` from step 1:

   ```json
   {
     "mcpServers": {
       "fintether": {
         "url": "https://gw.example.com:8788/mcp",
         "auth": {
           "CLIENT_ID": "agent_…",
           "scopes": ["fintether.device"]
         }
       }
     }
   }
   ```

3. Sign in: in the CLI run `agent mcp login fintether`; in the desktop app, use the sign-in control for the server in MCP settings. When the browser shows the sign-in code, approve it on a device (Step 2 above).
4. Check: `agent mcp list` shows `fintether: ready`.

Notes: Cursor listens on local port **8787** for the callback; if sign-in hangs, something else is using that port. **Private or test CA:** trust the CA in the **browser** that opens for OAuth (import `ca.pem` into the system or browser trust store, or you may see an untrusted-certificate warning and the sign-in page may not load). After login, start Cursor or the CLI with `NODE_EXTRA_CA_CERTS=/path/to/ca.pem` so MCP calls to the gateway also trust the CA.

## Cursor Cloud Agents

Cloud Agents run on Cursor's servers, so your gateway must be reachable from the internet with a certificate Cursor's cloud trusts (a public certificate), and Cursor's cloud holds the agent's token.

1. Register a **separate** client with Cursor's cloud callback (the Step 1 fallback; a separate metadata URL that lists this callback also works):

   ```sh
   curl -sS -X POST https://gw.example.com:8788/oauth/register -H 'Content-Type: application/json' \
     -d '{"client_name":"Cursor Cloud Agents","redirect_uris":["https://www.cursor.com/agents/mcp/oauth/callback"]}'
   ```

2. Use the same `mcp.json` shape with that `client_id`, and sign in from Cursor's web or Cloud Agents MCP settings.
3. To stop it using a device, have it call `POST /v1/device-binds/revoke`, or remove entries from that device's `access.toml`.

## Codex CLI

1. Register a loopback callback with a fixed port, for example `http://127.0.0.1:53682/callback` (the Step 1 fallback; a metadata URL that lists this callback also works as `client_id`).
2. Add to `~/.codex/config.toml`:

   ```toml
   [mcp_servers.fintether]
   url = "https://gw.example.com:8788/mcp"
   scopes = ["fintether.device"]

   [mcp_servers.fintether.oauth]
   client_id = "agent_…"
   callback_url = "http://127.0.0.1:53682/callback"
   ```

   Set `client_id` explicitly, and make `callback_url` exactly the registered callback.

3. Sign in: `codex mcp login fintether`, open the printed link, and approve the code on a device.
4. Check: `codex mcp list` shows `fintether … enabled  OAuth`.

Private or test CA: run Codex with `SSL_CERT_FILE` pointing to a file that contains your system's CA bundle plus your CA.

*Status: the Cursor, Cursor Cloud Agents and Codex steps above follow each client's documented OAuth settings. They have not yet been tested end to end against the device-approved sign-in on current `main`. The request-by-request flow is tested in the [Local trial](standard-quickstart.md).* More agents: [coding-agents.md](coding-agents.md).

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Every request says **Request refused** | The gateway's one-time setup is not done | Do the setup on the gateway machine ([gateway-setup § 5](gateway-setup.md#5-one-time-setup-password)) |
| `invalid_redirect_uri` at registration | Custom scheme or non-loopback `http` | Use `https://` or a loopback callback |
| `Authorization refused` page for a metadata URL | The document is not public HTTPS on port 443, redirects, is not valid for this client, or its `client_id` is not its own URL | Serve a valid document from a public host, or use the `POST /oauth/register` fallback |
| `temporarily unavailable` page for a metadata URL | The gateway could not fetch the document in time | Check that the URL is reachable from the gateway, then try again |
| `400` from `/oauth/authorize` | The callback sent is not one you registered (port included) | Register that exact callback, or fix the client's callback setting |
| The sign-in page never continues | Nobody approved it on a device yet | Type the code into `fintetherd install` or `fintetherd approve-signin` |
| `install` says the agent already uses another device | You typed a sign-in code on a second computer | Mint a binding code with `POST /v1/device-binding-codes` and the agent's token ([Add another computer](pairing-and-approvals.md#add-another-computer)), or use `approve-signin` only if you meant to approve a new OAuth session on a computer already bound |
| `error=access_denied` at the callback | Answered no, or the code expired | Start the sign-in again |
| `429` from `/oauth/authorize` | More than 32 open sign-in pages for one agent | Close old ones and wait for them to expire |
| `unbound` | That device is not bound to this agent | Bind it with a binding code |
| `offline` | `fintetherd connect` is not running on that device | Start it |
| `not_allowed` | The name is not in that device's `access.toml` | Add the entry on the device |
