**English** · [简体中文](concepts.zh-Hans.md)

# Concepts and glossary

Read this once before you set anything up. Each term is explained in plain words first, then with the exact flag or file name you will see in the other guides.

## The big picture

```
 Your agent (cloud or a computer)          Your gateway (a server you run)            Your device (Mac / Linux)
 Cursor · Codex · your own harness  ──►    fintether-gateway                  ◄──     fintetherd
        HTTPS + OAuth token                owner pages · OAuth · /mcp                 dials OUT over secure WebSocket
                                           (one public HTTPS port)                    runs only tools you allowed
```

The agent never talks to the device directly. The device never accepts incoming connections. Both connect to your gateway, and the gateway only forwards what you allowed.

See also the [architecture diagram](architecture.png) and the [47-second video](../README.md).

## Two trust paths

FinTether uses two separate paths: the device maintains an **outbound session** to your gateway, and each **agent** authenticates with **OAuth 2.1 + PKCE**. They do not share credentials.

```mermaid
sequenceDiagram
    autonumber
    participant Owner as Owner (browser)
    participant GW as fintether-gateway
    participant Dev as fintetherd (device)
    participant Agent as MCP agent

    Note over Owner,Dev: One-time device enrollment (outbound path)
    Owner->>GW: Create pairing code (15 min)
    Dev->>GW: fintetherd pair (HTTPS, pin gateway identity)
    Owner->>Dev: Confirm pairing on device
    Dev->>GW: fintetherd connect (outbound WebSocket, stays open)

    Note over Owner,Agent: Agent authorization (OAuth 2.1 + PKCE)
    Owner->>GW: Register OAuth client for agent
    Agent->>GW: Authorization request + PKCE
    Owner->>GW: Consent (one device, named tools)
    GW->>Agent: Access + refresh tokens

    Note over Agent,Dev: Tool call (device session must be online)
    Agent->>GW: MCP tools/call (bearer token)
    GW->>GW: Verify token, tool grant, device online
    GW->>Dev: Forward on existing outbound session
    Dev->>Dev: policy.json, folders, optional FinShield
    alt write or policy prompt
        Dev->>Owner: Approval link (browser)
        Owner->>GW: Approve
        GW->>Dev: Resume
    end
    Dev->>GW: Result
    GW->>Agent: MCP result
    GW->>GW: Append gateway audit entry
    Dev->>Dev: Append device audit entry
```

If the device is offline or `fintetherd connect` is not running, the gateway returns failure immediately for that tool call. There is **no** offline queue or replay when the device comes back.

## Pieces and people

| Term | Plain meaning | Where you see it |
|---|---|---|
| **Gateway** | Your own small server in the middle. It hosts your owner pages, signs agents in, and relays tool calls to devices. | The `fintether-gateway` program |
| **Device** | A computer whose files or tools you want an agent to use. | Runs `fintetherd` |
| **fintetherd** ("device daemon") | The program on the device. "Daemon" just means it keeps running in the background. | `fintetherd pair`, `fintetherd connect` |
| **Owner** | You. The single person who controls the gateway. There is one owner password per gateway. You choose it at setup. FinTether does not email it or show it later. | `/owner` pages |
| **Agent** | The AI program that calls tools: Cursor, Codex, Claude, your own harness. FinTether calls an agent an "MCP client". | Your agent's MCP settings |
| **MCP** (Model Context Protocol) | The common way AI agents discover and call tools. Your gateway offers one MCP address. | `https://<your-gateway>/mcp` |
| **fintether-cli** | A helper for operators and developers (for example to check audit logs). Not needed on devices. | `fintether-cli audit-verify` |

## Gateway words (the ones that confuse everyone)

| Term | Plain meaning | Example |
|---|---|---|
| **Domain name / hostname** | The name people type to reach your server. You point it at your server's IP address in your DNS provider. | `gw.example.com` |
| **TLS certificate** ("TLS cert", "SSL cert") | A small file that proves to browsers, agents and devices that your server really is `gw.example.com`, and lets them encrypt the connection (the padlock in a browser). It comes as two files: the **certificate** (public, usually `fullchain.pem`) and the **private key** (secret, usually `privkey.pem`). | `--tls-cert fullchain.pem --tls-key privkey.pem` |
| **Certificate authority (CA)** | The organization that issues the certificate. A **public CA** such as Let's Encrypt (free) is trusted by every computer automatically. A **private / test CA** is one you create yourself; then every agent and device must be told to trust it. | [Getting a TLS certificate](gateway-setup.md#2-get-a-tls-certificate) |
| **Owner origin** | The exact address of your gateway, written as `https://host:port` with nothing after it. Everyone must use this exact string: your browser, `fintetherd pair`, and your agents. If one of them uses a different host or port, the gateway refuses the request. It is a safety check against look-alike sites. | `--owner-origin https://gw.example.com:8788` |
| **Standard mode** | The normal, secure way to run the gateway: one owner, password sign-in, pairing codes, OAuth for agents, approvals. You get it by passing `--owner-origin`. **Always use Standard mode.** | `fintether-gateway --owner-origin …` |
| **Legacy token mode** | An older developer/test mode that uses shared secret tokens instead of an owner. It starts when you forget `--owner-origin`, and asks for `FINTETHER_ADMIN_TOKEN`. Never use it on a network. | "FINTETHER_ADMIN_TOKEN must be set" means you forgot `--owner-origin` |
| **http-bind** | Which network address and port the gateway's **main HTTPS listener** uses. The name says "http" for historical reasons, but it is HTTPS. The owner pages, OAuth, `/mcp` and device connections all share this one port. Default `127.0.0.1:8788` (this computer only). Use `0.0.0.0:8788` so other machines can reach it. | `--http-bind 0.0.0.0:8788` |
| **owner-setup-bind** | Where the **one-time setup page** listens. You use it once to choose the owner password. It is plain HTTP, so it must stay on `127.0.0.1` (this computer only); the gateway refuses anything else. From your laptop you reach it through an SSH tunnel. After the owner exists it is closed forever (HTTP 410). | `--owner-setup-bind 127.0.0.1:8790` |
| **Bind address `127.0.0.1` vs `0.0.0.0`** | `127.0.0.1` ("loopback") means only programs on the same computer can connect. `0.0.0.0` means any network interface, so the internet can connect if your firewall allows it. | |
| **Data directory** | The folder where the gateway keeps its database, its signing key and its audit log. Back it up; do not edit it by hand. | `--data-dir /var/lib/fintether/gateway-data` |
| **Reverse proxy** | A server such as nginx, Caddy or Cloudflare's orange-cloud proxy that sits in front of another server. **FinTether's gateway does not work behind an HTTP reverse proxy**: it must hold the TLS certificate itself, and it rejects proxied requests (`forwarded_header_forbidden`). | |
| **SSH tunnel** | A way to open a page that only listens on the server's own `127.0.0.1`, from your laptop. | `ssh -L 127.0.0.1:8790:127.0.0.1:8790 you@gw.example.com` |

## Device words

| Term | Plain meaning | Where |
|---|---|---|
| **Pairing** | The one-time step that links a device to your gateway. You create a **pairing code** on your owner page (valid 15 minutes, single use) and type it into `fintetherd pair`. The device then shows which owner account it will belong to and asks you to confirm. | [Pairing and approvals](pairing-and-approvals.md) |
| **Pinning** | During pairing the device saves your gateway's public key. On every later connection it checks that the gateway still holds that key, so a look-alike server cannot take over the device. | `pairing.json` |
| **Read root / write root** | The only folders the agent can read from or write to. Everything outside them is refused, including `..` tricks and symbolic links. | `--read-root`, `--write-root` |
| **Policy file** | A small JSON file on the device that says, for each kind of action (read, write, destructive), whether to `allow`, `prompt` (ask you) or `deny`. It must be private (mode `0600`). | `--policy-file policy.json` |
| **Declared tools** | Extra commands you choose to offer, such as a script, described in `tools.toml`. Nothing else on the computer is callable. | `<data-dir>/tools.toml` |
| **Execution backend** | How a tool is actually run on the device. `builtin` (default) runs it directly inside the folders you chose. `finsafe` runs it inside FinShield's sandbox. | `--execution-backend finsafe` |
| **FinShield / FinSafe** | FinShield is the free desktop security guard for AI tools; `finsafe` is the name of its command-line program. | [Use FinShield](finshield.md) |

## Agent words

| Term | Plain meaning |
|---|---|
| **OAuth** | The standard "sign in with…" flow. Your agent opens a page on your gateway, you sign in as owner and choose what to allow, and the agent receives a token. You never give the agent your password. |
| **OAuth client / client ID** | The name your gateway knows an agent by. You register each agent once. The client ID looks like a URL (for example `https://cursor.local/client.json`); it does not have to be a real website when you register it yourself. |
| **Redirect URI (callback)** | The address the browser returns to after you approve, usually a small local listener the agent opens, such as `http://localhost:8787/callback`. It must match what you registered. |
| **PKCE** | An extra check that ties the sign-in to the agent that started it. Agents handle it automatically. |
| **Scope / grant** | What the agent may do. On the consent page you type the exact tool names, for example `fs_read` or `fs_read fs_write`. That approval is a **grant**; you can revoke it on `/owner/grants`. |
| **Access token / refresh token** | The agent's temporary key. Access tokens last 1 hour and the agent refreshes them automatically. After **7 days** the agent must sign in again. |
| **Approval** | Every write (and anything your policy marks `prompt`) pauses until you click **Approve** on the link the agent shows you. You must have entered your password within the last 15 minutes. |
| **Audit log** | An append-only, hash-chained record on disk. The gateway and the device each keep their own. |
