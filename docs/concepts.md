**English** · [简体中文](concepts.zh-Hans.md)

# Concepts and glossary

Read this once before you set anything up. Each term is explained in plain words first, then with the exact flag or file name you will see in the other guides.

## The big picture

```
 Your agent (cloud or a computer)          Your gateway (a machine you run)           Your device (Mac / Linux)
 Cursor · Codex · your own harness  ──►    fintether-gateway                  ◄──     fintetherd
        HTTPS + OAuth token                OAuth sign-in · /mcp · relay               dials OUT over secure WebSocket
                                           (one HTTPS port)                           runs only entries in access.toml
```

The agent never talks to the device directly. The device never accepts incoming connections. Both connect to your gateway. The gateway checks who the agent is and relays; the device decides what runs.

See also the [architecture diagram](architecture.png) and the [47-second video](../README.md).

## Two trust paths

The device keeps an **outbound session** to your gateway, and each **agent** signs in with **OAuth 2.1 + PKCE**. They do not share credentials. They meet at the device: a device approves each agent sign-in, and the device's `access.toml` decides what runs.

```mermaid
sequenceDiagram
    autonumber
    participant Owner as Owner (at the device)
    participant Dev as fintetherd (device)
    participant GW as fintether-gateway
    participant Agent as MCP agent

    Note over Agent,GW: Agent sign-in (OAuth 2.1 + PKCE)
    Agent->>GW: client_id: HTTPS metadata URL (preferred), or POST /oauth/register
    Agent->>GW: GET /oauth/authorize (PKCE S256)
    GW->>Agent: Page with a one-time sign-in code

    Note over Owner,GW: Device bind and approval (at install)
    Owner->>Dev: fintetherd install: gateway, code, workspace / commands
    Dev->>GW: Bind request with the code (HTTPS)
    Dev->>Owner: Shows the agent; asks for yes
    Owner->>Dev: yes (access.toml written)
    Dev->>GW: Confirm bind
    GW->>Agent: Sign-in continues; agent redeems code for tokens
    Dev->>GW: fintetherd connect (outbound WebSocket, stays open)

    Note over Agent,Dev: Tool call (device must be online)
    Agent->>GW: MCP call_device_tool (bearer token)
    GW->>GW: Valid token? Agent bound to this device? Device online?
    GW->>Dev: Forward on the device's session
    Dev->>Dev: Name in access.toml? Run it
    Dev-->>Agent: stdout / stderr stream, then exit code
```

Later computers use a binding code the agent mints instead of a sign-in code. Later sign-ins are approved with `fintetherd approve-signin` on a computer already bound to that agent.

If the device is offline or `fintetherd connect` is not running, the call fails immediately with `offline`. There is **no** offline queue.

## Pieces and people

| Term | Plain meaning | Where you see it |
|---|---|---|
| **Gateway** | Your own small server in the middle. It signs agents in, keeps a directory of which devices each agent is bound to, and relays calls. It does not decide what a device may run. | The `fintether-gateway` program |
| **Device** | A computer whose files or tools you want an agent to use. | Runs `fintetherd` |
| **fintetherd** ("device daemon") | The program on the device. It holds `access.toml` and runs only what is listed there. "Daemon" means it keeps running in the background. | `fintetherd install`, `connect`, `approve-signin` |
| **Owner** | You. You run the gateway and the devices, and you decide on each device what an agent may run. | At the device's terminal |
| **Agent** | The AI program that calls tools: Cursor, Codex, your own harness. FinTether calls an agent an "MCP client". | Your agent's MCP settings |
| **MCP** (Model Context Protocol) | The common way AI agents discover and call tools. Your gateway offers one MCP address. | `https://<your-gateway>/mcp` |

## Gateway words

| Term | Plain meaning | Example |
|---|---|---|
| **Origin** (owner origin) | The exact address of your gateway: `https://host:port` with nothing after it. Devices and agents must use this exact string. A different host or port is refused. | `--owner-origin https://gw.example.com:8788` |
| **Standard mode** | The way to run the gateway in this guide. You get it by passing `--owner-origin`. | `fintether-gateway --owner-origin …` |
| **Setup password** | A password you choose once on the gateway's local setup page. It lets the gateway process start serving. It is not used to grant devices, agents or commands. | `http://127.0.0.1:8790/setup` |
| **TLS certificate** | Two files that prove the gateway's identity and encrypt the connection: the certificate (public, often `fullchain.pem`) and the private key (secret, often `privkey.pem`). | `--tls-cert fullchain.pem --tls-key privkey.pem` |
| **Certificate authority (CA)** | Who issued the certificate. A public CA such as Let's Encrypt is trusted everywhere. A private or self-signed CA is one you create; then each device and agent must be given its `ca.pem`. | [TLS options](gateway-setup.md#2-get-a-tls-certificate) |
| **http-bind** | Address and port of the gateway's HTTPS listener (the name is historical). Default `127.0.0.1:8788` (this machine only). Use `0.0.0.0:8788` so other machines can reach it. | `--http-bind 0.0.0.0:8788` |
| **owner-setup-bind** | Where the one-time setup page listens. Plain HTTP, so it stays on `127.0.0.1`. Reach it from another computer with an SSH tunnel. Closed for good after setup (HTTP 410). | `--owner-setup-bind 127.0.0.1:8790` |
| **Data directory** | Where the gateway keeps its database and signing key. Back it up; do not edit it. | `--data-dir /var/lib/fintether/gateway-data` |
| **Reverse proxy** | nginx, Caddy, or Cloudflare's orange-cloud proxy in front of a server. The gateway does not work behind one: it holds its own certificate and rejects proxied requests (`forwarded_header_forbidden`). | |
| **Legacy token mode** | An old developer mode that starts if you forget `--owner-origin` and asks for `FINTETHER_ADMIN_TOKEN`. Never use it. | |

## Device words

| Term | Plain meaning | Where |
|---|---|---|
| **Bind** | Linking a device to one agent, at `fintetherd install`. You type a one-time code and confirm the agent on the device's terminal. | `pairing.json` in the data folder |
| **Sign-in code** | A one-time code (`XXXX-XXXX-XXXX-XXXX`, 10 minutes) shown on the agent's sign-in page. Typed into `install` for the agent's first device, or into `approve-signin` for a later sign-in. | `/oauth/authorize` page |
| **Binding code** | A one-time code the signed-in agent mints to add another computer. Same format and lifetime. | `POST /v1/device-binding-codes` |
| **`access.toml`** | The allow-list on the device. Each `[[allow]]` entry is one tool. Listed entries run when called; anything else is refused on the device. An edited file is refused until you approve it with `fintetherd approve-access`. Mode `0600`. | `<data-dir>/access.toml` |
| **Workspace entry** | An entry with `shell = true`: the agent supplies a command line, which starts in one of the folders you named. | `in = ["~/code/app"]` |
| **Named command** | An entry with one exact argv, optionally with `{placeholders}` the agent fills in. | `run = ["make", "build"]` |
| **`in`** | The starting directory for an entry. It is not a confinement wall: a command can reach anything your user account can. | |
| **FinShield** | A separate product that confines what commands can do on the computer, using OS-level sandboxing. Optional, and highly recommended. | [FinShield](finshield.md) |

## Agent words

| Term | Plain meaning |
|---|---|
| **OAuth 2.1** | The standard "sign in with…" flow. The agent opens a page on your gateway and gets a token after a device approves the sign-in. |
| **Client ID** | The name your gateway knows an agent by. It is either a public HTTPS metadata URL (preferred), or an `agent_…` ID the agent gets from `POST /oauth/register` (fallback). A client ID alone gets no token. |
| **Redirect URI (callback)** | The address the browser returns to after the sign-in, usually a small local listener the agent opens, such as `http://localhost:8787/callback`. It must match a registered one exactly. |
| **PKCE** | An extra check that ties the sign-in to the agent that started it. Agents handle it automatically. |
| **Access token / refresh token** | The agent's temporary key. Access tokens last 1 hour; refresh tokens rotate when used. |
| **`list_devices`** | Every device registered to the agent, including offline ones, with `online` / `offline` status. |
| **`call_device_tool`** | Runs one `access.toml` entry on one device. Output streams; the exit code (or a timeout) comes at the end. |
