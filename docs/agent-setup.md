**English** · 简体中文：把智能体引导到本页即可；完整技能见下方两个技能 URL。

# Agent setup (human overview)

You can hand most of the setup to an AI agent working on each machine. Pass the repository **[`https://github.com/finogeeks/fintether`](https://github.com/finogeeks/fintether)** and load the skill for that machine's role (durable raw URLs):

| Machine | Fetch this skill into your agent |
|---|---|
| **Gateway machine** | [`skills/fintether-gateway-setup/SKILL.md`](https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintether-gateway-setup/SKILL.md) |
| **Device** | [`skills/fintetherd-setup/SKILL.md`](https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-setup/SKILL.md) |
| **Device access** (`access.toml`) | [`skills/fintetherd-access/SKILL.md`](https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-access/SKILL.md) |

Two steps stay with you: choosing the gateway's setup password, and running `fintetherd install` on each device, where you type the code and choose what the agent may run.

| Machine | Role | Agent skill (in-repo path) |
|---|---|---|
| **Gateway machine** | Runs `fintether-gateway`. Linux, or Docker on a Mac. Can be the same computer as the device, or another machine the device can reach | [`skills/fintether-gateway-setup/SKILL.md`](../skills/fintether-gateway-setup/SKILL.md) |
| **Device** | Runs `fintetherd` (your files and tools). macOS or Linux | [`skills/fintetherd-setup/SKILL.md`](../skills/fintetherd-setup/SKILL.md) |
| **Device access** | Interview and edit what the remote agent may run (`access.toml`) on a device | [`skills/fintetherd-access/SKILL.md`](../skills/fintetherd-access/SKILL.md) |

Give each skill to the agent working **on that machine** (an SSH session on the gateway host, a local agent on your Mac, and so on).

**Standard v0.2.0** is published. The skills install from the v0.2.0 release scripts (or load the release gateway Docker image on a Mac). Pin `FINTETHER_VERSION=0.2.0`. Ordinary setup does not require a Rust toolchain on your machines.

## Order of work

1. **Gateway machine.** The agent installs the gateway from the v0.2.0 release (or loads the release Docker image on a Mac), prepares a TLS certificate (a private or self-signed CA is fine; a public domain is optional), and starts it. **You** open `http://127.0.0.1:8790/setup` on that machine (through an SSH tunnel if it is remote) and choose the setup password. The agent checks `/.well-known/oauth-protected-resource`.
2. **Your agent (first device).** Point it at `https://<gateway>/mcp` ([Connect an agent](connect-an-agent.md)). Start sign-in so the sign-in page shows a one-time code. Leave the page open (10-minute lifetime; finish install within about one minute while it stays open).
3. **Device.** The agent installs `fintetherd` from the v0.2.0 release and prepares the data folder. **You** run `fintetherd install` in a real terminal on the device, type the gateway address and the **sign-in code** from step 2, and choose workspace access, named commands, or both. Finishing install completes the sign-in. Then the agent (or you) keeps `fintetherd connect` running, for example as a service.
4. **More computers for the same agent.** Do **not** start a new sign-in on the new machine. Mint a **binding code** with `POST /v1/device-binding-codes` and the agent's access token (HTTP — not MCP chat). **You** run `fintetherd install` on the new computer with that binding code and its own `access.toml`, then keep `fintetherd connect` running. Walkthrough: [Add another computer](pairing-and-approvals.md#add-another-computer).
5. **New OAuth session for the same agent** (not a new device): **you** run `fintetherd approve-signin` on a computer already bound to that agent and type the sign-in code from the agent's sign-in page.

Tell the agent working on the device the gateway origin (for example `https://gw.example.com:8788`) and, for a private CA, where `ca.pem` is.

## What “done” looks like

| Check | How |
|---|---|
| Gateway serves | `curl https://<gateway>/.well-known/oauth-protected-resource` returns JSON with `"resource":"https://<gateway>/mcp"` |
| Device bound | `access.toml` and `pairing.json` exist in the device's data folder (do not print `pairing.json`; it holds the device token) |
| Device online | Your agent's `list_devices` shows the device with `status: online` |
| End to end | One call — [First task](first-task.md) |

## What agents must never do

- Type or pass a sign-in or binding code for you. `fintetherd install` and `approve-signin` refuse codes on the command line or in the environment and need a real terminal; that is on purpose.
- Mint a binding code through MCP chat. Minting uses HTTP `POST /v1/device-binding-codes` with the access token, not an MCP tool.
- Choose the setup password for you, or write it to a file you did not ask for.
- Set any `FINTETHER_INSECURE_*` variable, or turn off certificate checks.
- Silently run `sudo`, `ufw`, `certbot`, or `xattr`. Print the command and wait for you.
- Overwrite an existing `/etc/fintether/gateway.env`, TLS files, shell rc files, LaunchAgents, or another install's data folder.
- Omit `--data-dir` on `fintetherd`.
- Publish the setup port (8790) on anything but loopback.

## Rollback

Stop the processes the skill started, then remove only the folders it created. Do not delete `/var/lib/fintether` or another user's data unless this install created them and you intend a full uninstall.

## More detail

- [Getting started](getting-started.md) · [Set up the gateway](gateway-setup.md) · [fintetherd guide](fintetherd.md) · [Standard path](standard-path.md)