**English** · [简体中文](getting-started.zh-Hans.md)

# Getting started

This page walks through the whole setup once, in order. Each step links to a detailed guide. Prefer to skip the manuals? Pass [`https://github.com/finogeeks/fintether`](https://github.com/finogeeks/fintether) to your AI agent on each machine and load the skills from [Agent setup](agent-setup.md). New words are explained in [Concepts and glossary](concepts.md). The field-by-field reference is [Standard path](standard-path.md).

**Standard release [v0.3.0](https://github.com/finogeeks/fintether/releases/tag/v0.3.0)** is published. Use the install commands below (or [build from source](build-from-source.md) if you are developing FinTether). Pin the script URL to the release tag; the `main` install URL is for convenience only.

![FinTether architecture](architecture.png)

## What you will end up with

- A **gateway** at an HTTPS address such as `https://localhost:8788` or `https://gw.example.com:8788`.
- One **device** (your Mac or Linux computer) bound to your agent, with an `access.toml` that lists what the agent may run there.
- An **agent** (Cursor, Codex, or your own) that can list your devices and run those entries.

You never open a gateway page to grant tools, devices, or calls. Access is decided on the device, when you install `fintetherd`.

## What you need

| | One computer (trial) | Two or more machines |
|---|---|---|
| Gateway machine | The same computer as the device | Any machine the device can reach: a Linux machine on your network, a cloud VM, or a Mac running Docker |
| Domain name | Not needed (`localhost`) | Optional. A private IP or LAN name works if your certificate covers it |
| TLS certificate | A test CA from `scripts/gen-test-tls.sh` | A private or self-signed CA, or a public certificate ([options](gateway-setup.md#2-get-a-tls-certificate)) |
| Device | Mac or Linux | Mac or Linux. Windows is not part of Standard yet |
| Programs | `fintetherd` from the release install script; gateway from `install-gateway.sh` (Linux) or a release gateway Docker image (Mac) | Same |
| Agent | Any MCP client that can do OAuth 2.1 + PKCE, or `curl` | Same |

The official gateway binary is Linux. There is no native macOS gateway binary; on a Mac, run the gateway in Docker.

## 1. Install

**fintetherd** on each Mac (Apple silicon) or Linux x64 device:

```sh
VER=0.3.0
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
```

**Gateway and CLI** on Linux x64 or arm64: on the [v0.3.0 release](https://github.com/finogeeks/fintether/releases/tag/v0.3.0), download `install-gateway.sh` and `SHA256SUMS`, verify the script line, read the script, then:

```sh
sudo env FINTETHER_VERSION=0.3.0 sh install-gateway.sh
```

On a Mac gateway host, load `fintether-gateway-v0.3.0-linux-amd64.docker.tar` or the arm64 archive from the release (or build the image from this repository). See [run the gateway in Docker](gateway-setup.md#run-the-gateway-in-docker-mac).

Installers verify each archive against one line in `SHA256SUMS` from the same tag. Binaries are unsigned. Details: [fintetherd](fintetherd.md), [gateway setup](gateway-setup.md), [build from source](build-from-source.md).

## 2. Start the gateway

The gateway needs an HTTPS certificate and a private data folder. Choose one:

- **Trying it on one computer:** follow [Local trial](standard-quickstart.md). It makes a test certificate and runs everything on `localhost`.
- **A Linux machine or server:** [Set up the gateway](gateway-setup.md).
- **A Mac:** [run the gateway in Docker](gateway-setup.md#run-the-gateway-in-docker-mac).

On first start, open the gateway's setup page **on the gateway machine** (`http://127.0.0.1:8790/setup`, or through an SSH tunnel) and choose a setup password of at least 15 characters. Until you do, the gateway answers every request with **Request refused** (`owner_not_provisioned` in its log). The password only lets the gateway start serving. It is not where you grant devices, agents, or commands. After setup, bind devices on each machine with `fintetherd install`; nothing in this guide uses owner web sign-in.

## 3. Sign the agent in

Point your agent at `https://<your-gateway>/mcp` ([Connect an agent](connect-an-agent.md)). Prefer a public HTTPS Client ID Metadata Document URL as `client_id`; otherwise register with `POST /oauth/register`. Open the sign-in page (`/oauth/authorize`) in a browser.

That page shows the agent's name and a sign-in code such as `0JR2-VPCY-81P2-GZFD`. The code works once and **expires in 10 minutes**. The page waits; leave it open. It is not a page for granting tools. While the page stays open, finish **`fintetherd install`** (first device) or **`fintetherd approve-signin`** (later sign-ins) on the device **within about one minute** — separate from the 10-minute code lifetime (Hermes and other OAuth clients are especially timing-sensitive).

## 4. Install `fintetherd` on the device

On the Mac or Linux computer, in a real terminal (SSH is fine):

```sh
mkdir -p -m 700 ~/.fintether
fintetherd install --data-dir ~/.fintether
# optional: fintetherd install --data-dir ~/.fintether --name "Office Mac"
```

`fintetherd install` asks for:

1. **Gateway address** — exactly the gateway's origin, for example `https://gw.example.com:8788`.
2. **Device name** — a label you choose (1–64 characters) shown as `display_name` in `list_devices`. On a terminal, Enter accepts your machine's hostname as the default. You can pass `--name` instead, including for scripts; without a TTY you must pass `--name`.
3. **Code** — the sign-in code from step 3 (typing is hidden).
4. **Access** — `1` workspace, `2` named commands, or `3` both.
   - A **workspace** lets the agent run any command line, starting in folders you name, such as `~/code/app`. Good for builds and tests.
   - A **named command** is one exact argv, such as `make,build`. Nothing else runs under that name.
5. If you picked a workspace, one warning: `in` is a starting directory, not a confinement wall. A command can still reach anything your user account can reach. FinShield, a separate product, can confine commands. Answer `yes` to continue.
6. **Bind this device to that agent?** The terminal shows the agent's name and `client_id`. Say `yes` only if you started that sign-in.

That writes `~/.fintether/access.toml` (mode `0600`), stores the device name in `device_profile.json`, and binds the device. `device_id` stays the stable identifier for `call_device_tool`; the name is for you and the agent. To change the label later on this computer, run `fintetherd rename --name "…" --data-dir ~/.fintether`, then restart `fintetherd connect` so the next hello publishes it.

The agent's sign-in page then continues to the agent by itself, and the agent gets its token.

Private or self-signed CA: put `FINTETHER_TLS_CA_FILE=/path/to/ca.pem` in front of each `fintetherd` command.

## 5. Keep the device connected

```sh
fintetherd connect --data-dir ~/.fintether
```

Leave it running, or run it as a background service ([fintetherd guide](fintetherd.md#5-run-it-in-the-background)). While it is not running, the device shows as `offline` and calls to it fail right away.

## 6. Ask the agent to work

Ask your agent: *"Use the fintether tools: list my devices, then run the tool `read_hello` on my device."* It calls `list_devices`, then `call_device_tool` with the device's `device_id` and an entry name from `access.toml`. stdout and stderr stream back while the command runs; the exit code, or `timed_out`, comes at the end. [First task](first-task.md) walks through one call.

To change what the agent may run, edit `access.toml` on the device, then run `fintetherd approve-access --data-dir ~/.fintether` and say yes. The device refuses calls until you approve the edit.

## Later: more computers and new sign-ins

| You want to… | Do this |
|---|---|
| Add another computer for the same agent | **Do not** open a new sign-in. Mint a binding code with `POST /v1/device-binding-codes` and the agent's access token (HTTP, not MCP chat), then run `fintetherd install` on the new computer and enter that binding code. A sign-in code is refused there once the agent has a device |
| Approve the agent's next sign-in (new session, lost refresh token) | Run `fintetherd approve-signin --data-dir ~/.fintether` on a computer **already bound** to that agent and type the sign-in code from its sign-in page. This is not how you add a device. The new session reaches all of that agent's devices, each within its own `access.toml` |
| Stop the agent using a device | The agent calls `POST /v1/device-binds/revoke` with its access token |

Walkthrough (mint with `curl`, install on the new Mac or Linux, and how this differs from `approve-signin`): [Devices, sign-ins and revocation § Add another computer](pairing-and-approvals.md#add-another-computer).

## When something goes wrong

| You see | Why | Fix |
|---|---|---|
| Every request says **Request refused**; the gateway log shows `owner_not_provisioned` | The one-time setup has not been done | Open `http://127.0.0.1:8790/setup` on the gateway machine and choose the setup password |
| Gateway exits with `FINTETHER_ADMIN_TOKEN must be set` | You started it without `--owner-origin` | Add `--owner-origin https://your-host:port` |
| `host_mismatch` or `post_origin_missing_or_mismatch` in the gateway log | The address used is not exactly the gateway origin | Use the same scheme, host and port everywhere |
| `forwarded_header_forbidden` (403) | A reverse proxy or Cloudflare's orange cloud is in front of the gateway | Connect directly; set Cloudflare DNS to "DNS only" (grey cloud) |
| Device: TLS / certificate error | Private or test certificate | Set `FINTETHER_TLS_CA_FILE` to the CA file on `install`, `approve-signin` and `connect` |
| `install` says the agent already uses another device | You typed a sign-in code on a second computer | Mint a binding code with `POST /v1/device-binding-codes` and the agent's access token ([walkthrough](pairing-and-approvals.md#add-another-computer)), or use `approve-signin` only for a new OAuth session on a bound computer |
| `already paired` from `install` | That data folder is already bound | Use a new, empty `--data-dir` |
| `offline` from `call_device_tool` | `fintetherd connect` is not running on that device | Start it again |
| `not_allowed` | The name is not in that device's `access.toml` | Add the entry on the device, or call a listed name |

More: [gateway-setup § Troubleshooting](gateway-setup.md#troubleshooting).
