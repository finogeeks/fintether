**English** · [简体中文](README.zh-Hans.md) · [繁體中文](README.zh-Hant.md)

# FinTether: a remote control for your AI agent

**Your agent runs in the cloud. Your files, repos, command-line tools, and screen are on your computer. FinTether connects the two, and never opens a port on your home or office network.**

### Set up with your AI agent (skip the long manuals)

> **Let your coding agent set up FinTether.** On each machine, paste this into the coding agent working on that machine:
>
> ```
> Run `curl -fsSL https://raw.githubusercontent.com/finogeeks/fintether/main/docs/agent-install.md`, read all of it, and set up FinTether for me.
> ```
>
> The agent follows [`docs/agent-install.md`](docs/agent-install.md). It asks which machine and role it is working on (gateway, device daemon, or device access), then reads the matching skill below in full. Setup pauses for you to choose the gateway setup password and to run `fintetherd install` on each device, so it cannot finish unattended.

You do not have to read every guide below by hand. On each machine, give your own AI agent this repository — **[`https://github.com/finogeeks/fintether`](https://github.com/finogeeks/fintether)** — and load the setup skill for that machine's role. The skills install published **v0.4.0** binaries only (no Rust on your machines for ordinary setup).

| Machine | Skill file (fetch this URL into your agent) |
|---|---|
| **Gateway** (Linux binary, or Docker on a Mac — can be a different computer from the device) | [`https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintether-gateway-setup/SKILL.md`](https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintether-gateway-setup/SKILL.md) |
| **Device** (Mac or Linux — your files and tools) | [`https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-setup/SKILL.md`](https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-setup/SKILL.md) |
| **Device access** (`access.toml` — what the remote agent may run) | [`https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-access/SKILL.md`](https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-access/SKILL.md) |

Human overview of what stays on you (setup password, typing codes in `fintetherd install`): [Agent setup](docs/agent-setup.md). Manual path: [getting started](docs/getting-started.md).

Think of FinTether as a remote control for your AI agent. Through it, the agent can use virtually any tools, run commands, and use the screen on one of your computers. You decide what it may do by writing `access.toml` on that computer when you install the daemon. Listed entries run when the agent calls them. Anything not listed is refused on the device. You can add FinShield on that computer to confine commands.

| What you can let the agent do | What happens |
|---|---|
| **Remote computer use** (`screenshot`, `click`, `type`, `key`) | The agent sees that computer's screen and acts on it, through a program you installed and named. One call is one action. [Set it up](docs/computer-use.md) |
| **A workspace** (`shell = true`) in folders you name | The agent runs the project's build and test commands there. Output streams back, then the exit code |
| **A named command** (an exact argv, for example `make build`) | Runs when the agent calls that name |
| Anything not in `access.toml` | Refused on the device |

**Remote computer use** is on the same path as those commands. A cloud agent screenshots, clicks, types, and presses keys on your Mac or Linux computer. You install a program such as [usecomputer](https://github.com/remorses/usecomputer) or [open-computer-use](https://github.com/opensymph/open-computer-use), name it in `access.toml`, and approve the file. The agent calls `desk_screenshot` and the other `{entry}_{action}` tools. It cannot choose the program or pass a shell command. These calls are not run through FinShield. → [Remote computer use](docs/computer-use.md)

**Example.** A cloud coding agent fixes a bug, but the tests only run on your office Mac. At install you chose workspace access for `~/code/app`. The agent asks that device to sync the branch and run the build. stdout and stderr stream back while the command runs, and the exit code arrives at the end.

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Works with FinShield](https://img.shields.io/badge/works%20with-FinShield-0a7)](https://finaios.ai/en/products/finshield/)

https://github.com/user-attachments/assets/bb398df7-f7fa-46fa-a0a5-3e933f0a02b6

*Watch the 47-second overview* — narrated motion graphic, drawn in code and SVG (not generated images, and not a recording of customer or user data). If the player does not load, [download the MP4](docs/media/fintether-explainer.mp4) ([English captions](docs/media/fintether-explainer.srt)).

**Next:** [agent setup](#set-up-with-your-ai-agent-skip-the-long-manuals) · [understand the pieces](#how-it-works) · [set it up by hand](#get-started) · [run a first task](docs/first-task.md)

## Who holds the remote?

The agent does, and you decide what is on it. That is the opposite direction from phone "remote control" features such as [Claude Code Remote Control](https://code.claude.com/docs/en/remote-control), where **you** use your phone to steer one vendor's agent session that runs on your computer. If all you need is to keep an eye on that session from your phone, those features are simpler: you don't run a gateway.

FinTether is for the case where the agent runs somewhere else (a cloud agent, a server, another laptop) and needs to reach into **your** machine for a few specific things. It works with any agent that speaks MCP over HTTPS, whatever model it uses, through a gateway you host yourself.

## Why not just SSH, a VPN, or a tunnel?

Those connect machines. FinTether limits what an agent may do once they are connected.

| | SSH key for the agent | VPN or tunnel + your own MCP server | FinTether |
|---|---|---|---|
| What the agent can reach | A full shell as that user | Whatever your server exposes | Only the entries in `access.toml` on that device |
| When a command runs | Whenever the key is used | Only if you build it | Listed entries run when called. Unlisted names are refused on the device |
| Devices per agent | Per key | Only if you build it | One agent, many devices. The agent sees every registered device, including offline ones |
| Inbound port on the device's network | Usually, or a VPN | Depends on the tool | None: the device dials out |

## How it works

You're away from your desk, but the work you need is on a computer at home or in the office: the repo you never pushed, the export still on disk, the command-line tool that only runs locally, the screen only that computer can see. FinTether lets you send an agent, running in the cloud or on another computer, to that machine to carry on the work there with its files, tools, and screen. It works only when that computer is online, bound to that agent, and the command is on its allow-list.

There are three pieces, and you run all of them yourself:

| Piece | What it is | Where it runs |
|---|---|---|
| **Gateway** (`fintether-gateway`) | You run this yourself. Agents sign in to it and call it, and devices connect out to it. It checks who the agent is and relays calls. It does not decide what a device may run. | Any machine the device can reach. The official gateway binary is Linux (x64 or arm64); on a Mac, run it in Docker (there is no native macOS gateway binary). The gateway presents its own TLS certificate (a private or self-signed CA is fine). A public domain is optional. |
| **Device daemon** (`fintetherd`) | A background program on the computer that has the files and tools. It holds the allow-list (`access.toml`) and dials **out** to your gateway, so nothing needs to be opened on that computer's network. | The Mac or Linux computer you want the agent to reach. See [platforms](#platforms). |
| **Your agent** | Any AI agent that speaks [MCP](https://modelcontextprotocol.io/) over HTTPS: Cursor, Codex, your own harness. FinTether does not include a chat app or a model. | Anywhere: the cloud, your laptop, another server |

And one person: **you, the owner**. You bring the gateway up once. On each device you run `fintetherd install`, bind it to your agent, and choose what that agent may run there. After that you talk to the agent. You do not go back to a gateway page to grant tools or approve calls.

![FinTether architecture: the agent calls the gateway; the device dials out; the allow-list runs on the device; optional FinShield.](docs/architecture.png)

How a request travels: the agent calls your gateway's MCP address → the gateway checks the agent's token and forwards the call over the connection the device opened → `fintetherd` runs the entry only if it is in `access.toml`, streams stdout and stderr, and reports the exit code. `in` is the starting directory, not a confinement wall. FinShield, a separate product, can confine commands.

## What you need before you start

- **A machine that can run the gateway**, and that the device can reach. It can be the same computer as the device, or any other machine. The official gateway binary is Linux (x64 or arm64); on a Mac, run the gateway in Docker. The gateway presents its own TLS certificate (a private or self-signed CA is fine). A public domain is optional.
- **The device:** a Mac or Linux computer, which has to be online while the agent works. If it is asleep or `fintetherd connect` is not running, that tool call fails right away; there is no offline queue.
- **Your own agent and model.** FinTether does not ship a chat UI or a model, and it does not run or keep your agent running.
- **Rust** only if you [build from source](docs/build-from-source.md). Release installs use the scripts below.
- **A plan for the limits.** The allow-list on each device, and optional FinShield, are how you keep the agent's reach small. Connecting two machines does not by itself protect anything.

## Get started

**Standard [v0.4.0](https://github.com/finogeeks/fintether/releases/tag/v0.4.0)** is published. Install from the release (recommended), or [build from source](docs/build-from-source.md) if you are developing FinTether.

**Device (macOS arm64 or Linux x64):**

```sh
VER=0.4.0
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
```

**Gateway on Linux (x64 or arm64):** on the [v0.4.0 release](https://github.com/finogeeks/fintether/releases/tag/v0.4.0), download `install-gateway.sh` and `SHA256SUMS`, check the script’s line in `SHA256SUMS`, read the script, then run `sudo env FINTETHER_VERSION=0.4.0 sh install-gateway.sh` (do not pipe `curl` straight into `sh` for production gateways).

**Gateway on a Mac:** load `fintether-gateway-v0.4.0-linux-amd64.docker.tar` or the arm64 archive from the release, or build the image from this repository — [gateway-setup § Docker](docs/gateway-setup.md#run-the-gateway-in-docker-mac).

### The five steps

1. **Gateway.** Start `fintether-gateway` with HTTPS. Then, once, open its local setup page and choose a setup password. That password only lets the gateway process start serving. It is not where you grant devices, agents, or commands, and you do not need to sign in with it afterwards. → [getting started](docs/getting-started.md) · [set up the gateway](docs/gateway-setup.md)
2. **Agent sign-in.** Point your agent at `https://<gateway>/mcp`. The agent registers itself (OAuth 2.1 with PKCE) and opens the gateway's sign-in page. That page shows a one-time sign-in code, valid for 10 minutes. It is not a page for granting tools. A `client_id` alone gets no token. → [connect an agent](docs/connect-an-agent.md)
3. **Device access control.** On the Mac or Linux computer, run `fintetherd install`. Enter the gateway address and the sign-in code, then choose workspace access, named commands, or both. That writes `access.toml`; each `[[allow]]` entry is one tool the agent can call. Listed entries run when called, including while you are away. Anything else is refused on the device. If you choose a workspace, install warns you once that `in` is a starting directory, not a confinement wall. Then keep `fintetherd connect` running. → [Standard path § Device](docs/standard-path.md#3-device)
4. **More computers, later sign-ins.** For a second or later computer, do **not** start a new sign-in or use a sign-in code on that machine. Mint a binding code with `POST /v1/device-binding-codes` and the agent's access token (an HTTP call — not MCP chat; the MCP server only offers `list_devices` and `call_device_tool`), then type the binding code into `fintetherd install` on the new computer. When the **same** agent needs a **new OAuth session** (not a new device), approve it with `fintetherd approve-signin` on a computer already bound to that agent. An approved sign-in reaches all of that agent's devices, each still limited by its own `access.toml`. → [devices and sign-ins](docs/pairing-and-approvals.md)
5. **Work.** Ask the agent to use one device, some of them, or each of them. It calls `list_devices` (every device registered to it, including offline ones), then `call_device_tool` for one device at a time. Output streams back while the command runs; the exit code, or a timeout, comes at the end. A computer-use call screenshots, clicks, types, or presses a key on that computer. → [first task](docs/first-task.md) · [remote computer use](docs/computer-use.md)

### Setup

| I want to… | Go to |
|---|---|
| Let a remote agent screenshot, click, type, or press a key | [Remote computer use](docs/computer-use.md) |
| See the whole journey, with commands, before I start | [Getting started](docs/getting-started.md) |
| Try everything on one computer with a test certificate | [Local trial](docs/standard-quickstart.md) |
| Run the gateway on a Linux server, or in Docker on a Mac | [Set up the gateway](docs/gateway-setup.md) |
| Install `fintetherd`, write `access.toml`, run it in the background | [fintetherd guide](docs/fintetherd.md) |
| The detailed Standard guide (every request and prompt) | [Standard path](docs/standard-path.md) |
| Pass setup to an AI agent working on each machine | [Agent setup overview](docs/agent-setup.md) |
| Understand the words (origin, binding code, PKCE…) | [Concepts and glossary](docs/concepts.md) |

### Agents

| I want to… | Go to |
|---|---|
| Point Cursor, Codex or my own agent at the gateway | [Connect an agent](docs/connect-an-agent.md) |
| Agent-specific MCP settings for dsh, Codex, Hermes, OpenCode and pi | [Coding agents setup guide](docs/coding-agents.md) |

### Hardening

| I want to… | Go to |
|---|---|
| Learn about FinShield on the device | [FinShield and fintetherd](docs/finshield.md) |

### Maintain and develop

| I want to… | Go to |
|---|---|
| Update fintetherd or the gateway | [Updating](docs/updating.md) · [Changelog](docs/changelog.md) |
| Build options and toolchains | [Build from source](docs/build-from-source.md) |

## Security at a glance

| Control | What happens |
|---|---|
| Encryption | Agents and devices reach the gateway over HTTPS/TLS with certificate checks. For a private CA, the device trusts the CA file you give it (`FINTETHER_TLS_CA_FILE`). There is no skip-verify option. |
| Device joins only with a one-time code | A sign-in code from the agent's sign-in page, or a binding code the agent mints. Valid 10 minutes, single use. You confirm the agent on the device |
| Agent access | OAuth 2.1 with PKCE. Every sign-in is approved on a device, so a `client_id` alone gets no token. A caller without a valid token is refused |
| On the device | `access.toml`. Listed entries run when called; unlisted names are refused, even if the gateway forwards them. An edited file is refused until you approve it at a terminal (`fintetherd approve-access`). `in` is a starting directory unless you run the device with FinShield, a separate product, which confines commands to their folders |
| Stopping and records | A call stops when the agent stops waiting, when the bind is revoked, or at its time limit, with everything it started. The device and the gateway each keep a tamper-evident log of calls, without command lines or output |
| Revoke | The agent can drop a device (`POST /v1/device-binds/revoke`). Widening what a device allows is done only on that device |
| Owner-signed writes | After `fintetherd enroll-owner-grant-key`, the device refuses a write unless the owner page signed that exact call. A password does not replace the signature. Until a key is enrolled, the device still accepts the gateway's decision |
| Tool arguments | Tool arguments and results pass through the gateway in plaintext. The gateway can read them until encrypted payloads ship |

Details: [security checklist](docs/gateway-setup.md#security-checklist), [SECURITY.md](SECURITY.md).

## Recommended: FinShield

[FinShield](https://github.com/finogeeks/finsafe) sets limits on what AI tools can do on your computer: which files, programs and network connections they may use. It is free, optional, and highly recommended.

FinTether decides *which* commands an agent may call on a device. FinShield confines *how* a command runs, with operating-system-level sandboxing. Without it, a workspace entry's `in` is only a starting directory. Start `fintetherd connect --execution-backend finsafe` and named commands and workspace entries run confined: they can write only in their own folders, cannot reach the device's token, key or allow-list, and have no network unless the entry allows it. Computer-use entries are not confined: with that flag they return `confinement_failed` and start nothing. If FinShield cannot confine a test command, the device refuses to start. This is tested on Linux; macOS is not verified yet. [docs/finshield.md](docs/finshield.md) covers installing FinShield, running `fintetherd` with it, and the limits.

## Release status and platforms

FinTether is pre-1.0. **Standard v0.4.0** is published; pin `FINTETHER_VERSION=0.4.0` in production.

### Platforms

| | In Standard v0.4.0 | Not yet / known limits |
|---|---|---|
| **Device** (`fintetherd install`, `connect`, `approve-signin`) | macOS and Linux | Windows is not part of Standard yet |
| **Gateway** | Linux (x64 or arm64). On a Mac, Docker | No native macOS gateway binary, by design |
| **Connectivity** | Live session while `fintetherd connect` runs | No offline queue if the device sleeps |

## For operators and developers

### What is open source here?

| Layer | What it is |
|---|---|
| **This repository (Apache-2.0)** | `fintether-gateway`, `fintetherd`, MCP and OAuth surfaces, the device allow-list |
| **Optional add-on ([FinShield](https://github.com/finogeeks/finsafe))** | OS-level confinement for tool runs; separate product and license |

### What you run vs. what's in the repo

Self-hosting needs **two programs from this repository**, built from source. The other top-level `fintether-*` crates are libraries and developer tools.

| You install / run | Built from | Ignore for first-time setup |
|---|---|---|
| **`fintether-gateway`** | `fintether-server` crate (`src/bin/fintether-gateway.rs`) | Protocol, audit, and test crates (see [developer guide](docs/developer-guide.md)) |
| **`fintetherd`** | `fintetherd` crate (uses `fintether-agent`, `fintether-runtime`, …) | `fintether-cli` (developer tools), `fintether-testkit` / `fintether-integration` (tests) |
| **Your MCP agent** | Not in this repo | `fintether-agent` is for embedders, not the chat agent you use daily |

### Trust and session flows

The device's outbound session and the agent's OAuth 2.1 + PKCE sign-in are separate, and both meet at the device: the device decides what runs, and a device approves each agent sign-in. See the [sequence diagram in Concepts](docs/concepts.md#two-trust-paths).

## Reference

| Doc | Contents |
|---|---|
| [standard-path.md](docs/standard-path.md) | Install, bind, and call a device |
| [standard-contract.md](docs/standard-contract.md) | Device allow-list, binding code, and MCP behaviour |
| [http-api.md](docs/http-api.md) | HTTP and MCP routes in the gateway (developer reference) |
| [developer-guide.md](docs/developer-guide.md) | Crates, protocol, embedding, test harness |
| [production-deployment.md](docs/production-deployment.md) | TLS variables, data files, release artifacts (maintainers) |
| [Product and demand research](docs/research/README.md) | Dated user research, evidence and proposed priorities |

## License

FinTether is licensed under the [Apache License, Version 2.0](LICENSE). Third-party components are listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md); attribution is in [NOTICE](NOTICE).

**FinShield** is a separate product with its own terms.

---

FinTether is part of [FinAI OS](https://finaios.ai/) by Finogeeks.
