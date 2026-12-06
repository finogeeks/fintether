**English** · 简体中文：把智能体引导到 [agent-setup 概述](agent-setup.md) 即可；完整技能见下方两个英文技能文件。

# Agent setup (human overview)

FinTether is usually **two computers**:

| Machine | Role | Typical OS | Agent skill |
|---|---|---|---|
| **Gateway host** | Runs `fintether-gateway` (owner pages, OAuth, `/mcp`) | Any machine the device can reach. Official binary: Linux x64 or arm64. On a Mac, run the gateway in Docker (no native macOS binary). | [`skills/fintether-gateway-setup/SKILL.md`](../skills/fintether-gateway-setup/SKILL.md) (Linux install path) |
| **Device host** | Runs `fintetherd` (your files and tools) | macOS Apple silicon or Linux x64 | [`skills/fintetherd-setup/SKILL.md`](../skills/fintetherd-setup/SKILL.md) |

Run **one skill per machine**. Paste the skill into the agent that is working **on that machine** (SSH session on the gateway VM, local agent on your MacBook, and so on). Do not ask a single agent on one machine to do both roles unless you intentionally use the optional same-machine trial (see below).

## What to hand your agent

1. Read this page once yourself.
2. **Pin tag `v0.1.2` for binaries, installers, and skills.** Set `FINTETHER_VERSION=0.1.2`. Release archives, `SHA256SUMS`, and tagged `install.sh` / `install-gateway.sh` are on [GitHub Releases](https://github.com/finogeeks/fintether/releases/tag/v0.1.2). The `v0.1.2` tag also contains `skills/` and `scripts/fintether-*-verify.sh`. Do **not** use `main` for installer URLs unless you accept drift.
3. **Skill front matter and examples on the tag match that release.** If you follow an older tag, pin `FINTETHER_VERSION` to that tag even when the skill text still names an earlier number.

   | Paste into the agent on… | Skill URL |
   |---|---|
   | Gateway Linux host | `https://raw.githubusercontent.com/finogeeks/fintether/v0.1.2/skills/fintether-gateway-setup/SKILL.md` |
   | Device Mac or Linux | `https://raw.githubusercontent.com/finogeeks/fintether/v0.1.2/skills/fintetherd-setup/SKILL.md` |

   Fetch verify scripts from the same tag, e.g. `scripts/fintether-gateway-verify.sh` and `scripts/fintether-device-verify.sh`. The first read of a fixture file is [first-task.md](first-task.md), not the source-build quickstart.

You do **not** need Rust, `cargo`, `rustup`, or Xcode Command Line Tools for this path. Installers fetch **unsigned** release archives and verify each download against the matching line in `SHA256SUMS` (integrity check against the release manifest — not a separate cryptographic signature file).

## Order of work

1. **Gateway machine** — run the gateway on a machine the device can reach. The gateway presents its own TLS certificate (a private or self-signed CA is fine). A public domain is optional. For a public Linux server: DNS (grey-cloud on Cloudflare), TLS PEMs on the server, `install-gateway.sh`. On a Mac, use Docker ([packaging/gateway](../packaging/gateway/README.md) — not the primary Standard install) rather than the Linux install skill. Owner setup (the human chooses a password of at least 15 characters in the browser; use an SSH tunnel if the setup page is on a remote host; FinTether does not generate, email, or redisplay it), then the gateway verification script.
2. **Device machine** — `install.sh`, explicit `--data-dir`, policy file, human `fintetherd pair` in a real terminal, `fintetherd connect`, device verification script.
3. **Agent registration** — [connect-an-agent.md](connect-an-agent.md) (browser OAuth). Optional for “is FinTether working?”; required to attach Cursor/Codex.

Tell the device skill the gateway **owner origin** (for example `https://localhost:8788` or `https://gw.example.com:8788`) before pairing.

## What “done” looks like

| Check | How |
|---|---|
| Gateway advertises MCP | `scripts/fintether-gateway-verify.sh` (well-known OAuth resource JSON) |
| Device paired and connected | `scripts/fintether-device-verify.sh` (`pairing.json`, connect log line) |
| Audit chain (gateway) | `fintether-cli audit-verify` on gateway audit log (included in gateway verify when CLI is present) |
| End-to-end read | `fs_read` of `hello.txt` — [first-task.md](first-task.md). Controllable script: `scripts/first-task-check.sh` (Linux x86_64, release binaries, scripted client). Manual Cursor check is on that page and is not implied by the script. |

## What agents must **never** do

- Install or require **Rust** / **cargo** / compile-from-source for setup.
- Root **`docker-compose.yml`** and the root e2e image are **legacy token / test harness** only. **Standard owner mode** in Docker uses [`packaging/gateway`](../packaging/gateway/README.md) with host loopback publishes (`127.0.0.1:8788:8788`, `127.0.0.1:8790:8790`); musl tarball / `install-gateway.sh` remains the primary supported production path.
- Set **`FINTETHER_INSECURE_SKIP_CHECKSUM`** or any **`FINTETHER_INSECURE_*`** / **`FINTETHER_ALLOW_UNPINNED_GATEWAY`** flag.
- Pass a **pairing code** on the CLI or in the environment (`fintetherd pair` is TTY-only).
- **`curl | sh`** for `install-gateway.sh` (download, read, then `sudo sh`).
- Silently run **`sudo`**, **`ufw`**, **`certbot`**, or **`xattr -c`** — print commands and wait for the human.
- Overwrite existing **`/etc/fintether/gateway.env`**, TLS PEMs, shell rc, LaunchAgents, or another install’s data directory.
- Omit **`--data-dir`** on `fintetherd` (default is `./fintetherd-data` in the current directory).

## Platform limits at v0.1.2

| Asset | Available | Not available |
|---|---|---|
| Gateway | Linux x64, Linux arm64 | macOS gateway, Windows |
| `fintetherd` | macOS arm64, Linux x64, Windows x64 | Linux arm64, Intel Mac |
| `fintether-cli` | Inside Linux **gateway** tarballs | macOS (use gateway host for `audit-verify`) |

If a platform has no published binary, the skill **stops** and says so. There is **no cargo fallback**.

## Optional: same-machine trial (Linux x64 only)

You may run gateway and device on **one** Linux x64 machine for learning. This is **not** the default two-machine layout. macOS cannot run a release gateway binary in v0.1.2 — there is no same-machine Mac trial with binaries only. On a Mac you can still run the gateway in Docker and `fintetherd` natively. For a developer compile walkthrough, see [standard-quickstart.md](standard-quickstart.md) (Rust required — not an agent path). The supported first read is [first-task.md](first-task.md).

## Rollback

Skills use an **isolated data directory** they create (or a path you assign). Rollback is: stop gateway/device processes the skill started, then remove **only** that directory. Do not delete `/var/lib/fintether` or another user’s Application Support tree unless this install created them and you intend a full uninstall.

## More detail

- Gateway operator guide: [gateway-setup.md](gateway-setup.md)
- Device guide: [fintetherd.md](fintetherd.md)
- Developer source build: [build-from-source.md](build-from-source.md)
- Scripted developer contract test: [standard-quickstart.md](standard-quickstart.md)