---
name: fintetherd-setup
description: Install fintetherd from the published v0.2.0 release on macOS or Linux, have the human run the interactive `fintetherd install` (gateway address, sign-in or binding code, workspace and/or named commands), then keep `fintetherd connect` running.
platforms:
  - macos
  - linux
---

# FinTether device setup (`fintetherd`)

You are on the **device**: the Mac or Linux computer whose files and tools the human's agent will use. The gateway may be this machine or another one. Ask the human for the gateway **origin** (for example `https://gw.example.com:8788`) and, for a private CA, the path to its `ca.pem`.

Human overview: [docs/agent-setup.md](../../docs/agent-setup.md). Detail: [docs/fintetherd.md](../../docs/fintetherd.md).

Standard **v0.2.0** is published. Install with the release `install.sh`; pin `FINTETHER_VERSION=0.2.0` and script tag `v0.2.0`.

## Forbidden

- Typing, pasting, or passing a sign-in or binding code. `fintetherd install` and `approve-signin` read the code only from a real terminal and refuse it in argv or the environment.
- Answering the install prompts for the human, including the workspace warning and the bind confirmation.
- Any `FINTETHER_INSECURE_*` variable, or turning off certificate checks.
- Reusing a data folder that already has `pairing.json`, unless the human asked.
- Editing shell rc files, LaunchAgents, or system paths without the human's consent.
- Windows: not part of Standard. Stop and say so.

## 1. Install

```sh
VER=0.2.0
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
```

The installer places `fintetherd` on the user's PATH (`~/.local/bin` on Linux, Application Support on macOS).

## 2. Data folder

```sh
export FINTETHER_DATA_DIR="${FINTETHER_DATA_DIR:-$HOME/.fintether}"
mkdir -p -m 700 "$FINTETHER_DATA_DIR"
```

Always pass `--data-dir "$FINTETHER_DATA_DIR"`.

## 3. Help the human decide what the agent may run

Load [skills/fintetherd-access/SKILL.md](../fintetherd-access/SKILL.md) and interview the human **before** install: which jobs the remote agent should do on this computer, which folders, which exact commands, and whether workspace access is really needed. Map their answers to install choices:

- **Workspace** (`1`): any command line, starting in folders they name (for example `~/code/app`). Good for builds and tests when named commands are not enough.
- **Named commands** (`2`): one exact argv each, for example `make,build`.
- **Both** (`3`).

Use the access skill for risks, `access.toml` examples, and field rules grounded in the parser.

## 4. Install (must pause: the human runs it)

**First device:** the human starts agent sign-in at `https://<gateway>/mcp` first so the sign-in page shows a one-time **sign-in code** (10-minute lifetime). They leave that page open. Finishing `fintetherd install` with that code completes the sign-in and is when the agent receives its access token. While the page stays open, they should finish install within about one minute — a separate, shorter window.

**Second or later device:** do **not** start a new sign-in or use a sign-in code on the new machine. Mint a **binding code** with `POST /v1/device-binding-codes` and `Authorization: Bearer <access_token>` (HTTP / `curl` — not MCP chat; the MCP server only offers `list_devices` and `call_device_tool`). Token source: `$TOKEN` from a local OAuth trial, or the access token held by the MCP client after sign-in — same HTTP call either way ([docs/pairing-and-approvals.md](../../docs/pairing-and-approvals.md#add-another-computer)).

Tell the human to run, in a real terminal (SSH is fine):

```sh
fintetherd install --data-dir "$FINTETHER_DATA_DIR"
# private CA: FINTETHER_TLS_CA_FILE=/path/to/ca.pem fintetherd install --data-dir "$FINTETHER_DATA_DIR"
```

It asks for the gateway address, the code (hidden), the access choice and its details, the workspace warning (if any), and `Bind this device to that agent? [y/N]`. The human says yes only for their own agent and a sign-in they started. Resume after it prints `Bound. Allow-list written.` and `access.toml` exists.

If install says the agent already uses another device, the human used a sign-in code on a second computer. They need a binding code minted with `POST /v1/device-binding-codes` (not MCP chat), or — only for a new OAuth session, not adding a device — `fintetherd approve-signin` on a computer already bound to that agent.

## 5. Connect

```sh
fintetherd connect --data-dir "$FINTETHER_DATA_DIR"
# private CA: prefix FINTETHER_TLS_CA_FILE=/path/to/ca.pem
```

Keep it running. For a background service, print the systemd user unit or launchd plist from [fintetherd § 5](../../docs/fintetherd.md#5-run-it-in-the-background) and wait for the human to install it.

## 6. Verify

- `access.toml` and `pairing.json` exist in the data folder (mode `0600`). Do not print `pairing.json`; it holds the device token.
- The human's agent calls `list_devices` and sees this device with `status: online`, then calls one entry ([docs/first-task.md](../../docs/first-task.md)).

## Later

- Change what the agent may run: follow [skills/fintetherd-access/SKILL.md](../fintetherd-access/SKILL.md) (draft, owner approval, backup, mode `0600`). The device re-reads `access.toml` on every call and refuses an edited file until the human runs `fintetherd approve-access --data-dir "$FINTETHER_DATA_DIR"` at a terminal. Never answer that prompt for them.
- Add another computer for the same agent: mint a binding code with HTTP `POST /v1/device-binding-codes` and the agent's access token; the human runs `fintetherd install` on the new machine with that code. Do not start a new agent sign-in for this ([pairing-and-approvals](../../docs/pairing-and-approvals.md#add-another-computer)).
- Approve a new OAuth sign-in for the same agent (not a new device): the human runs `fintetherd approve-signin --data-dir "$FINTETHER_DATA_DIR"` on this bound computer and types the sign-in code from the agent's sign-in page.

## Rollback

Stop `fintetherd connect`. Remove the data folder only if this skill created it and the human confirms.
