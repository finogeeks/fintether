---
name: fintetherd-setup
description: Build fintetherd from current main on macOS or Linux, have the human run the interactive `fintetherd install` (gateway address, code, workspace and/or named commands), then keep `fintetherd connect` running.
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

Before install, ask the human which of these they want, and which folders or commands:

- **Workspace** (`1`): any command line, starting in folders they name (for example `~/code/app`). Good for builds and tests. Tell them plainly: `in` is a starting directory, not a confinement wall; a command can reach anything their user account can. FinShield, a separate product, can confine commands.
- **Named commands** (`2`): one exact argv each, for example `make,build`.
- **Both** (`3`).

## 4. Install (must pause: the human runs it)

The human needs the code: the **sign-in code** shown on their agent's sign-in page (agent's first device), or a **binding code** the agent minted (a later device). For OAuth clients such as Hermes, they should finish install within about one minute while the sign-in page stays open. Tell the human to run, in a real terminal (SSH is fine):

```sh
fintetherd install --data-dir "$FINTETHER_DATA_DIR"
# private CA: FINTETHER_TLS_CA_FILE=/path/to/ca.pem fintetherd install --data-dir "$FINTETHER_DATA_DIR"
```

It asks for the gateway address, the code (hidden), the access choice and its details, the workspace warning (if any), and `Bind this device to that agent? [y/N]`. The human says yes only for their own agent and a sign-in they started. Resume after it prints `Bound. Allow-list written.` and `access.toml` exists.

If install says the agent already uses another device, the human needs a binding code from the agent, or should run `fintetherd approve-signin` on the bound device instead.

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

- Change what the agent may run: edit `$FINTETHER_DATA_DIR/access.toml` (with the human). The next call reads it again.
- Approve a new sign-in for the same agent: the human runs `fintetherd approve-signin --data-dir "$FINTETHER_DATA_DIR"` and types the code from the agent's sign-in page.

## Rollback

Stop `fintetherd connect`. Remove the data folder only if this skill created it and the human confirms.
