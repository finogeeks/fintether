**English** · [简体中文](fintetherd.zh-Hans.md)

# fintetherd guide (the device daemon)

`fintetherd` runs on the computer whose files and tools you want an agent to use. It holds the allow-list (`access.toml`) and connects **out** to your gateway, so you do not open any ports on the device. The agent can run only the entries you list.

**Supported devices:** macOS and Linux. Windows is not part of Standard yet.

## 1. Get `fintetherd`

Install from **Standard v0.4.0** (macOS arm64 or Linux x64):

```sh
VER=0.4.0
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
```

The installer verifies the archive against `SHA256SUMS` from the same tag. To build from source instead: [build from source](build-from-source.md).

## 2. Pick a data folder

`fintetherd` keeps its identity, its bind and `access.toml` in one private **data folder**. Use the same folder for every command and for the background service:

```sh
mkdir -p -m 700 ~/.fintether
```

Always pass `--data-dir`. Without it, `fintetherd` uses `./fintetherd-data` in whatever folder you happen to be in.

| File | What it is | Back it up? |
|---|---|---|
| `device.key` | The device's private identity key | Yes, privately |
| `pairing.json` | Which gateway and agent this device is bound to, and its device token | Yes, privately |
| `access.toml` | Your allow-list (mode `0600`) | Yes |

## 3. Install: bind to an agent and write `access.toml`

You need the gateway address and a code: the **sign-in code** from the agent's sign-in page (the agent's first device), or a **binding code** the agent minted (any later device). In a real terminal (SSH is fine):

```sh
fintetherd install --data-dir ~/.fintether
# or: fintetherd install --data-dir ~/.fintether --name "Office Mac"
```

| Prompt | What to type |
|---|---|
| `Gateway address:` | The gateway origin, exactly, for example `https://gw.example.com:8788` |
| `Name this device [hostname]:` | A display name (stored as `display_name` in `list_devices`). Enter accepts the suggested hostname. Or pass `--name` on the command line (required when stdin is not a TTY). |
| `Binding or sign-in code:` | The code (hidden while you type) |
| `Access: 1 workspace, 2 named commands, 3 both:` | Your choice |
| Workspace: name, description, folders, timeout | For example `app_workspace`, `Build and test my app`, `~/code/app`, Enter for `30m` |
| Named command: name, description, argv, starting directory, timeout, placeholders | For example `build_app`, `Build my app`, `make,build`, `~/code/app` |
| `Continue with this workspace? [y/N]:` | Shown once if you chose a workspace, after this warning: `in` is the starting directory, not a confinement wall; a command can still reach anything this user account can reach; FinShield, a separate product, can confine commands |
| `Bind this device to that agent? [y/N]:` | `yes` only if the agent and `client_id` shown are yours, and you started that sign-in |

You should see `Bound. Allow-list written. Run fintetherd connect to stay available.`

Install refuses a code on the command line or in an environment variable, needs a real terminal, and refuses a data folder that is already bound (`already paired`). If the agent already has a device, a sign-in code is refused here; use a binding code, or `approve-signin` on the bound device.

Private or self-signed CA: `FINTETHER_TLS_CA_FILE=/path/to/ca.pem fintetherd install …`. There is no skip-verify option.

### Rename the display name

On the device only (not on the gateway):

```sh
fintetherd rename --name "Lab Mac" --data-dir ~/.fintether
```

This updates `device_profile.json` immediately. Restart `fintetherd connect` so the next hello publishes the name to the gateway. `device_id` does not change. If the name is still the leftover default `device`, `connect` prints a hint to run `rename` and still connects.

## 4. `access.toml`

Each `[[allow]]` entry is one tool the agent can call on this device. There is no built-in tool list.

```toml
# Named command: one exact argv
[[allow]]
name = "build_app"
description = "Build my app"
run = ["make", "build"]
in = "~/code/app"
timeout = "30m"

# Named command with an argument the agent fills in
[[allow]]
name = "search_notes"
description = "Search my notes"
run = ["rg", "{query}"]
in = "~/Notes"
args = { query = "text to search for" }

# Workspace: the agent supplies the command line
[[allow]]
name = "app_workspace"
description = "Build, test and edit my app"
shell = true
in = ["~/code/app"]
timeout = "30m"
```

Computer use is a third kind of entry. You name the installed program and the actions it may perform (`screenshot`, `click`, `type`, `key`). The agent calls `{name}_{action}` and cannot choose the program or pass a shell command. `install` does not write this entry; add it here, then run `approve-access`. One call runs one action and then stops the program. A screenshot comes back as an image (PNG or JPEG, at most 8 MiB). List `DISPLAY` in `env` when the program needs the graphical session. These entries are not run through FinShield. Install steps for [usecomputer](https://github.com/remorses/usecomputer) and [open-computer-use](https://github.com/opensymph/open-computer-use): [Remote computer use](computer-use.md).

```toml
[[allow]]
name = "desk"
description = "This screen"
program = "/usr/local/bin/usecomputer"
actions = ["screenshot", "click", "type", "key"]
env = ["DISPLAY"]
timeout = "30s"

[allow.argv]
screenshot = ["screenshot", "{output}", "--json"]
click = ["click", "-x", "{x}", "-y", "{y}"]
type = ["type", "{text}"]
key = ["press", "{key}"]
```

- Listed entries run when called, including while you are away. A name that is not in the file is refused on the device. The entry name of a computer-use block is not itself a tool; the agent calls `desk_screenshot` and the other `{name}_{action}` tools.
- A workspace call passes `args.command` (run with `/bin/sh -c`) and, optionally, `args.cwd`, which must be one of the entry's `in` folders.
- Without FinShield, `in` is a starting directory, not a confinement wall. Started with FinShield, `connect` confines each command to its entry's folders and turns the network off unless the entry sets `network = true`: [FinShield and fintetherd](finshield.md).
- Each run stops at its `timeout` (default `30m`, at most `24h`). stdout and stderr stream to the agent; the exit code comes at the end. When a run ends, the device also stops any background processes it started. A run also stops when the agent stops waiting for it or the bind is revoked.
- A command does not inherit the environment of `fintetherd`. It gets a short base set (`PATH`, `HOME`, `LANG` and a few more) plus the names the entry lists in `env`.
- A value the agent fills in cannot start with `-` when the placeholder is a whole argument, so it cannot turn into an option of your command.
- The file is read again on every call, and used only while it matches what you approved. After an edit, run `fintetherd approve-access --data-dir ~/.fintether`: it shows what each entry allows and asks for a yes. Until then calls are refused with `access_file_changed`. No gateway visit is needed.
- Calls are recorded in `standard-audit/events.jsonl` in the data folder: which entry ran, when, and how it ended. A computer-use record also has the action and the image length (`image_bytes`). Command lines, output and screenshots are not recorded.

All fields and limits: [Standard contract § Allow-list file](standard-contract.md#allow-list-file).

## 5. Run it in the background

First try it in the foreground:

```sh
fintetherd connect --data-dir ~/.fintether
```

Leave it running while the agent works. If the network drops or the gateway restarts, it reconnects by itself. While it is not running, the device shows as `offline` and calls fail right away.

### Linux (systemd user service)

`~/.config/systemd/user/fintetherd.service`:

```ini
[Unit]
Description=FinTether device daemon
After=network-online.target

[Service]
ExecStart=%h/.local/bin/fintetherd connect --data-dir %h/.fintether
Restart=on-failure
# Environment=FINTETHER_TLS_CA_FILE=%h/.fintether/ca.pem

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now fintetherd
loginctl enable-linger "$USER"      # keep running after you log out
journalctl --user -u fintetherd -f
```

### macOS (launchd)

Save as `~/Library/LaunchAgents/ai.finaios.fintetherd.plist`, replacing `YOUR_USER` and the binary path:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>ai.finaios.fintetherd</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/YOUR_USER/.local/bin/fintetherd</string>
    <string>connect</string>
    <string>--data-dir</string><string>/Users/YOUR_USER/.fintether</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/Users/YOUR_USER/.fintether/daemon.log</string>
  <key>StandardErrorPath</key><string>/Users/YOUR_USER/.fintether/daemon.err.log</string>
</dict>
</plist>
```

```sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/ai.finaios.fintetherd.plist
launchctl enable "gui/$(id -u)/ai.finaios.fintetherd"
```

For a private CA, add an `EnvironmentVariables` dictionary with `FINTETHER_TLS_CA_FILE`.

## 6. Approve a new sign-in

When an agent this device is bound to signs in again, its sign-in page shows a code. Approve it here:

```sh
fintetherd approve-signin --data-dir ~/.fintether
```

It shows the agent and how many devices it can reach, and asks `Approve this sign-in? [y/N]:`. An approved sign-in reaches all of that agent's devices, each within its own `access.toml`. More: [Devices, sign-ins and revocation](pairing-and-approvals.md).

## Commands

| Command | What it does |
|---|---|
| `fintetherd install [--data-dir PATH] [--name DISPLAY_NAME]` | Bind this device to an agent and write `access.toml` |
| `fintetherd rename --name DISPLAY_NAME [--data-dir PATH]` | Change this device's display name locally |
| `fintetherd connect [--data-dir PATH] [--execution-backend finsafe --finsafe-bin PATH]` | Connect to the gateway and stay connected. With the FinShield options, confine every command |
| `fintetherd approve-access [--data-dir PATH]` | Show what `access.toml` allows and approve it after an edit |
| `fintetherd approve-signin [--data-dir PATH]` | Approve a new sign-in for the agent this device is bound to |
| `fintetherd enroll-owner-grant-key --signer-id ID --public-key HEX [--data-dir PATH]` | Store the owner page's Ed25519 public key. Later writes need that key's signature. Requires a terminal and the exact line `enroll`. A password does not replace the signature |
| `fintetherd device-posture [--data-dir PATH]` | Print this device's key, enrolled owner signer, and the plaintext-payload disclosure |
| `fintetherd hardware-device-key [--data-dir PATH]` | Print that no hardware-backed device key is enrolled. The live key stays `device.key` |

`install` accepts `--name` in addition to `--data-dir`. `rename` requires `--name` and `--data-dir`. `approve-access` and `approve-signin` only take `--data-dir`. `enroll-owner-grant-key` requires `--signer-id` and `--public-key`. Other options on `fintetherd --help` belong to an older developer mode and are not part of this setup.

## Troubleshooting

| You see | Fix |
|---|---|
| Certificate / TLS error | Set `FINTETHER_TLS_CA_FILE` if the gateway uses a private CA, and check that the address matches the gateway origin and the certificate name |
| `install requires an interactive terminal` | Run it in a real terminal (SSH is fine), not from a script |
| `already paired` | That data folder is already bound. Use a new, empty `--data-dir` |
| The agent already uses another device | Use a binding code from the agent, or `approve-signin` on the bound device |
| Code rejected | Codes last 10 minutes and work once. Get a new one |
| `access.toml is missing` on `connect` | Run `fintetherd install` with this `--data-dir` first |
| The agent gets `access_file_invalid` | `access.toml` does not parse. Fix it ([fields](standard-contract.md#allow-list-file)) |
| The agent gets `not_allowed` | The name is not in `access.toml` |
| `access.toml does not match the allow-list you approved` on `connect`, or the agent gets `access_file_changed` | The file changed since you approved it, or the device was installed before approvals existed. Review the file, then run `fintetherd approve-access` with this `--data-dir` |
| `FinShield could not confine a test command` on `connect` | [FinShield troubleshooting](finshield.md#troubleshooting) |
| Device behind a company proxy cannot connect | `fintetherd` connects directly and ignores `HTTP(S)_PROXY`. The device needs direct outbound access to the gateway port |
