**English** · [简体中文](fintetherd.zh-Hans.md)

# fintetherd guide (the device daemon)

`fintetherd` runs on the computer whose files and tools you want an agent to use. It connects **out** to your gateway, so you do not open any ports on the device. It only exposes the folders and commands you choose.

**Supported devices:** macOS on Apple silicon and Linux (x86_64) via `install.sh`. Windows x64 uses `install-windows.ps1` or `install-fintetherd.cmd` (release download + checksum), or the zip’s bundled `install.ps1` after unzip. Guided `pair` / `connect` are still Unix-only. Intel Macs are not supported.

## 1. Install

### Installer script (recommended)

**macOS (Apple silicon)** and **Linux (x86_64)** only. The installer refuses Windows, Intel Macs, and Linux arm64 devices.

Recommended (script and binary from the same release tag):

```sh
VER=0.1.2
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
```

Convenience (tracks `main`, not recommended for production):

```sh
curl -fsSL https://raw.githubusercontent.com/finogeeks/fintether/main/install.sh | sh
```

- **macOS:** installs to `~/Library/Application Support/FinTether/bin` and copies `uninstall-macos.sh` beside it.
- **Linux:** installs to `~/.local/bin` (override with `FINTETHER_INSTALL_DIR`). The gateway installer uses `FINTETHER_PREFIX` instead; setting the wrong variable silently falls back to the default path.
- Checksum verification uses the one `SHA256SUMS` line for your archive (set `FINTETHER_INSECURE_SKIP_CHECKSUM=1` only in emergencies).
- A local `FINTETHER_DOWNLOAD_BASE` directory mirror is checked against the `SHA256SUMS` in that same folder only — trust it only as much as you trust whoever prepared the mirror.
- Optional `--service`: writes a systemd user unit (Linux) or a **staged** LaunchAgent plist under `~/Library/Application Support/FinTether/launchd/` (not `~/Library/LaunchAgents/` until you copy it after pairing).

The installer prints a `PATH` export if needed; it does **not** edit your shell rc files.

### From a release archive manually

1. Download `fintetherd-v<version>-macos-arm64.tar.gz` or `fintetherd-v<version>-linux-x64.tar.gz` and `SHA256SUMS` from the [Releases page](https://github.com/finogeeks/fintether/releases).
2. Verify the archive hash matches its line in `SHA256SUMS` (do not run `sha256sum -c` on the whole file if you only downloaded one archive).
3. **macOS:** `bash packaging/device/macos/install.sh ~/Downloads/fintetherd-v<version>-macos-arm64.tar.gz` (wraps the root `install.sh`).
4. **Linux:** extract and copy `fintetherd` to `~/.local/bin`, or use the installer with a local path: `sh install.sh /path/to/archive.tar.gz`.
5. **Windows (x64):** run `install-fintetherd.cmd` from [Releases](https://github.com/finogeeks/fintether/releases) or `pwsh -NoProfile -File install-windows.ps1` (pins via `FINTETHER_VERSION` or `-Version`). Alternatively download `fintetherd-v<version>-windows-x64.zip`, unzip, then run `pwsh -NoProfile -File install.ps1` (installs to `%LOCALAPPDATA%\FinTether\bin`).

Binaries are **unsigned**. Download from the [Releases page](https://github.com/finogeeks/fintether/releases) or use the [device agent skill](../skills/fintetherd-setup/SKILL.md). [Build from source](build-from-source.md) is for developers only.

### macOS: allow an unsigned download

FinTether binaries are not yet signed or notarized by Apple, so the first run is blocked by Gatekeeper with a message that Apple cannot check the app for malicious software.

1. Run `fintetherd --help` once in Terminal. macOS blocks it; click **Done** (not *Move to Trash*).
2. Open **System Settings → Privacy & Security**. Scroll to **Security**; you will see *"fintetherd" was blocked…*. Click **Open Anyway** and confirm with your password or Touch ID.
3. Run `fintetherd --help` again and choose **Open** if asked. From now on it runs normally.

Only do this for a file whose checksum you verified in step 2 above.

## 2. Pick a home for the device's files

`fintetherd` keeps its identity and settings in a **data directory**. Use one fixed, private folder for everything (pairing, connecting, the background service):

```sh
DATA="$HOME/.local/share/fintetherd"
mkdir -p -m 700 "$DATA" "$DATA/read" "$DATA/write"
```

Always pass `--data-dir "$DATA"`. Without it, `fintetherd` uses `./fintetherd-data` in whatever folder you happen to be in, and a background service would not find the pairing.

What ends up in it:

| File | What it is | Back it up? |
|---|---|---|
| `device.key` | The device's private identity key | Yes, privately |
| `pairing.json` | Which gateway and owner this device belongs to, and the gateway's pinned key | Yes |
| `trusted-gateway-roster.json`, `connection.count` | Connection bookkeeping | No need |
| `owner-wss-audit/events.jsonl` | The device's audit log | Yes |
| `execution-ledger/history.jsonl` | History of approved executions | Optional |
| `policy.json`, `tools.toml` | Your settings (you create these) | Yes |
| `finsafe-policies/` | Generated FinShield wrapper policies (FinShield backend only) | No need |

## 3. Pair the device with your gateway

You need a pairing code: sign in at `https://<your-gateway>/owner`, go to **Devices → Create pairing code**. The code is valid for 15 minutes and works once.

```sh
fintetherd pair --data-dir "$DATA"
```

It asks three questions:

1. `Gateway address:` your owner origin, exactly, for example `https://gw.example.com:8788`.
2. `Pairing code:` paste the code (it is not shown while you type).
3. `This device will be controlled by: … Pair this device? [y/N]:` type `yes` only if that is your account.

You should see `Paired.` Pairing does not connect yet; that is the next step. More about what pairing means: [Pairing and approvals](pairing-and-approvals.md).

`fintetherd pair` options:

| Option | Meaning |
|---|---|
| `--data-dir PATH` | Where to save the device identity. Must be a private (`0700`) folder. Default `./fintetherd-data`. |
| `--execution-backend builtin\|finsafe` | Only checks that FinShield works (a preflight). Nothing is saved; you choose the backend again on `connect`. |
| `--finsafe-bin PATH` | Where the FinShield `finsafe` program is, for that check. |

Rules that protect you: the code is never accepted on the command line or in an environment variable, `pair` needs a real terminal (SSH is fine), and it refuses to run when insecure test variables are set.

## 4. Choose what the device shares

Create a policy file. This one lets agents read, and lets them *request* writes (each write still needs your click):

```sh
printf '%s\n' '{"default":"deny","tiers":{"read":"allow","write":"allow"}}' > "$DATA/policy.json"
chmod 600 "$DATA/policy.json"     # required; connect refuses a policy others can read
echo "hello from my device" > "$DATA/read/hello.txt"
```

| Policy field | Meaning |
|---|---|
| `tiers.read` / `tiers.write` / `tiers.destructive` | For each kind of action: `allow`, `prompt` (always ask the owner), or `deny` |
| `default` | Used for any kind you did not list. Keep it `deny`. |

The file is re-read on every call, so edits apply immediately. Whatever the policy says, **every write still needs your Approve click**.

**Optional: offer your own commands** in `$DATA/tools.toml` (mode `0600`, reloaded automatically):

```toml
[[tools]]
name = "say_hi"
description = "Echo a greeting"
kind = "command"
intent = "read"            # read = runs without approval when reads are allowed; write/destructive = needs approval
command = "/bin/echo"
args_template = ["hi", "{{who}}"]
input_schema = { type = "object", properties = { who = { type = "string" } }, required = ["who"] }
timeout_secs = 30
```

A command marked `intent = "read"` runs **without** asking you, so only mark truly harmless commands as reads. More fields: [developer-guide.md](developer-guide.md).

## 5. Connect and stay connected

```sh
fintetherd connect --data-dir "$DATA" \
  --read-root "$DATA/read" \
  --write-root "$DATA/write" \
  --policy-file "$DATA/policy.json"
```

Expect `Owner-authenticated WSS connected`. The device now shows as online on your owner **Devices** page. If the network drops or the gateway restarts, it reconnects by itself.

### Reconnect after outages (owner-pinned `connect`)

While `fintetherd connect` runs, owner-pinned mode keeps retrying **retryable** transport failures until you stop the process. You do not need a new pairing code when the gateway comes back after a planned restart or a longer outage.

Each retry waits with exponential backoff starting at **250 ms**, doubling per attempt, capped at **15 seconds** (formula: `min(250 × 2^(attempt−1), 15_000)` ms). After a successful session, the attempt counter resets. You may see `Owner-pinned transport interrupted; retrying with fresh proof.` on stdout; the device writes a `transport_retry` audit event with the attempt count.

**Retryable** (examples): connection refused or reset, broken pipe, unexpected EOF, read/write timeouts, WebSocket closed without a clean handshake, HTTP **5xx** on the WebSocket upgrade, and the synthetic `owner transport closed` case used when the link drops mid-session.

**Fatal** (the process exits): TLS or certificate identity errors, pairing or owner context mismatches (`saved pairing context changed`, stale gateway roster), authentication or signature failures (for example `owner mismatch`, `session binding mismatch`, `signature refused`), permission or storage errors on the data directory, and other errors that are not classified as retryable transport.

`fintetherd connect` options:

| Option (environment variable) | Meaning |
|---|---|
| `--data-dir PATH` | The same folder you paired with |
| `--read-root DIR` | The only folder agents can read (`fs_read`). Needs `--policy-file`. |
| `--write-root DIR` | The only folder agents can write (`fs_write`). Needs `--read-root` and `--policy-file`. Every write waits for your approval. |
| `--policy-file FILE` | Your `policy.json` |
| `--execution-backend builtin\|finsafe` (`FINTETHER_EXECUTION_BACKEND`) | `builtin` (default) runs tools directly inside your folders. `finsafe` runs every tool inside FinShield; if FinShield is missing, tools do not run. See [Use FinShield](finshield.md). |
| `--finsafe-bin PATH` (`FINSAFE_BIN`) | Path to FinShield's `finsafe` program |
| `--finsafe-policy-dir PATH` (`FINSAFE_POLICY_DIR`) | Where generated FinShield policies go. Default `<data-dir>/finsafe-policies`. |
| `--environment-policy FILE` | Lets agents prepare managed Python/Node environments on this device. Advanced; not available with FinShield. See [environment-preparation.md](environment-preparation.md). |
| `FINTETHER_TLS_CA_FILE` (environment only) | Your private or test CA file, if the gateway does not use a public certificate. Use it on `pair` and `connect`. |

Without `--read-root` and `--policy-file`, the device connects but offers no file tools.

Paths an agent sends are always relative to your roots. Absolute paths, `..` and symbolic links that lead outside are refused.

## 6. Run it in the background

### Linux (systemd user service)

`~/.config/systemd/user/fintetherd.service`:

```ini
[Unit]
Description=FinTether device daemon
After=network-online.target

[Service]
ExecStart=%h/.local/bin/fintetherd connect \
  --data-dir %h/.local/share/fintetherd \
  --read-root %h/.local/share/fintetherd/read \
  --write-root %h/.local/share/fintetherd/write \
  --policy-file %h/.local/share/fintetherd/policy.json
Restart=on-failure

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

**After pairing**, copy the plist into LaunchAgents (the installer with `--service` leaves a template at `~/Library/Application Support/FinTether/launchd/ai.finaios.fintetherd.plist`). Or save manually as `~/Library/LaunchAgents/ai.finaios.fintetherd.plist`, replacing `YOUR_USER` and the binary path if you installed elsewhere:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>ai.finaios.fintetherd</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/YOUR_USER/Library/Application Support/FinTether/bin/fintetherd</string>
    <string>connect</string>
    <string>--data-dir</string><string>/Users/YOUR_USER/.local/share/fintetherd</string>
    <string>--read-root</string><string>/Users/YOUR_USER/.local/share/fintetherd/read</string>
    <string>--write-root</string><string>/Users/YOUR_USER/.local/share/fintetherd/write</string>
    <string>--policy-file</string><string>/Users/YOUR_USER/.local/share/fintetherd/policy.json</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/Users/YOUR_USER/.local/share/fintetherd/daemon.log</string>
  <key>StandardErrorPath</key><string>/Users/YOUR_USER/.local/share/fintetherd/daemon.err.log</string>
</dict>
</plist>
```

```sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/ai.finaios.fintetherd.plist
launchctl enable "gui/$(id -u)/ai.finaios.fintetherd"
```

For a private CA, add an `EnvironmentVariables` dictionary with `FINTETHER_TLS_CA_FILE`.

## 7. Other commands

| Command | What it does |
|---|---|
| `fintetherd diagnose` | Read-only connection and authentication diagnostics per layer (stable codes, optional redacted export). Does not pair or change `pairing.json`. See [connection-diagnostics.md](connection-diagnostics.md). |
| `fintetherd env …` | Prepare and check language runtimes on this device (`prepare`, `list`, `check`, `register`, `catalog`). Used with `--environment-policy`. See `fintetherd env --help`. |
| `fintetherd --version` | **Planned for a later release.** Not available yet. |
| `fintetherd update` | **Planned for a later release.** Until then, see [Updating](updating.md). |

**Ignore the options shown by plain `fintetherd --help`** (`--gateway-ws`, `--key-file`, `--sandbox-root`, `--approval-mode`, `--device-token-file`, `--demo`, …). They belong to the old developer-only legacy token mode. Use `fintetherd pair --help` and `fintetherd connect --help` instead.

## Troubleshooting

| You see | Fix |
|---|---|
| `guided pairing is not supported on this platform yet` | You are on Windows. Use a Mac or Linux device for now. |
| Certificate / TLS error on `pair` or `connect` | Set `FINTETHER_TLS_CA_FILE` if your gateway uses a private CA; check the address matches the owner origin |
| Pairing code rejected | Codes last 15 minutes and work once. Create a new one. |
| `connect` refuses the policy file | `chmod 600 "$DATA/policy.json"` |
| Connected, but agents see no files | You did not pass `--read-root` and `--policy-file` |
| `owner execution backend unavailable; no fallback` | FinShield backend selected but `finsafe` is missing or broken. See [Use FinShield](finshield.md#troubleshooting). |
| Device behind a company proxy cannot pair | `fintetherd pair` connects directly and ignores `HTTP(S)_PROXY`. The device needs direct outbound access to the gateway port. |
| `Owner-pinned transport interrupted; retrying with fresh proof.` repeating | Expected while the gateway is down or unreachable. Wait for the gateway; backoff is capped at 15 s. If it never connects, check TLS, DNS, and that pairing was not changed on disk. |
| `owner-mode secure connection refused` after a long outage on an old binary | **v0.1.1** stopped after a fixed transport retry limit; **v0.1.2** keeps retrying with capped backoff. Install the current release if you still run an older `fintetherd`. |
