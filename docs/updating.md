**English** · [简体中文](updating.zh-Hans.md)

# Updating FinTether

Updating means replacing the program file and restarting it. Your data folders stay as they are, so **devices stay bound and their `access.toml` stays as you wrote it**.

For a **release install**, update by pinning the new version and re-running the same install script (`install.sh` on devices, `install-gateway.sh` on the gateway). Your data folders stay in place; you do not need to run `fintetherd install` again for a routine version bump ([below](#update-fintetherd-on-a-device)). `fintetherd`, the gateway and `fintether-cli` have no `--version` or `update` command yet. If you build from `main`, pull and rebuild ([build from source](build-from-source.md)).

## Before you update

- Back up the gateway's data folder and each device's data folder.
- Update the gateway first, then the devices.

## Update the gateway

**Release install (Linux):**

```sh
sudo systemctl stop fintether-gateway
sudo cp -a /var/lib/fintether/gateway-data /var/lib/fintether/gateway-data.bak   # backup
sudo env FINTETHER_VERSION=0.2.0 sh install-gateway.sh   # download install-gateway.sh + SHA256SUMS from the target release page first
sudo systemctl start fintether-gateway
journalctl -u fintether-gateway -n 20
```

**Build from source:**

```sh
git pull && cargo build --release --locked -p fintether-server -p fintether-cli --bins
sudo systemctl stop fintether-gateway
sudo cp -a /var/lib/fintether/gateway-data /var/lib/fintether/gateway-data.bak   # backup
sudo install -m 755 target/release/fintether-gateway target/release/fintether-cli /usr/local/bin/
sudo systemctl start fintether-gateway
journalctl -u fintether-gateway -n 20
```

Docker on a Mac: load the newer release `*.docker.tar`, or `docker compose -f packaging/gateway/docker-compose.yml up -d --build` after `git pull`, keeping the data volume.

Connected devices drop for a moment and reconnect by themselves.

## Update fintetherd on a device

**Release install:**

```sh
VER=0.2.0
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
```

**Build from source:**

```sh
git pull && cargo build --release --locked -p fintetherd --bins
```

**Linux (systemd user service)**

```sh
systemctl --user stop fintetherd
install -m 755 target/release/fintetherd ~/.local/bin/fintetherd
systemctl --user start fintetherd
journalctl --user -u fintetherd -n 20
```

**macOS (launchd)**

```sh
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/ai.finaios.fintetherd.plist
install -m 755 target/release/fintetherd ~/.local/bin/fintetherd
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/ai.finaios.fintetherd.plist
```

Do **not** run `fintetherd install` again and do not delete the data folder; the existing bind keeps working.

**Coming from v0.2.0 or earlier:** the device now uses `access.toml` only while it matches what you approved, and an older install has no approval on record. After the update, `fintetherd connect` stops with `access.toml does not match the allow-list you approved`. Read the file, then approve it once at a terminal and start the service again:

```sh
fintetherd approve-access --data-dir ~/.fintether
```

Commands also stop inheriting the environment of `fintetherd`. If an entry relied on a variable outside the base set (`PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LANGUAGE`, `TZ`, `TERM`, `TMPDIR`, `LC_*`), name it in that entry's `env` list before you approve.

## Updating FinShield

Replace the whole FinShield folder with the new version (keep the helper programs together) and run `finsafe doctor`.
