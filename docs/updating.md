**English** · [简体中文](updating.zh-Hans.md)

# Updating FinTether

Updating means replacing the program file and restarting it. Your data folders stay as they are, so **devices stay bound and their `access.toml` stays as you wrote it**.

A Standard release has not been published yet, so an update means pulling current `main` and building again ([build from source](build-from-source.md)). `fintetherd`, the gateway and `fintether-cli` have no `--version` or `update` command yet.

## Before you update

- Back up the gateway's data folder and each device's data folder.
- Update the gateway first, then the devices.

## Update the gateway

```sh
git pull && cargo build --release --locked -p fintether-server -p fintether-cli --bins
sudo systemctl stop fintether-gateway
sudo cp -a /var/lib/fintether/gateway-data /var/lib/fintether/gateway-data.bak   # backup
sudo install -m 755 target/release/fintether-gateway target/release/fintether-cli /usr/local/bin/
sudo systemctl start fintether-gateway
journalctl -u fintether-gateway -n 20
```

Docker on a Mac: `docker compose -f packaging/gateway/docker-compose.yml up -d --build` after `git pull` rebuilds and restarts it, keeping the data volume.

Connected devices drop for a moment and reconnect by themselves.

## Update fintetherd on a device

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

## Updating FinShield

Replace the whole FinShield folder with the new version (keep the helper programs together) and run `finsafe doctor`.
