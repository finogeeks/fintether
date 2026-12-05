**English** · [简体中文](updating.zh-Hans.md)

# Updating FinTether

Updating means replacing the program file and restarting it. Your data folders stay as they are, so **devices stay paired and agents stay signed in**.

> **Planned for a later release:** `fintetherd --version` (installed device version) and `fintetherd update` (check and install a newer `fintetherd`). The gateway and `fintether-cli` also have no `--version` flag yet. Until those ship, update by hand as below.

## Before you update

- Read the release notes on the [Releases page](https://github.com/finogeeks/fintether/releases).
- Back up the gateway's data folder and the device's data folder.
- Update the gateway first, then the devices, unless the release notes say otherwise.

## Update the gateway

```sh
sudo systemctl stop fintether-gateway
sudo cp /var/lib/fintether/gateway-data /var/lib/fintether/gateway-data.bak -a   # backup
sudo install -m 755 fintether-gateway fintether-cli /usr/local/bin/
sudo systemctl start fintether-gateway
journalctl -u fintether-gateway -n 20
```

Connected devices drop for a moment and reconnect by themselves.

## Update fintetherd on a device

Get the new `fintetherd` (from a release archive, checksum-verified, or by [building from source](build-from-source.md)), then:

**Linux (systemd user service)**

```sh
systemctl --user stop fintetherd
install -m 755 fintetherd ~/.local/bin/fintetherd
systemctl --user start fintetherd
journalctl --user -u fintetherd -n 20     # expect "Owner-authenticated WSS connected"
```

**macOS (launchd)**

```sh
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/ai.finaios.fintetherd.plist
VER=<version>
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
# or local archive: bash packaging/device/macos/install.sh ~/Downloads/fintetherd-v<version>-macos-arm64.tar.gz
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/ai.finaios.fintetherd.plist
```

A newly downloaded binary may need the Gatekeeper **Open Anyway** step again ([how](fintetherd.md#macos-allow-an-unsigned-download)).

Do **not** run `fintetherd pair` again and do not delete the data folder; the existing pairing keeps working.

## When the gateway asks for a newer device

If a gateway needs a newer `fintetherd`, the old device is refused with `upgrade_required` and your owner pages show an upgrade notice. FinTether never downloads or installs software on its own; update the device as above.

## Updating FinShield

Stop `fintetherd`, replace the whole FinShield folder with the new version (keep the helper programs together), run `finsafe doctor`, then start `fintetherd` again.
