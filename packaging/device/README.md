# Device daemon install scripts

User-local installers for an **unsigned** `fintetherd` release archive. For downloads from GitHub, use the repository root script:

```sh
curl -fsSL https://raw.githubusercontent.com/finogeeks/fintether/main/install.sh | sh
```

| OS | Scripts | Archive | Status |
|----|---------|---------|--------|
| macOS **Apple silicon (arm64)** | [macos/install.sh](macos/install.sh) (local archive wrapper), root [install.sh](../../install.sh) | `fintetherd-v<ver>-macos-arm64.tar.gz` | Supported |
| Linux **x86_64** | root [install.sh](../../install.sh) | `fintetherd-v<ver>-linux-x64.tar.gz` | Supported |
| Windows **x64 (AMD64)** | `install.ps1` / `uninstall.ps1` **inside** the zip; release also ships `install-windows.ps1` and `install-fintetherd.cmd` (FinSafe-style bootstrap) | `fintetherd-v<ver>-windows-x64.zip` | Supported |

Not supported as device installs: macOS Intel (x86_64), Windows ARM64, **Linux arm64** (the Unix installer exits with a clear message). Guided `pair` / `connect` on Windows is not supported yet.

## Behaviour

- Installs to a per-user folder: `~/Library/Application Support/FinTether/bin` (macOS) or `~/.local/bin` (Linux). No `sudo`.
- Does **not** enable a background service unless you pass `--service` (files are written only).
- **macOS:** copies `uninstall-macos.sh` under `~/Library/Application Support/FinTether/`.
- Uninstall removes installer-managed files only; enrollment data under `~/.local/share/fintetherd` is kept.
- Checksum verification uses one line from `SHA256SUMS` per downloaded archive.

## Usage

```bash
# curl|sh (release)
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v0.2.0/install.sh" | env FINTETHER_VERSION=0.2.0 sh

# local archive (macOS)
bash packaging/device/macos/install.sh /path/to/fintetherd-v<ver>-macos-arm64.tar.gz
bash "$HOME/Library/Application Support/FinTether/uninstall-macos.sh"
```

```powershell
# Windows x64 — download installer (recommended; like curl|sh on Unix):
pwsh -NoProfile -File https://raw.githubusercontent.com/finogeeks/fintether/v0.2.0/install-windows.ps1
# Or double-click install-fintetherd.cmd from the release page.

# After you have the zip: unzip, then:
pwsh -NoProfile -File install.ps1
# Or from the zip file:
pwsh -NoProfile -File install.ps1 -ArchivePath C:\path\fintetherd-v<ver>-windows-x64.zip
pwsh -NoProfile -File "$env:LOCALAPPDATA\FinTether\uninstall-windows.ps1"
```

## Install smoke (local, isolated home)

```bash
bash scripts/packaging-install-smoke-macos.sh [path/to/fintetherd-v<ver>-macos-arm64.tar.gz]
```

Offline harness: `bash scripts/tests/test_install_scripts.sh`.

**Unsigned / unnotarized:** macOS Gatekeeper may block until you allow the binary in System Settings (see [docs/fintetherd.md](../../docs/fintetherd.md)).
