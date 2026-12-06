**English** · [简体中文](finshield.zh-Hans.md)

# FinShield and fintetherd

[FinShield](https://github.com/finogeeks/finsafe) is a free security guard for AI tools on your computer. It limits which files, programs and network connections a tool may use, using the operating system's own sandboxing (Seatbelt on macOS; bubblewrap, Landlock and cgroups on Linux). It is a separate product. It is optional, and highly recommended.

**Why use it with FinTether?** FinTether decides *which* commands an agent may call on a device: the entries in `access.toml`. It does not confine *how* a command runs. A workspace entry's `in` is only the starting directory, and a command can reach anything your user account can reach. FinShield is what can confine those commands.

| | `access.toml` alone | With FinShield |
|---|---|---|
| Which commands the agent can call | Only listed entries | Only listed entries |
| Where a command can reach | Anything your user account can | What the FinShield policy allows |
| Network for commands | Not restricted | Per FinShield policy |

**Status on current `main`:** `fintetherd connect` does not yet run `access.toml` entries through FinShield. Until it does, keep entries narrow (named commands over workspaces where you can, and workspace folders you would be comfortable exposing). You can install and check FinShield on the device now with the steps below.

## 1. Get FinShield

### Option A: the version FinTether is tested with (Linux x86_64, macOS arm64)

From your copy of this repository:

```sh
# needs curl and zstd (macOS: brew install zstd; Debian/Ubuntu: sudo apt-get install zstd)
FINSAFE_INSTALL_DIR="$HOME/.local/finshield" bash scripts/install-finsafe.sh
```

The script downloads the version pinned in `scripts/finsafe-release.env`, checks its SHA-256, and copies `finsafe` and its helper programs to that folder. It prints the path to `finsafe`.

### Option B: the latest release

1. Download `finshield-<version>-macos-arm64.tar.zst` or `finshield-<version>-linux-x64.tar.zst` and `SHA256SUMS` from [FinShield releases](https://github.com/finogeeks/finsafe/releases/latest), and check the checksum.
2. Extract with a Zstandard-capable tool (`tar --zstd -xf …` or `zstd -d` then `tar -xf`).
3. Keep the whole folder together. On Linux, `finsafe-helper`, `finsafe-supervisor` and `finsafe-landlock-shim` must stay next to `finsafe`.
4. macOS: if Gatekeeper blocks `finsafe`, open **System Settings → Privacy & Security** and choose **Open Anyway**, only for a file whose checksum you verified.

FinShield's own guide: [Get started with FinShield](https://finshield.finogeeks.club/en/getting-started/install.html).

## 2. Check FinShield works on this computer

```sh
FINSAFE="$HOME/.local/finshield/finsafe"
"$FINSAFE" --version
"$FINSAFE" probe
"$FINSAFE" doctor
```

`doctor` must report **0 errors**. Read every warning. On Linux, FinShield depends on bubblewrap (`sudo apt-get install bubblewrap`), cgroup v2 and kernel support; follow what `doctor` suggests. Some containers and minimal VMs cannot provide this.

## Limits to know

- FinShield is strong hardening, not a guarantee. On macOS, deny rules for files created later and long-running confinement are not fully proven. Keep your folders narrow and your entries few.

## Troubleshooting

| You see | Fix |
|---|---|
| `install-finsafe: zstd required` | Install `zstd` |
| `doctor` reports errors | Follow its suggestions (Linux: bubblewrap, cgroup v2, helper programs present) |
| macOS: "finsafe" cannot be opened | Allow it in **System Settings → Privacy & Security → Open Anyway** |
