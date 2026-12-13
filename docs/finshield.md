**English** · [简体中文](finshield.zh-Hans.md)

# FinShield and fintetherd

[FinShield](https://github.com/finogeeks/finsafe) is a free security guard for AI tools on your computer. It limits which files, programs and network connections a tool may use, using the operating system's own sandboxing (Seatbelt on macOS; bubblewrap, Landlock and cgroups on Linux). It is a separate product. It is optional, and highly recommended.

**Why use it with FinTether?** FinTether decides *which* commands an agent may call on a device: the entries in `access.toml`. By itself it does not confine *how* a command runs. A workspace entry's `in` is only the starting directory, and a command can reach anything your user account can reach, including `access.toml` and the device's own token. FinShield is what confines those commands.

| | `access.toml` alone | With FinShield |
|---|---|---|
| Which commands the agent can call | Only listed entries | Only listed entries |
| Where a command can write | Anything your user account can | The entry's `in` folders and its `write` folders |
| What a command can read | Anything your user account can | System folders, the entry's folders and, on Linux, the rest of the top-level tree that holds them. Never the device data folder |
| Network for commands | Not restricted | Off unless the entry sets `network = true` |
| The device's token, key and allow-list | Readable and writable by a workspace command | Out of reach |

**Status:** `fintetherd connect --execution-backend finsafe` runs named commands and workspace entries through FinShield. It is tested on Linux x86_64 against FinShield 0.11.48 (the pinned version) and 0.11.90. It has not been run on macOS yet; there, `connect` refuses to start if its start-up test shows a command can still reach the data folder. Without the flag, commands run unconfined and `connect` says so. Computer-use entries are not run through FinShield. Whether a confined process can capture the screen and send input has not been tested. With the flag, those calls return `confinement_failed` and start nothing.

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

On the Linux machines FinTether is tested on (Ubuntu), FinShield also needed these three things before it would start a command. Your distribution may already provide some of them.

```sh
# 1. The two helper programs run as root.
sudo chown root:root "$HOME/.local/finshield/finsafe-helper" "$HOME/.local/finshield/finsafe-supervisor"
sudo chmod 4755 "$HOME/.local/finshield/finsafe-helper" "$HOME/.local/finshield/finsafe-supervisor"

# 2. A control group your account may manage. It is gone after a reboot; repeat it at start-up.
bash scripts/prepare-linux-cgroup-finsafe.sh

# 3. Tell FinShield where that control group is, in the environment `fintetherd` starts with.
export FINSAFE_HELPER_ALLOWED_CGROUP_ROOT=/sys/fs/cgroup/finsafe.slice
```

`finsafe` itself must stay owned by your account, must not be a symbolic link, and must not be writable by other users. `fintetherd` refuses it otherwise.

## 3. Run `fintetherd` with FinShield

```sh
fintetherd connect --data-dir ~/.fintether \
  --execution-backend finsafe --finsafe-bin "$HOME/.local/finshield/finsafe"
```

`FINTETHER_EXECUTION_BACKEND=finsafe` and `FINSAFE_BIN` do the same from the environment, which suits a background service. `connect` prints `Commands run confined by FinShield <version>.` when it is ready.

Before the device goes online, `connect` runs one test command through FinShield. The command tries to read `access.toml`, tries to create a file in the data folder, writes in its own folder, and exits with a known code. If either attempt gets through, or the write or the exit code does not come back as expected, `connect` stops with `FinShield could not confine a test command, so this device will not start`. It does not fall back to unconfined commands.

Per entry in `access.toml` you can widen the default:

```toml
[[allow]]
name = "app_workspace"
description = "Build, test and edit my app"
shell = true
in = ["~/code/app"]
network = true                 # default: no network
read = ["~/reference-data"]    # extra folders the command may read
write = ["~/.cache/app-build"] # extra folders the command may read and write
env = ["CARGO_HOME"]           # extra environment variables passed on
```

After an edit, run `fintetherd approve-access` ([Standard path § Device](standard-path.md#3-device)).

The agent can see the result: each tool in `list_devices` has `confined: true` and its `network` setting. The device's audit log (`<data-dir>/standard-audit/events.jsonl`) records the confinement and the FinShield version at start and for every call.

## Limits to know

- FinShield is strong hardening, not a guarantee. Keep your folders narrow and your entries few.
- **macOS is not verified for this path.** FinTether's FinShield tests for `access.toml` entries run on Linux. Earlier probes on macOS found that deny rules did not cover files created later, and that some system files stayed readable.
- **Reading is wider than writing on Linux.** A confined command can read the top-level tree that holds its writable folder. With `in = ["~/code/app"]` that is the rest of `/home`, apart from the device data folder and the credential folders FinShield hides by itself (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gh`, `~/.netrc`, Docker and browser profiles, among others). Put a workspace on its own top-level folder, for example `/srv/app`, if that matters to you.
- **`.env` files at the top of a workspace are hidden.** FinShield hides `.env`, `.env.local` and `.env.production` at the top of each writable folder from the command. The same names in subfolders stay readable. To do this it creates the missing ones as empty files and changes the folder's mode while the command runs; `fintetherd` removes those empty files and restores the mode afterwards.
- **Two entries with the same folder share it.** There is no isolation between entries, or between calls.
- **Environment values show in the process list.** Under FinShield the variables a command receives are passed as arguments of `/usr/bin/env`. Do not list secrets in `env` on a computer other people use.
- **One folder rule.** A folder in `in` or `write` must exist, must not be `/`, and must not be inside the device data folder. A call that breaks the rule is refused with `confinement_failed`.
- **Resource limits are not set.** Memory, process count and CPU are left unlimited; the entry's `timeout` is the only cap.

## Troubleshooting

| You see | Fix |
|---|---|
| `install-finsafe: zstd required` | Install `zstd` |
| `doctor` reports errors | Follow its suggestions (Linux: bubblewrap, cgroup v2, helper programs present) |
| `owner execution backend unavailable; no fallback` on `connect` | `finsafe` was not found, is older than 0.11.19, is a symbolic link, or is writable by other users. Pass `--finsafe-bin` with the real path |
| `FinShield could not confine a test command, so this device will not start` | Read the reason printed after it. On Linux it is usually one of the three steps in section 2 |
| The agent gets `confinement_failed` | The device log shows why, for example a folder in `in` that no longer exists |
| The agent gets `access_file_changed` | `access.toml` was edited. Review it and run `fintetherd approve-access` |
| macOS: "finsafe" cannot be opened | Allow it in **System Settings → Privacy & Security → Open Anyway** |
