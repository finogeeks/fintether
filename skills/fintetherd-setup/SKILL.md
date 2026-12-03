---
name: fintetherd-setup
description: Install and verify fintetherd on macOS arm64 or Linux x64 using install.sh and release binaries. Gateway is usually on another machine. TTY pairing pause, explicit data dir, no Rust.
version: 0.1.1
platforms:
  - macos-arm64
  - linux-x64
---

# FinTether device setup (`fintetherd`)

You are on the **device machine** (Mac or Linux PC with files/tools). The **gateway** almost always runs on **another computer** (Linux server). Ask the human for the gateway **owner origin** if you do not have it (example: `https://gw.example.com:8788`).

Human overview: [docs/agent-setup.md](../../docs/agent-setup.md). Detail: [docs/fintetherd.md](../../docs/fintetherd.md).

## Pin version

```sh
export FINTETHER_VERSION=0.1.1
export REPO=finogeeks/fintether
```

Release assets: `fintetherd-v${FINTETHER_VERSION}-macos-arm64.tar.gz` or `…-linux-x64.tar.gz` plus `SHA256SUMS` from [GitHub Releases](https://github.com/finogeeks/fintether/releases). Installer: `https://raw.githubusercontent.com/${REPO}/v${FINTETHER_VERSION}/install.sh`.

## Platform stop conditions

| Platform | `fintetherd` release? | Action if missing |
|---|---|---|
| macOS Apple silicon | Yes | Continue |
| Linux x86_64 | Yes | Continue |
| Linux arm64 | **No** at v0.1.1 | **Stop** — no cargo fallback |
| Intel Mac, Windows | No | **Stop** |

There is **no** macOS gateway binary — do not try to host the gateway on this Mac for a binary-only setup.

## Forbidden

- `FINTETHER_INSECURE_SKIP_CHECKSUM` or any `FINTETHER_INSECURE_*` / `FINTETHER_ALLOW_UNPINNED_GATEWAY`.
- Pairing code in argv or env (e.g. `FINTETHER_PAIRING_CODE`) — `fintetherd pair` is **TTY-only**.
- Silent `xattr -c` on macOS — follow [Gatekeeper steps](../../docs/fintetherd.md#macos-allow-an-unsigned-download); pause for human.
- Editing shell rc or installing into system paths without human consent.
- Reusing a data dir that already has `pairing.json` unless human asked to reuse.

## Data directory (required)

Always set an explicit private data dir — **never** rely on default `./fintetherd-data` in cwd:

```sh
export FINTETHER_DATA_DIR="${FINTETHER_DATA_DIR:-$HOME/fintether-agent/device}"
mkdir -p -m 700 "$FINTETHER_DATA_DIR" "$FINTETHER_DATA_DIR/read" "$FINTETHER_DATA_DIR/write"
```

Optional: `export FINTETHER_INSTALL_DIR="$FINTETHER_DATA_DIR/bin"` before `install.sh` for an isolated trial install.

## Install

```sh
curl -fsSL -o install.sh "https://raw.githubusercontent.com/${REPO}/v${FINTETHER_VERSION}/install.sh"
# Human may read install.sh
env FINTETHER_VERSION="${FINTETHER_VERSION}" sh install.sh
```

Installer verifies the archive line in `SHA256SUMS`. Ensure `fintetherd` is on `PATH` (installer prints export if needed).

### macOS Gatekeeper (pause)

If `fintetherd --help` is blocked: human uses **Open Anyway** in System Settings — see [fintetherd guide](../../docs/fintetherd.md#macos-allow-an-unsigned-download). Do not clear quarantine silently.

## Policy

Write `$FINTETHER_DATA_DIR/policy.json` mode `600`, for example:

```json
{"default":"deny","tools":{"fs_read":"allow","fs_write":"allow"}}
```

Add a read fixture: `echo 'hello from my device' > "$FINTETHER_DATA_DIR/read/hello.txt"`

For private/test CA gateways, set `FINTETHER_TLS_CA_FILE` to the CA PEM the human provides (not system-wide trust bypass).

## Pairing (must pause — real terminal)

Human must run in a **TTY** (SSH OK):

1. Human signs in to `https://<gateway>/owner` → **Devices → Create pairing code**.
2. Human runs: `fintetherd pair --data-dir "$FINTETHER_DATA_DIR"`
   - Gateway address: exact owner origin
   - Pairing code: typed by human (not pasted by agent into command line)
   - Confirm with `yes`
3. Expect output: `Paired.`

Agent: prepare dirs and policy; **stop and instruct** the human to complete pairing; resume only after `pairing.json` exists.

## Connect

```sh
fintetherd connect --data-dir "$FINTETHER_DATA_DIR" \
  --read-root "$FINTETHER_DATA_DIR/read" \
  --write-root "$FINTETHER_DATA_DIR/write" \
  --policy-file "$FINTETHER_DATA_DIR/policy.json" \
  2>&1 | tee "$FINTETHER_DATA_DIR/connect.log"
```

Run in background only if human agrees (`&` and save PID). Expect log line: `Owner-authenticated WSS connected`.

Optional `--service` writes unit files but does not enable them until after pairing ([fintetherd.md](../../docs/fintetherd.md)).

## Verify (required)

```sh
export FINTETHER_DATA_DIR
export FINTETHER_CONNECT_LOG="$FINTETHER_DATA_DIR/connect.log"
export FINTETHER_OWNER_ORIGIN=https://gw.example.com:8788   # same as pair
# Optional: FINTETHER_TLS_CA_FILE=…
bash /path/to/fintether/scripts/fintether-device-verify.sh
```

On Linux device hosts with `fintether-cli` available (unusual — normally CLI is on gateway), device audit: `owner-wss-audit/events.jsonl` under data dir.

## Rollback

- Stop `fintetherd connect` (Ctrl-C or kill saved PID).
- `rm -rf "$FINTETHER_DATA_DIR"` **only** if this skill created that path and human confirms.
- macOS: if installer used default Application Support, point human to `uninstall-macos.sh` beside the binary — do not delete unrelated enrollments.

## Next step

First read of `hello.txt`: [docs/first-task.md](../../docs/first-task.md). Then [docs/connect-an-agent.md](../../docs/connect-an-agent.md). Gateway skill (other machine): [skills/fintether-gateway-setup/SKILL.md](../fintether-gateway-setup/SKILL.md). Grant `fs_read` only for that first read. Do not pair again if `pairing.json` already exists.