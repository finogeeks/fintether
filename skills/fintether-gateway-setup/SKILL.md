---
name: fintether-gateway-setup
description: Install and verify the FinTether gateway on a Linux server (x64 or arm64) using release binaries and install-gateway.sh. Pauses for human TLS, DNS, owner password, and privileged commands. No Rust.
version: 0.1.2
platforms:
  - linux-x64
  - linux-arm64
---

# FinTether gateway setup (Linux)

You are on the **gateway machine**. The **device** (`fintetherd`) usually runs on **another computer** — do not install `fintetherd` here unless the human explicitly asked for the optional Linux x64 same-machine trial.

Human overview: [docs/agent-setup.md](../../docs/agent-setup.md). Operator detail: [docs/gateway-setup.md](../../docs/gateway-setup.md).

## Pin version

```sh
export FINTETHER_VERSION=0.1.2   # or a newer tag you mean; never use "latest" unpinned
export REPO=finogeeks/fintether
```

Fetch binaries and `SHA256SUMS` from `https://github.com/${REPO}/releases/tag/v${FINTETHER_VERSION}`. Fetch `install-gateway.sh` from `https://raw.githubusercontent.com/${REPO}/v${FINTETHER_VERSION}/install-gateway.sh` (not `main` unless the human chose main).

## Platform stop conditions

- **Supported:** Linux x86_64 or aarch64 for **gateway** tarballs (`fintether-gateway-v…-linux-x64.tar.gz` or `…-linux-arm64.tar.gz`).
- **Stop:** macOS, Windows, or missing release asset — report the gap; **do not** run `cargo`, `rustup`, or Docker-based gateway install in this skill (Docker Standard is optional and documented in [packaging/gateway/README.md](../../packaging/gateway/README.md); build from this tree, not `docker pull`).
- **Stop:** If `/etc/fintether/gateway.env` or TLS files under `/etc/fintether/tls/` already exist from another install — do not overwrite. Ask the human.

## Forbidden

- `FINTETHER_INSECURE_SKIP_CHECKSUM`, any `FINTETHER_INSECURE_*`, `FINTETHER_ALLOW_UNPINNED_GATEWAY`.
- `docker pull ghcr.io/finogeeks/fintether-gateway`, root `docker-compose.yml`, or any compose path that publishes bare `8790:8790` or `0.0.0.0:8790` for Standard `--owner-origin`.
- Piping `curl` directly into `install-gateway.sh` (`curl | sh`).
- Silent `sudo` / `ufw` / `certbot` — **print** commands; wait for the human to run or approve each.

## Install binaries

1. Download `install-gateway.sh`, have the human read it (`less install-gateway.sh`).
2. Run: `sudo FINTETHER_VERSION="${FINTETHER_VERSION}" sh install-gateway.sh` (upgrade-only re-run is safe; it does not replace existing `gateway.env` or TLS).
3. Binaries land in `/usr/local/bin/` (`fintether-gateway`, `fintether-cli`).

## TLS, DNS, environment (human-in-the-loop)

Follow [docs/gateway-setup.md](../../docs/gateway-setup.md). You prepare; the human executes privileged steps.

1. **DNS:** A/AAAA to this server. Cloudflare → **grey cloud (DNS only)**. No nginx/Caddy/Traefik in front of the gateway.
2. **Firewall:** Print `ufw` / cloud security group rules (22, 8788, 80 for certbot HTTP if used). Wait.
3. **TLS:** PEM full chain + private key on the server (e.g. `/etc/fintether/tls/`). Certbot or customer certs — human runs certbot. Gateway terminates TLS itself.
4. **`/etc/fintether/gateway.env`:** Only if the installer did not create it, or fields need updating — **never overwrite an existing file without confirmation.** Set at minimum:
   - `FINTETHER_OWNER_ORIGIN=https://<host>:8788` (exact public URL)
   - `FINTETHER_HTTP_BIND=0.0.0.0:8788`
   - `FINTETHER_OWNER_SETUP_BIND=127.0.0.1:8790`
   - `FINTETHER_DATA_DIR=/var/lib/fintether/gateway-data`
   - `FINTETHER_TLS_CERT` / `FINTETHER_TLS_KEY` paths
5. Copy PEMs into `/etc/fintether/tls/` with owner `fintether`, mode `600` — human runs `sudo cp` / `chown` / `chmod`.

**Production (systemd):** After TLS and env are ready, print: `sudo sh install-gateway.sh --enable` or enable the unit from [gateway-setup § systemd](../../docs/gateway-setup.md#run-it-as-a-service-systemd). Wait for human.

**Trial on this host (optional, Linux x64 same-machine only):** Use an isolated `--data-dir` under e.g. `$HOME/fintether-agent/gateway-data` and test TLS from [scripts/gen-test-tls.sh](../../scripts/gen-test-tls.sh) only if human wants local trial — still no Rust.

## Owner account (must pause)

Until an owner exists, public HTTPS may show “Request refused”. Setup is **only** on loopback. The human creates the password. The gateway does not generate one, email it, or show it again. The setup page does not write a password file.

1. Human opens SSH tunnel: `ssh -L 127.0.0.1:8790:127.0.0.1:8790 user@gateway-host`
2. Human visits `http://127.0.0.1:8790/setup` and chooses a password of at least 15 characters. After submit the page closes (HTTP 410). **Never** echo the password into chat, and do not invent a stored password.
3. Human signs in at `https://<owner-origin>/owner` with that same password. MCP sign-in and the registration script ask for this password. The consent page needs this browser session. If it says “Request refused”, sign in at `/owner`, then start the agent's sign-in again.
4. **Verify password again** on `/owner` is the same password. It is not a second account and it does not change the password. It refreshes about 15 minutes of freshness for pairing and later approvals.
5. A file named `owner-password.txt` exists only if someone used the optional terminal generator in `docs/standard-quickstart.md` (`openssl rand -base64 24`, mode 0600, path `$FT/owner-password.txt`). Do not assume that file exists.
6. Lost password: `--owner-reset` sets a new password and revokes every agent grant. It is not a lookup. Say that before anyone runs it.

## Verify (required)

From this repository checkout or after downloading the script from the same tag:

```sh
export FINTETHER_OWNER_ORIGIN=https://gw.example.com:8788   # exact owner origin
export FINTETHER_AUDIT_LOG=/var/lib/fintether/gateway-data/owner-audit.jsonl  # if gateway ran
bash /path/to/fintether/scripts/fintether-gateway-verify.sh
```

Expected: JSON from `/.well-known/oauth-protected-resource` containing `"resource":"…/mcp"`; if audit log exists, `fintether-cli audit-verify` prints `{"ok":true,…}`.

Tell the human the **owner origin URL** for the device skill on the other machine.

## Rollback

- `sudo systemctl stop fintether-gateway` (if enabled)
- Remove only an **isolated trial** data dir you created — not `/var/lib/fintether` unless human requested full uninstall and owns that data.

## After gateway verify

The **device machine** needs [skills/fintetherd-setup/SKILL.md](../fintetherd-setup/SKILL.md) with this gateway URL. The first read is [docs/first-task.md](../../docs/first-task.md).