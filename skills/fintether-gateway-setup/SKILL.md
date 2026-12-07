---
name: fintether-gateway-setup
description: Install and start the FinTether Standard gateway from the published v0.2.0 release, on Linux (binary) or a Mac (release Docker image or image built from this repository). Pauses for the human to choose the one-time setup password and to run privileged commands.
platforms:
  - linux-x64
  - linux-arm64
  - macos-docker
---

# FinTether gateway setup

You are on the **gateway machine**. It may also be the device, or the device may be another computer. Ask the human for the gateway **origin** (`https://<host>:<port>`, for example `https://gw.example.com:8788`, `https://192.168.1.20:8788`, or `https://localhost:8788`) if you do not have it.

Human overview: [docs/agent-setup.md](../../docs/agent-setup.md). Operator detail: [docs/gateway-setup.md](../../docs/gateway-setup.md).

Standard **v0.2.0** is published. Install from the release; pin `FINTETHER_VERSION=0.2.0` and the matching script URL tag (`v0.2.0`). Do not invent a version number.

## Forbidden

- Any `FINTETHER_INSECURE_*` variable, or turning off certificate checks.
- Publishing the setup port 8790 on anything but loopback (`-p 8790:8790`, `0.0.0.0:8790`) or remapping host port 8790 (for example `-p 127.0.0.1:47790:8790`). Use `127.0.0.1:8790:8790` and `http://127.0.0.1:8790/setup` only.
- Choosing, printing, or storing the setup password for the human.
- Silent `sudo` / `ufw` / `certbot`. Print each command and wait for the human.
- Overwriting an existing `/etc/fintether/gateway.env` or TLS files from another install.
- Putting a reverse proxy (nginx, Caddy, Traefik, Cloudflare orange cloud) in front of the gateway.

## 1. Install

Linux (x64 or arm64): on the [v0.2.0 release](https://github.com/finogeeks/fintether/releases/tag/v0.2.0), download the `install-gateway.sh` and `SHA256SUMS` release assets, verify the script line, have the human read the script, then:

```sh
sudo env FINTETHER_VERSION=0.2.0 sh install-gateway.sh
```

macOS: there is no native gateway binary. From the release, `docker load` the `fintether-gateway-v0.2.0-linux-amd64.docker.tar` (or arm64 on Apple silicon), or use the release image tag documented in [gateway-setup § Docker](../../docs/gateway-setup.md#run-the-gateway-in-docker-mac). Then step 4b — prefer `docker run` with the loaded or pulled image so setup stays binary-only; `docker compose … --build` compiles inside Docker and needs this repository checked out.

## 2. TLS (human-in-the-loop)

The gateway holds its own certificate. Pick with the human:

- **Private CA** for a LAN name or IP, or `localhost`: commands in [gateway-setup § Option A](../../docs/gateway-setup.md#option-a-private-ca). `scripts/gen-test-tls.sh <dir>` makes a 30-day test CA for `localhost` / `127.0.0.1` only.
- **Let's Encrypt** for a public domain: [gateway-setup § Option B](../../docs/gateway-setup.md#option-b-lets-encrypt-public-domain). The human runs certbot.

The certificate's name must match the host in the origin. Tell the human which `ca.pem` the devices and agents need for a private CA.

## 3. Data folder

Use a private, absolute data folder: `/var/lib/fintether/gateway-data` for a service, or an isolated trial folder such as `$HOME/fintether-agent/gateway-data` (mode `0700`; the parent must exist).

## 4a. Start on Linux

Foreground first:

```sh
fintether-gateway \
  --owner-origin "$ORIGIN" --http-bind 0.0.0.0:8788 --owner-setup-bind 127.0.0.1:8790 \
  --data-dir "$DATA" --tls-cert "$TLS/fullchain.pem" --tls-key "$TLS/privkey.pem"
```

Use `--http-bind 127.0.0.1:8788` when the device is this same machine. For a service, print the systemd unit and env file from [gateway-setup § systemd](../../docs/gateway-setup.md#run-it-as-a-service-systemd) and wait for the human.

## 4b. Start on a Mac (Docker)

Put `cert.pem` and `key.pem` in a folder (for `gen-test-tls.sh` output, copy `fullchain.pem` → `cert.pem`, `privkey.pem` → `key.pem`).

After `docker load` (step 1), run the gateway image from the release (tag shown by `docker images`). Device on the same Mac — publish HTTPS on loopback only:

```sh
docker run -d --name fintether-gateway \
  -p 127.0.0.1:8788:8788 -p 127.0.0.1:8790:8790 \
  -v fintether-gateway-data:/var/lib/fintether \
  -v /path/to/tls:/tls:ro \
  -e FINTETHER_OWNER_ORIGIN=https://localhost:8788 \
  -e FINTETHER_TLS_CERT=/tls/cert.pem -e FINTETHER_TLS_KEY=/tls/key.pem \
  <loaded-release-image>
```

Devices on other machines: same `docker run` shape with `-p 8788:8788` (and still `127.0.0.1:8790:8790` only), and set `FINTETHER_OWNER_ORIGIN` plus the certificate to the Mac's LAN name or IP — full examples in [gateway-setup § Docker](../../docs/gateway-setup.md#run-the-gateway-in-docker-mac). **8790 must stay on host port 8790.**

If this repository is checked out and the human accepts a Docker build, `docker compose -f packaging/gateway/docker-compose.yml up -d --build` from the repo root is an alternative for a same-Mac trial only.

## 5. One-time setup password (must pause)

Until setup is done, every HTTPS request is refused (`owner_not_provisioned`). Tell the human:

1. If the gateway is remote: `ssh -L 127.0.0.1:8790:127.0.0.1:8790 user@gateway-host`.
2. Open `http://127.0.0.1:8790/setup` and choose a password of at least 15 characters. The page then closes (HTTP 410).

This password only lets the gateway start serving. It is not used to grant devices, agents, or commands, and the rest of the setup does not need it. Do not send the human to any gateway page to grant access.

## 6. Verify

```sh
export FINTETHER_OWNER_ORIGIN="$ORIGIN"
# export FINTETHER_TLS_CA_FILE=/path/to/ca.pem   # private CA only
bash scripts/fintether-gateway-verify.sh
```

Expected: `OK: …/.well-known/oauth-protected-resource contains resource …/mcp`.

## Rollback

Stop the process or container you started. Remove only an isolated trial data folder you created.

## Next

Give the human the origin (and `ca.pem` for a private CA). The device needs [skills/fintetherd-setup/SKILL.md](../fintetherd-setup/SKILL.md). The agent connects as in [docs/connect-an-agent.md](../../docs/connect-an-agent.md).
