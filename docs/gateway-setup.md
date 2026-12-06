**English** · [简体中文](gateway-setup.zh-Hans.md)

# Set up the gateway

You run the gateway yourself. Agents call it, you sign in to it, and devices connect out to it. It can run on any machine the device can reach. The gateway presents its own TLS certificate (a private or self-signed CA is fine). A public domain is optional.

This guide is the **public Linux server** option: a Linux server or cloud VM with a public IP, a domain name, and a public TLS certificate. Keep the steps below for that option. For a local or private-CA setup, see [standard-quickstart](standard-quickstart.md) or [Getting started](getting-started.md). Words like *owner origin* or *http-bind* are explained in [Concepts](concepts.md).

The official binary is Linux (x64 or arm64). There is no native macOS gateway binary; on a Mac, run the gateway in Docker ([packaging/gateway](../packaging/gateway/README.md) — not the primary Standard install).

**Time:** about 30 minutes. **For this option you need:** a Linux server with a public IP address and `sudo`, a domain name you control, and the `fintether-gateway` program ([get it](getting-started.md#what-you-need)).

## 1. Point a domain name at your server

In your DNS provider, create an **A** record (IPv4) or **AAAA** record (IPv6) such as `gw.example.com` → your server's IP address.

**Using Cloudflare DNS?** Set the record to **DNS only (grey cloud)**. The orange-cloud proxy puts Cloudflare in the middle, and the gateway rejects proxied requests.

Open the firewall for the gateway port (this guide uses **8788**) and, if you use the simplest certificate method below, port **80**:

```sh
sudo ufw allow 22/tcp     # SSH
sudo ufw allow 8788/tcp   # FinTether gateway (owner pages, OAuth, /mcp, devices)
sudo ufw allow 80/tcp     # only for Let's Encrypt HTTP validation
sudo ufw enable
```

Also allow these ports in your cloud provider's security group if it has one.

## 2. Get a TLS certificate

The gateway must hold its own certificate and private key as two PEM files. It cannot sit behind nginx, Caddy, or a Cloudflare proxy. Choose one option:

| Option | Good for | Cost |
|---|---|---|
| **A. Let's Encrypt, HTTP validation** (recommended) | A server where port 80 can be opened | Free, renews every ~60 days |
| **B. Let's Encrypt, DNS validation** | Port 80 cannot be opened | Free; automatic renewal needs your DNS provider's certbot plugin and API token |
| **C. A certificate you already have** | Company certificate or one bought from a commercial certificate authority | Depends on provider |
| **D. Private CA** | Internal networks only | Free, but every device and agent must be told to trust your CA |

Not supported: an HTTP reverse proxy in front of the gateway (nginx, Caddy, Traefik, Cloudflare orange cloud), and Cloudflare "Origin CA" certificates (only Cloudflare's own proxy trusts them).

### Option A: Let's Encrypt with certbot (HTTP validation)

```sh
sudo apt-get update && sudo apt-get install -y certbot
sudo certbot certonly --standalone -d gw.example.com \
  --agree-tos -m you@example.com --non-interactive
```

Certbot briefly listens on port 80 to prove you own the domain, then saves:

- `/etc/letsencrypt/live/gw.example.com/fullchain.pem`: the certificate (public)
- `/etc/letsencrypt/live/gw.example.com/privkey.pem`: the private key (secret)

### Option B: Let's Encrypt with DNS validation

Use a certbot DNS plugin for your provider, for example `certbot-dns-cloudflare` with a scoped API token saved in a `0600` credentials file. Plain `certbot --manual --preferred-challenges dns` works once but does **not** renew by itself.

### Option C: your own certificate

You need the full chain (your certificate followed by the intermediate certificates) in one PEM file, and the matching private key in another. The name in the certificate must match your domain.

### Option D: private CA

Create your CA with your usual tools (the repo's `scripts/gen-test-tls.sh` makes a 30-day test CA for `localhost` only, which is for trials). On every device, set `FINTETHER_TLS_CA_FILE=/path/to/ca.pem` for `fintetherd pair` and `connect`. Each agent must trust the CA too (see [Connect an agent](connect-an-agent.md)). Never turn certificate checking off.

## 3. Install the gateway and give it a private place for its files

Linux gateway release tarballs contain **`fintether-gateway`** and **`fintether-cli`** (musl-linked).

### Automated install (recommended)

Download and read the script (do **not** pipe curl into sh for production gateways):

```sh
VER=0.1.0
curl -fsSL -o install-gateway.sh \
  "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install-gateway.sh"
less install-gateway.sh
sudo FINTETHER_VERSION="${VER}" sh install-gateway.sh
```

The script requires **root**, verifies checksums like `install.sh`, installs binaries to `/usr/local/bin` (override with `FINTETHER_PREFIX`, not `FINTETHER_INSTALL_DIR`), creates the `fintether` user, `gateway-data` and `tls` directories (mode `0700`), writes `/etc/fintether/gateway.env` and the systemd unit **only if missing**, and does **not** copy TLS certificates. Re-running upgrades binaries only. Use `sudo sh install-gateway.sh --enable` to `daemon-reload`, enable, and start after you have TLS and `gateway.env` ready.

### Manual install

```sh
sudo install -m 755 fintether-gateway fintether-cli /usr/local/bin/
sudo useradd --system --home-dir /var/lib/fintether --shell /usr/sbin/nologin fintether || true
sudo install -d -m 700 -o fintether -g fintether /var/lib/fintether/gateway-data
sudo install -d -m 700 -o fintether -g fintether /etc/fintether/tls
sudo cp /etc/letsencrypt/live/gw.example.com/fullchain.pem \
        /etc/letsencrypt/live/gw.example.com/privkey.pem /etc/fintether/tls/
sudo chown fintether:fintether /etc/fintether/tls/*.pem
sudo chmod 600 /etc/fintether/tls/*.pem
```

The gateway runs as its own unprivileged `fintether` user. It refuses data folders that other users can read.

## 4. Run the gateway

### What each option means

| Option (environment variable) | What it means | Use |
|---|---|---|
| `--owner-origin` (`FINTETHER_OWNER_ORIGIN`) | The exact public address of your gateway: `https://` + host + `:port`, nothing after it. Browsers, devices and agents must all use exactly this. Setting it turns on the secure **Standard mode**. | `https://gw.example.com:8788` |
| `--http-bind` (`FINTETHER_HTTP_BIND`) | Address and port of the main **HTTPS** listener (the name is historical). Owner pages, OAuth, `/mcp` and device connections all use it. Default `127.0.0.1:8788`, reachable only from the server itself. | `0.0.0.0:8788` |
| `--owner-setup-bind` (`FINTETHER_OWNER_SETUP_BIND`) | Address of the one-time owner setup page (plain HTTP). On a **native/binary** install, must be loopback (`127.0.0.1`); the gateway refuses other addresses. In the **production Docker image** (`FINTETHER_GATEWAY_IN_CONTAINER=1`), the entrypoint sets `0.0.0.0:8790` inside the container so `docker -p` works; you still reach setup at **`http://127.0.0.1:8790/setup` on the Docker host** by publishing **`127.0.0.1:8790:8790` only**. Default `127.0.0.1:8790`. | `127.0.0.1:8790` (binary); Docker: host `127.0.0.1:8790:8790` |
| `--data-dir` (`FINTETHER_DATA_DIR`) | Where the gateway keeps its database (`owner.sqlite3`), signing key (`gateway-signing.key`) and audit log (`owner-audit.jsonl`). Required. Use an absolute path. | `/var/lib/fintether/gateway-data` |
| `--tls-cert` (`FINTETHER_TLS_CERT`) | Your certificate file (full chain). Required. | `/etc/fintether/tls/fullchain.pem` |
| `--tls-key` (`FINTETHER_TLS_KEY`) | Your private key file. Required. | `/etc/fintether/tls/privkey.pem` |

Recovery options, used only with the gateway stopped:

| Option | When |
|---|---|
| `--owner-reset` | You lost the owner password. Asks you to type `RESET` and a new password. Revokes all agent grants. |
| `--gateway-key-revoke`, `--gateway-key-recover` | Emergency handling of the gateway's signing key. See [http-api.md](http-api.md). |

Options you can ignore: `--bind`, `--mcp-bind`, `--audit-log` and `--insecure-http` belong to the old developer-only **legacy token mode** and do nothing in Standard mode. There is no `--version` option yet.

**Port 443?** You may use `https://gw.example.com` on port 443 if the process is allowed to bind it (root or `CAP_NET_BIND_SERVICE`), but 8788 is the tested default.

### Try it in the foreground first

```sh
sudo -u fintether env RUST_LOG=warn,fintether_owner_web_refusal=info \
  /usr/local/bin/fintether-gateway \
  --owner-origin https://gw.example.com:8788 \
  --http-bind 0.0.0.0:8788 \
  --owner-setup-bind 127.0.0.1:8790 \
  --data-dir /var/lib/fintether/gateway-data \
  --tls-cert /etc/fintether/tls/fullchain.pem \
  --tls-key /etc/fintether/tls/privkey.pem
```

Until the owner account exists, the public port answers every request with **"Request refused"** (log reason `owner_not_provisioned`). That is expected. Do step 5 now, then check from your laptop:

```sh
curl -sS https://gw.example.com:8788/.well-known/oauth-protected-resource
# → JSON containing "resource":"https://gw.example.com:8788/mcp"
```

Once that works, stop the foreground gateway (Ctrl-C) and install the service.

### Run it as a service (systemd)

`/etc/fintether/gateway.env`:

```sh
RUST_LOG=warn,fintether_owner_web_refusal=info
FINTETHER_OWNER_ORIGIN=https://gw.example.com:8788
FINTETHER_HTTP_BIND=0.0.0.0:8788
FINTETHER_OWNER_SETUP_BIND=127.0.0.1:8790
FINTETHER_DATA_DIR=/var/lib/fintether/gateway-data
FINTETHER_TLS_CERT=/etc/fintether/tls/fullchain.pem
FINTETHER_TLS_KEY=/etc/fintether/tls/privkey.pem
```

`/etc/systemd/system/fintether-gateway.service`:

```ini
[Unit]
Description=FinTether gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=fintether
Group=fintether
EnvironmentFile=/etc/fintether/gateway.env
ExecStart=/usr/local/bin/fintether-gateway
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/fintether/gateway-data
CapabilityBoundingSet=
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
```

The gateway reads every option from the environment variables above, so `ExecStart` needs no flags.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now fintether-gateway
journalctl -u fintether-gateway -f      # logs use UTC timestamps
```

## 5. Create the owner account

Do this **immediately** after the first start. Until an owner exists, anyone who can reach port 8790 *on the server itself* could create it.

On your laptop, open an SSH tunnel to the setup page:

```sh
ssh -L 127.0.0.1:8790:127.0.0.1:8790 you@gw.example.com
```

Open **http://127.0.0.1:8790/setup** in your laptop's browser. You choose a password of at least 15 characters and confirm it. FinTether does not generate a password, email it, or show it again. The setup page then closes forever (HTTP 410). It does not write a password file.

Sign in at **https://gw.example.com:8788/owner** with that same password. You will use this page to create pairing codes, approve agents and writes, and revoke access. Keep it bookmarked. When an agent later asks for a password in the browser, it is this password. **Verify password again** on this page is the same password. It does not create another account and it does not change the password. It refreshes about 15 minutes of freshness for pairing and approvals.

**Lost the password?** This is not a lookup. Reset sets a new password and revokes every agent grant. Stop the gateway, then on the server:

```sh
sudo systemctl stop fintether-gateway
sudo -u fintether /usr/local/bin/fintether-gateway --owner-reset \
  --data-dir /var/lib/fintether/gateway-data --owner-origin https://gw.example.com:8788
sudo systemctl start fintether-gateway
```

All agent grants are revoked; agents must sign in again.

## 6. Keep the certificate renewed

The gateway loads the certificate when it starts, so it must be **restarted** after renewal. With option A, add a certbot hook that copies the new files and restarts the gateway:

```sh
sudo install -d /etc/letsencrypt/renewal-hooks/deploy
sudo tee /etc/letsencrypt/renewal-hooks/deploy/fintether.sh >/dev/null <<'HOOK'
#!/bin/sh
set -e
case "${RENEWED_LINEAGE:-}" in
  /etc/letsencrypt/live/gw.example.com) ;;
  *) exit 0 ;;
esac
cp "$RENEWED_LINEAGE/fullchain.pem" "$RENEWED_LINEAGE/privkey.pem" /etc/fintether/tls/
chown fintether:fintether /etc/fintether/tls/fullchain.pem /etc/fintether/tls/privkey.pem
chmod 600 /etc/fintether/tls/fullchain.pem /etc/fintether/tls/privkey.pem
systemctl restart fintether-gateway
HOOK
sudo chmod 755 /etc/letsencrypt/renewal-hooks/deploy/fintether.sh
sudo certbot renew --dry-run
```

A restart drops device connections for a moment; `fintetherd connect` reconnects by itself without a new pairing code.

## 7. Back up

Back up `/var/lib/fintether/gateway-data` (especially `gateway-signing.key`) and your TLS key, privately. Devices remember the gateway's signing key; if you lose it, devices have to be paired again.

## Security checklist

- Keep `--owner-setup-bind` on `127.0.0.1` on bare metal; never expose 8790 on a LAN interface. In Docker, publish **`127.0.0.1:8790:8790`** on the host only (not `0.0.0.0:8790:8790`).
- Only the gateway port (8788) needs to be public. The owner sign-in page shares that port with `/mcp`; if you want fewer eyes on it, restrict the port by source IP or reach it over a VPN.
- Run the gateway as the unprivileged `fintether` user; keep data folders `0700` and keys `0600`.
- Never set `FINTETHER_INSECURE_*` variables on a network.
- Give each agent the fewest tools it needs (`fs_read` unless it really must write).
- Check the audit log now and then: `fintether-cli audit-verify --audit-log /var/lib/fintether/gateway-data/owner-audit.jsonl`.

## Troubleshooting

| Symptom or log `reason=` | Cause | Fix |
|---|---|---|
| `FINTETHER_ADMIN_TOKEN must be set` | No `--owner-origin`, so legacy mode started | Set `--owner-origin` / `FINTETHER_OWNER_ORIGIN` |
| `owner mode requires direct TLS certificate and key` | Missing `--tls-cert` or `--tls-key` | Pass both PEM files |
| `owner setup must bind an explicit loopback address` | Binary: `--owner-setup-bind` is not loopback; or Docker: LAN IP / wildcard without container entrypoint | Binary: `127.0.0.1:8790`. Docker: use the production image entrypoint; publish `127.0.0.1:8790:8790` on the host |
| `forwarded_header_forbidden` (403) | A reverse proxy or Cloudflare orange cloud | Connect directly; grey-cloud DNS |
| `host_mismatch` / `post_origin_missing_or_mismatch` | URL used ≠ `--owner-origin` | Same scheme, host and port everywhere |
| `/setup` returns 410 | Owner already exists. The password is the one you chose then. It is not shown again | Sign in at `/owner`. Use `--owner-reset` only if that password is lost. Reset revokes every agent grant |
| Every page says "Request refused" and the log shows `owner_not_provisioned` | No owner yet | Create the owner (step 5) |
| Clients fail TLS right after renewal | Gateway not restarted | `systemctl restart fintether-gateway` |
| Data appears "lost" after a restart | A relative `--data-dir` | Use an absolute path |

## Docker?

The `packaging/gateway` image can start **Standard owner mode** when you set `FINTETHER_OWNER_ORIGIN` (or pass `--owner-origin`) plus mounted `FINTETHER_TLS_CERT` / `FINTETHER_TLS_KEY` — see [packaging/gateway/README.md](../packaging/gateway/README.md). The entrypoint does **not** require legacy `FINTETHER_ADMIN_TOKEN` / MCP bearer tokens in that case.

On the **Docker host** (Mac or Linux), complete first-time owner setup at **http://127.0.0.1:8790/setup**, the same URL as the binary path. Publish loopback only:

```sh
docker run --rm \
  -p 127.0.0.1:8788:8788 \
  -p 127.0.0.1:8790:8790 \
  … # TLS mounts and FINTETHER_OWNER_ORIGIN — see packaging/gateway/README.md
```

Never use `-p 8790:8790` or `-p 0.0.0.0:8790:8790`. If **8790** is published on all host interfaces, a non-browser client that sends `Host: 127.0.0.1:8790` and the loopback `Origin` on POST could complete setup until an owner exists (then HTTP 410); host loopback publish is the security boundary. After setup, use HTTPS at your `--owner-origin` (the **8788** mapping) for `/owner` and agent traffic. Remote Linux Docker host: `ssh -L 127.0.0.1:8790:127.0.0.1:8790 …` as in step 5 above. For compose, use [`packaging/gateway/docker-compose.yml`](../packaging/gateway/docker-compose.yml) (not the repo-root harness); see [packaging/gateway/README.md](../packaging/gateway/README.md). The production image entrypoint sets **`0700`** on `FINTETHER_DATA_DIR` before start so named volumes pass owner-only storage checks on first `up`.

If **host port 8788** is already in use on the Docker host (Mac or Linux), do not publish a different host port without updating the owner origin. Use a compose override with `ports: !override`, map loopback to another host port (for example `127.0.0.1:38788:8788`), keep `127.0.0.1:8790:8790`, and set `FINTETHER_OWNER_ORIGIN` to that same host port (for example `https://localhost:38788`). Browsers, devices, and agents must use exactly that origin.

Docker is still **not** the primary supported production install (musl tarball / `install-gateway.sh`). It is a documented packaging option once TLS and host loopback publishes are in place.
