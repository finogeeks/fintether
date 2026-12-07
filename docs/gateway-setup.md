**English** · [简体中文](gateway-setup.zh-Hans.md)

# Set up the gateway

You run the gateway yourself. Agents sign in to it and call it, and devices connect out to it. It checks who the agent is and relays calls. It does not decide what a device may run; each device does that in its own `access.toml`.

The gateway can run on any machine the device can reach: a Linux machine on your network, a cloud VM, or a Mac running Docker. It presents its own TLS certificate. A private or self-signed CA is fine, and a public domain is optional. Words like *origin* or *http-bind* are explained in [Concepts](concepts.md).

The official gateway binary is Linux (x64 or arm64). There is no native macOS gateway binary; on a Mac, [run the gateway in Docker](#run-the-gateway-in-docker-mac). The Linux binary is the main path for a long-running gateway.

**Standard v0.2.0** ships musl gateway tarballs and `install-gateway.sh` for Linux ([release](https://github.com/finogeeks/fintether/releases/tag/v0.2.0)). On a Mac, use the release gateway Docker image or build from this repository ([Docker](#run-the-gateway-in-docker-mac)). To hack on FinTether, [build from source](build-from-source.md).

## 1. Choose the address

Everyone uses one exact address for the gateway, its **origin**: `https://` + host + `:port`. Pick a host name or IP that the device and the agent can both reach, and that your certificate will name:

| Where | Example origin |
|---|---|
| Same computer as the device | `https://localhost:8788` |
| A machine on your network | `https://192.168.1.20:8788` or `https://gw.lan:8788` |
| A server with a domain | `https://gw.example.com:8788` |

Open the gateway port (this guide uses **8788**) to the devices and agents that need it. If you use a cloud firewall or `ufw`, allow `8788/tcp` there.

**Using Cloudflare DNS?** Set the record to **DNS only (grey cloud)**. The orange-cloud proxy puts Cloudflare in the middle, and the gateway rejects proxied requests.

## 2. Get a TLS certificate

The gateway must hold its own certificate and private key as two PEM files. It cannot sit behind nginx, Caddy, Traefik, or a Cloudflare proxy. Choose one:

| Option | Good for | Every device and agent must trust a CA file? |
|---|---|---|
| **A. Private CA** (recommended for a home or office network) | Any address, including a LAN IP | Yes |
| **B. Let's Encrypt** | A public domain name | No |
| **C. A certificate you already have** | Company PKI or a commercial CA | Only if it is private |

### Option A: private CA

For a quick test on one computer, `bash scripts/gen-test-tls.sh <folder>` makes a 30-day test CA and a certificate for `localhost` and `127.0.0.1`.

For another name or IP, make your own CA and certificate. Set `NAME` to the host in your origin. For an IP address, change `DNS:` to `IP:` in the `subjectAltName` line:

```sh
NAME=gw.lan
mkdir -p -m 700 tls && cd tls
openssl req -x509 -new -nodes -newkey rsa:2048 -keyout ca.key -out ca.pem -days 365 \
  -subj "/CN=My FinTether CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -new -nodes -newkey rsa:2048 -keyout privkey.pem -out server.csr -subj "/CN=$NAME"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$NAME" > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out fullchain.pem -days 365 -sha256 -extfile server.ext
chmod 600 ca.key privkey.pem
```

The gateway uses `fullchain.pem` and `privkey.pem`. Copy only `ca.pem` (public) to each device and agent. On a device, set `FINTETHER_TLS_CA_FILE=/path/to/ca.pem` for `fintetherd install`, `approve-signin` and `connect`. Each agent must trust the CA too ([Connect an agent](connect-an-agent.md)). Keep `ca.key` private and never turn certificate checking off.

### Option B: Let's Encrypt (public domain)

Point an **A** or **AAAA** record such as `gw.example.com` at the server, open port 80 briefly, and run:

```sh
sudo apt-get update && sudo apt-get install -y certbot
sudo certbot certonly --standalone -d gw.example.com \
  --agree-tos -m you@example.com --non-interactive
```

Certbot saves `/etc/letsencrypt/live/gw.example.com/fullchain.pem` (certificate) and `privkey.pem` (private key). If port 80 cannot be opened, use a certbot DNS plugin for your provider. Cloudflare "Origin CA" certificates do not work (only Cloudflare's own proxy trusts them).

### Option C: your own certificate

You need the full chain (your certificate, then the intermediates) in one PEM file and the matching private key in another. The name in the certificate must match the host in your origin.

## 3. Install the gateway on Linux

**From release v0.2.0 (recommended):** on the [v0.2.0 release](https://github.com/finogeeks/fintether/releases/tag/v0.2.0), download the **`install-gateway.sh`** asset and **`SHA256SUMS`**, verify the matching line for the script, read the script, then run it (do not pipe `curl` into `sh` on production gateways):

```sh
sudo env FINTETHER_VERSION=0.2.0 sh install-gateway.sh
```

The script downloads the gateway tarball from the same tag and checks it against `SHA256SUMS`.

**From a build:** copy the `fintether-gateway` you built (and `fintether-cli`, optional) to the server, then give it its own user and private folders:

```sh
sudo install -m 755 fintether-gateway fintether-cli /usr/local/bin/
sudo useradd --system --home-dir /var/lib/fintether --shell /usr/sbin/nologin fintether || true
sudo install -d -m 700 -o fintether -g fintether /var/lib/fintether/gateway-data
sudo install -d -m 700 -o fintether -g fintether /etc/fintether/tls
sudo cp fullchain.pem privkey.pem /etc/fintether/tls/
sudo chown fintether:fintether /etc/fintether/tls/*.pem
sudo chmod 600 /etc/fintether/tls/*.pem
```

Build on the same kind of machine you run on, or build inside a Linux container for that architecture. The gateway refuses data folders that other users can read.

## 4. Run the gateway

### What each option means

| Option (environment variable) | What it means | Example |
|---|---|---|
| `--owner-origin` (`FINTETHER_OWNER_ORIGIN`) | The gateway's origin from step 1: `https://` + host + `:port`, nothing after it. Devices and agents must use exactly this. Setting it turns on Standard mode. | `https://gw.example.com:8788` |
| `--http-bind` (`FINTETHER_HTTP_BIND`) | Address and port of the HTTPS listener (the name is historical). OAuth, `/mcp` and device connections all use it. Default `127.0.0.1:8788`, reachable only from this machine. | `0.0.0.0:8788` |
| `--owner-setup-bind` (`FINTETHER_OWNER_SETUP_BIND`) | The one-time setup page (plain HTTP). Must be loopback on a binary install. Default `127.0.0.1:8790`. Unlike port 8788, **host port 8790 is not remappable** — open **`http://127.0.0.1:8790/setup`** only. | `127.0.0.1:8790` |
| `--data-dir` (`FINTETHER_DATA_DIR`) | Where the gateway keeps its database and signing key. Required. Use an absolute path. | `/var/lib/fintether/gateway-data` |
| `--tls-cert` (`FINTETHER_TLS_CERT`) | Your certificate file (full chain). Required. | `/etc/fintether/tls/fullchain.pem` |
| `--tls-key` (`FINTETHER_TLS_KEY`) | Your private key file. Required. | `/etc/fintether/tls/privkey.pem` |

Options you can ignore: `--bind`, `--mcp-bind`, `--audit-log` and `--insecure-http` belong to an old developer-only token mode and do nothing in Standard mode.

**Port 443?** You may use `https://gw.example.com` on port 443 if the process may bind it (root or `CAP_NET_BIND_SERVICE`), but 8788 is the tested default.

### Try it in the foreground first

```sh
sudo -u fintether /usr/local/bin/fintether-gateway \
  --owner-origin https://gw.example.com:8788 \
  --http-bind 0.0.0.0:8788 \
  --owner-setup-bind 127.0.0.1:8790 \
  --data-dir /var/lib/fintether/gateway-data \
  --tls-cert /etc/fintether/tls/fullchain.pem \
  --tls-key /etc/fintether/tls/privkey.pem
```

Until setup is done (step 5), the HTTPS port answers every request with **Request refused** (log reason `owner_not_provisioned`). That is expected. Do step 5 now, then check from another machine:

```sh
curl -sS https://gw.example.com:8788/.well-known/oauth-protected-resource   # add --cacert ca.pem for a private CA
# → JSON containing "resource":"https://gw.example.com:8788/mcp"
```

Once that works, stop the foreground gateway (Ctrl-C) and install the service.

### Run it as a service (systemd)

`/etc/fintether/gateway.env`:

```sh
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

## 5. One-time setup password

Do this right after the first start. Until it is done, anyone who can reach port 8790 *on the gateway machine itself* could do it.

If the gateway is remote, open an SSH tunnel from your laptop:

```sh
ssh -L 127.0.0.1:8790:127.0.0.1:8790 you@gw.example.com
```

Open **http://127.0.0.1:8790/setup** and choose a password of at least 15 characters. The page then closes for good (HTTP 410).

This password only lets the gateway process start serving. It is not how you grant devices, agents or commands, and nothing in the setup uses it again. After setup, bind devices on each machine with `fintetherd install` ([Getting started](getting-started.md#4-install-fintetherd-on-the-device)); you do not need owner web sign-in for Standard setup.

## 6. Keep the certificate valid

The gateway loads the certificate when it starts, so **restart** it after you replace or renew the certificate. A restart drops device connections for a moment; `fintetherd connect` reconnects by itself.

With Let's Encrypt, add a certbot deploy hook that copies the new files and restarts the gateway:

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

## 7. Back up

Back up the gateway data folder (`/var/lib/fintether/gateway-data`, including `gateway-signing.key`) and your TLS key, privately. Bound devices remember this gateway; if you lose the data folder, devices have to be installed again.

## Run the gateway in Docker (Mac)

On a Mac, Docker is the intended way to run the gateway. From the [v0.2.0 release](https://github.com/finogeeks/fintether/releases/tag/v0.2.0), load `fintether-gateway-v0.2.0-linux-amd64.docker.tar` or the arm64 archive (check `SHA256SUMS`), or pull `ghcr.io/finogeeks/fintether-gateway:0.2.0` (digest `sha256:bea647ac2aeb64c9ee311d1b0f89d52540715c960cdb674ae65796297c485744` at publish time), or build the image from this repository ([packaging/gateway](../packaging/gateway/README.md)). Put your certificate in a folder as `cert.pem` and `key.pem` (for a `gen-test-tls.sh` folder, copy `fullchain.pem` to `cert.pem` and `privkey.pem` to `key.pem`).

**Device on the same Mac.** From the repository root:

```sh
export FINTETHER_TLS_DIR=/path/to/tls
export FINTETHER_OWNER_ORIGIN=https://localhost:8788
docker compose -f packaging/gateway/docker-compose.yml up -d --build
```

The compose file publishes `127.0.0.1:8788` and `127.0.0.1:8790` on the Mac only.

**Devices on other machines.** Publish the HTTPS port on the Mac's network address, keep the setup port on loopback, and use an origin and certificate for the Mac's LAN name or IP:

```sh
docker build -f packaging/gateway/Dockerfile -t fintether-gateway:local .
docker run -d --name fintether-gateway \
  -p 8788:8788 -p 127.0.0.1:8790:8790 \
  -v fintether-gateway-data:/var/lib/fintether \
  -v /path/to/tls:/tls:ro \
  -e FINTETHER_OWNER_ORIGIN=https://mac.lan:8788 \
  -e FINTETHER_TLS_CERT=/tls/cert.pem -e FINTETHER_TLS_KEY=/tls/key.pem \
  fintether-gateway:local
```

Then do the one-time setup at **http://127.0.0.1:8790/setup** on the Mac (step 5).

- Never publish the setup port on all interfaces (`-p 8790:8790` or `0.0.0.0:8790`). Until setup is done, anyone who reaches it could complete setup.
- Publish setup as **`127.0.0.1:8790:8790` only** and open **`http://127.0.0.1:8790/setup`**. Unlike HTTPS **8788**, you cannot remap host port **8790** (for example `-p 127.0.0.1:47790:8790`); remapped publishes are expected to return HTTP **403** on setup. If 8790 is in use on the gateway machine, free it before starting the gateway.
- The host HTTPS port and `FINTETHER_OWNER_ORIGIN` must match. If **8788** is taken, publish another host port (for example `38788:8788`) and set the origin to `https://…:38788`.
- The named volume keeps the gateway's data across restarts. The entrypoint sets it to mode `0700` on start.
- The root `docker-compose.yml` is a developer test harness, not this gateway.

## Security checklist

- Keep `--owner-setup-bind` on `127.0.0.1` on a binary install; in Docker, publish `127.0.0.1:8790:8790` only.
- Only the HTTPS port (8788) needs to be reachable. Restrict it by source IP or reach it over a VPN if you want fewer eyes on it.
- Run the gateway as an unprivileged user; keep data folders `0700` and keys `0600`.
- Never set `FINTETHER_INSECURE_*` variables on a network.
- Keep each device's `access.toml` short. A workspace entry can reach anything the device user can; FinShield, a separate product, can confine commands ([FinShield](finshield.md)).

## Troubleshooting

| Symptom or log `reason=` | Cause | Fix |
|---|---|---|
| `cannot listen on … address already in use` on **8788** | HTTPS port taken | Change `--http-bind` (or Docker publish, for example `127.0.0.1:38788:8788`) and set `--owner-origin` to the same host port |
| `cannot listen on … address already in use` on **8790** | Setup port taken on the gateway machine | Free port **8790**. Do not remap it |
| HTTP **403** on `/setup` through Docker | Setup was published on a remapped host port (not 8790) | Use `127.0.0.1:8790:8790` and `http://127.0.0.1:8790/setup` |
| `FINTETHER_ADMIN_TOKEN must be set` | No `--owner-origin`, so the old developer mode started | Set `--owner-origin` / `FINTETHER_OWNER_ORIGIN` |
| `owner mode requires direct TLS certificate and key` | Missing `--tls-cert` or `--tls-key` | Pass both PEM files |
| `owner setup must bind an explicit loopback address` | `--owner-setup-bind` is not loopback on a binary install | Use `127.0.0.1:8790`. In Docker, use the image entrypoint and publish `127.0.0.1:8790:8790` |
| Every request says **Request refused**; log shows `owner_not_provisioned` | Setup not done yet | Do step 5 |
| `/setup` returns 410 | Setup is already done | Nothing else needs that password |
| `forwarded_header_forbidden` (403) | A reverse proxy or Cloudflare orange cloud | Connect directly; grey-cloud DNS |
| `host_mismatch` / `post_origin_missing_or_mismatch` | The address used is not exactly `--owner-origin` | Same scheme, host and port everywhere |
| Devices or agents fail TLS | Private CA not trusted, or the certificate name does not match the origin | Give them `ca.pem`; make the certificate's `subjectAltName` match the host |
| Clients fail TLS right after renewal | Gateway not restarted | `systemctl restart fintether-gateway` |
| Data appears "lost" after a restart | A relative `--data-dir` | Use an absolute path |
