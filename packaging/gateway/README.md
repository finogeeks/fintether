# Gateway Docker image (production packaging)

**Architecture:** hosted release builds produce **`linux/amd64`** on `ubuntu-latest` and **`linux/arm64`** on `ubuntu-24.04-arm`, each via native `docker build` (no QEMU). Archives are named `fintether-gateway-v<ver>-linux-amd64.docker.tar` and `fintether-gateway-v<ver>-linux-arm64.docker.tar`.

Build from the repository root:

```bash
VERSION="$(grep -E '^version = ' Cargo.toml | head -1 | sed 's/.*"\(.*\)".*/\1/')"
docker build --platform linux/amd64 -f packaging/gateway/Dockerfile -t "fintether-gateway:${VERSION}" .
# arm64: docker build --platform linux/arm64 ...
```

The image contains **`fintether-gateway`** and **`fintether-cli`** only. It does **not** embed admin/MCP tokens or generate TLS material. Mount operator PEM files and set `FINTETHER_TLS_CERT` / `FINTETHER_TLS_KEY`.

Standalone gateway tarballs built on Actions include **`fintether-gateway` and `fintether-cli`**, linked with **musl** for portability; see [docs/releasing.md](../../docs/releasing.md).

## Image labels

The image carries `io.modelcontextprotocol.server.name="io.github.finogeeks/fintether"`. The Official MCP Registry reads this label to confirm that an OCI package belongs to the listing of that name. It has no effect at runtime. See [Official MCP Registry listing](../../docs/releasing.md#official-mcp-registry-listing).

## Binds and published ports

The image sets `FINTETHER_GATEWAY_IN_CONTAINER=1`. In **Standard owner mode**, the process listens on `0.0.0.0:8788` (owner HTTPS) and `0.0.0.0:8790` (one-time setup HTTP) inside the container network namespace so host port maps can reach it—same pattern as legacy listeners on 8787–8789. **Security is on the host publish address:** map ports only to loopback on the Docker host (Mac or Linux).

To force loopback-only binds inside the container, set `FINTETHER_GATEWAY_IN_CONTAINER=0` and/or explicit `FINTETHER_*_BIND` values (not compatible with default `docker -p` unless you use other tooling).

For release staging (`docker save`), use `scripts/build-release-docker-image.sh <version> <dest-dir> [platform]`.

Hybrid release flow: [docs/releasing.md](../../docs/releasing.md).

Published gateway images (same digest across registries when mirrored):

| Registry | Reference |
|----------|-----------|
| GHCR | `ghcr.io/finogeeks/fintether-gateway:<version>` |
| Docker Hub | `docker.io/<DOCKERHUB_NAMESPACE>/fintether-gateway:<version>` |
| Alibaba ACR | `<ACR_REGISTRY>/<ACR_NAMESPACE>/fintether-gateway:<version>` |

The GHCR multi-arch index for a version must exist **before** mirroring (release promotion). Mirroring is **manual** via Actions → **Publish images** after publish; it copies from GHCR read-only. Required repository configuration is documented in [releasing.md](../../docs/releasing.md#phase-4--multi-arch-ghcr-index-and-mirror-manual-post-publish) (variable and secret **names only**). Verify pulls with `crane digest <ref>` across registries.

## Standard owner mode

[`docker-entrypoint.sh`](docker-entrypoint.sh) starts **Standard owner mode** when `FINTETHER_OWNER_ORIGIN` or `--owner-origin` is set. That path requires **mounted TLS** and a **writable data directory** (`FINTETHER_DATA_DIR`, default `/var/lib/fintether`). The entrypoint creates the directory if needed and sets mode **`0700`** so owner storage checks pass on first start (including Docker named volumes). It does **not** require `FINTETHER_ADMIN_TOKEN` or MCP bearer tokens.

**One-time setup:** on the **Docker host**, open **http://127.0.0.1:8790/setup** (plain HTTP, same URL as the binary docs) and choose the setup password. It only lets the gateway start serving; devices and agents are bound on each device with `fintetherd install` ([docs/getting-started.md](../../docs/getting-started.md)). Agents and devices use HTTPS at your `--owner-origin` on the published **8788** mapping.

**Publish to host loopback only** (never `-p 8790:8790` or `-p 0.0.0.0:8790:8790`):

```bash
docker run --rm \
  -p 127.0.0.1:8788:8788 \
  -p 127.0.0.1:8790:8790 \
  -v gw-data:/var/lib/fintether \
  -v /path/to/tls:/tls:ro \
  -e FINTETHER_OWNER_ORIGIN=https://localhost:8788 \
  -e FINTETHER_TLS_CERT=/tls/cert.pem \
  -e FINTETHER_TLS_KEY=/tls/key.pem \
  fintether-gateway:<version>
```

Use an `https://` origin whose host and port match what clients will use (often `https://localhost:8788` when you publish `127.0.0.1:8788:8788`). If the container runs on a **remote** Linux Docker host, tunnel host loopback the same way as a bare-metal gateway:

```bash
ssh -L 127.0.0.1:8790:127.0.0.1:8790 -L 127.0.0.1:8788:127.0.0.1:8788 you@gw.example.com
```

### Docker Compose (Standard owner mode)

[`docker-compose.yml`](docker-compose.yml) in this directory builds the image from the repository root and starts **Standard owner mode** only (no legacy admin/MCP tokens). It is separate from the repo-root `docker-compose.yml` e2e harness.

From the **repository root**, after PEMs exist on the host (for example `cert.pem` and `key.pem` under a directory you choose):

```bash
export FINTETHER_TLS_DIR=/path/to/tls
export FINTETHER_OWNER_ORIGIN=https://localhost:8788
docker compose -f packaging/gateway/docker-compose.yml up -d --build
```

On the **Docker host**, open **http://127.0.0.1:8790/setup** for the one-time setup (plain HTTP). Agents and devices then use `FINTETHER_OWNER_ORIGIN` over HTTPS on the **8788** loopback mapping. For a remote Linux Docker host, use:

```bash
ssh -L 127.0.0.1:8790:127.0.0.1:8790 user@gw.example.com
```

Port publishes in the compose file are **`127.0.0.1:8788:8788`** and **`127.0.0.1:8790:8790`** only. If **8790** is published on all host interfaces (`0.0.0.0:8790`), a non-browser client that sends `Host: 127.0.0.1:8790` and the loopback `Origin` on POST could complete setup until an owner exists (then HTTP 410); host loopback publish is the security boundary.

If **8788 on the Docker host** is already taken, add a compose override (for example `docker-compose.override.yml`) that replaces the port list:

```yaml
services:
  gateway:
    ports: !override
      - "127.0.0.1:38788:8788"
      - "127.0.0.1:8790:8790"
```

Set `FINTETHER_OWNER_ORIGIN` to match the host port you publish (for example `https://localhost:38788`). The gateway listens on container port 8788; clients must use the origin you configure, not the default `8788` mapping.

**Setup port 8790 is fixed on the host.** Always publish `127.0.0.1:8790:8790` and open `http://127.0.0.1:8790/setup`. Unlike 8788, you cannot remap the host side of 8790; remapped publishes (for example `127.0.0.1:47790:8790`) are expected to return HTTP 403 on setup. Free port 8790 on the Docker host if it is already in use.

If neither `FINTETHER_OWNER_ORIGIN` nor `--owner-origin` is set, the entrypoint enforces **legacy token mode** (`FINTETHER_ADMIN_TOKEN`, `FINTETHER_MCP_TOKENS_JSON` or `FINTETHER_MCP_ACCESS_TOKEN`, plus TLS). Do not use legacy mode on a network.

The Linux gateway binary remains the primary path for a long-running Standard gateway — see [docs/gateway-setup.md](../../docs/gateway-setup.md). Docker is the intended way to run the gateway on a Mac (there is no native macOS gateway binary); it also works on Linux Docker hosts. To reach a Docker gateway from devices on other machines, publish 8788 on the host's network address and keep 8790 on loopback ([docs/gateway-setup.md § Docker](../../docs/gateway-setup.md#run-the-gateway-in-docker-mac)).