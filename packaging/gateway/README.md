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

## Binds and published ports

The image sets `FINTETHER_GATEWAY_IN_CONTAINER=1`, so listeners use `0.0.0.0` inside the container where port publishing applies (`8788` for Standard owner HTTPS; `8787`–`8789` for legacy token mode). Prefer publishing only to loopback on the host, for example `-p 127.0.0.1:8788:8788`.

To force loopback-only inside the container, set `FINTETHER_GATEWAY_IN_CONTAINER=0` and/or explicit `FINTETHER_*_BIND` values. Listening on `0.0.0.0` without `FINTETHER_GATEWAY_CONFIRM_PUBLIC_BIND=1` is refused.

The one-time owner setup UI listens on **`127.0.0.1:8790` inside the container** (not published in `EXPOSE`; host reachability for that loopback port is still an open design question). Typical first-time setup uses `docker exec` against the container network namespace, as in integration smoke tests.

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

[`docker-entrypoint.sh`](docker-entrypoint.sh) starts **Standard owner mode** when `FINTETHER_OWNER_ORIGIN` or `--owner-origin` is set. That path requires **mounted TLS** and a **writable data directory**; it does **not** require `FINTETHER_ADMIN_TOKEN` or MCP bearer tokens.

Minimal example (TLS paths inside the container; map your PEMs read-only):

```bash
docker run --rm \
  -p 127.0.0.1:8788:8788 \
  -v gw-data:/var/lib/fintether \
  -v /path/to/tls:/tls:ro \
  -e FINTETHER_OWNER_ORIGIN=https://gw.example.com:8788 \
  -e FINTETHER_TLS_CERT=/tls/cert.pem \
  -e FINTETHER_TLS_KEY=/tls/key.pem \
  fintether-gateway:<version>
```

Use an `https://` origin whose host and port match what clients will use (often the published `8788` mapping). Complete owner setup still requires reaching `127.0.0.1:8790` inside the container; see above.

If neither `FINTETHER_OWNER_ORIGIN` nor `--owner-origin` is set, the entrypoint enforces **legacy token mode** (`FINTETHER_ADMIN_TOKEN`, `FINTETHER_MCP_TOKENS_JSON` or `FINTETHER_MCP_ACCESS_TOKEN`, plus TLS). Do not use legacy mode on a network.

**Supported production self-host** remains the musl gateway tarball / `install-gateway.sh` flow — see [docs/getting-started.md](../../docs/getting-started.md). Docker is a packaging option for Standard mode once TLS and owner setup are wired; it is not documented as the primary supported install path while host access to the setup port remains unresolved.