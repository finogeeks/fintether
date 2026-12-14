# Production deployment

Maintainer reference for TLS variables, data files and release artifacts. First-time setup is [getting-started.md](getting-started.md) and [gateway-setup.md](gateway-setup.md); what a device may run is its `access.toml` ([standard-contract.md](standard-contract.md)). **Advanced:** an older **token-based legacy gateway** exists for development and backward compatibility—**do not use it on a network**. If `fintether-gateway` refuses to start until you set `FINTETHER_ADMIN_TOKEN`, you started it **without** `--owner-origin`. Local dev examples that use `FINTETHER_INSECURE_HTTP` are not safe on a network.

## TLS (rustls)

| Variable | Role |
|----------|------|
| `FINTETHER_TLS_CERT` / `FINTETHER_TLS_KEY` | PEM server cert/key for **WSS**, HTTPS `/v1`, and MCP |
| `FINTETHER_TLS_TERMINATED_PROXY=1` | Plain listen behind an L7 TLS proxy (explicit only) |
| `FINTETHER_ALLOW_INSECURE_PLAINTEXT=1` | **Dev only:** allow `ws://` and plain gateway listen |
| `FINTETHER_TLS_CA_FILE` | Device: extra trust anchor (tests / private PKI) |
| `FINTETHER_TLS_SPKI_PIN_SHA256` | Device: optional SPKI pin (hex SHA-256 of SubjectPublicKeyInfo) |
| `FINTETHER_TLS_CERT_PIN_SHA256` | Legacy alias for SPKI pin |

Cert/key reload: **file watcher on all OS**; `SIGHUP` additionally on Unix. Devices should reconnect after rotation.

**CLI:** derive a pin with `fintether-cli spki-pin --cert-file <pem>` and set `FINTETHER_GATEWAY_PUBKEY_HEX` or SPKI pin env on the device. Enrollment also returns `gateway_public_key` for verification.

## Audit log

| Variable | Role |
|----------|------|
| `FINTETHER_AUDIT_LOG` | Legacy gateway mode: append-only JSONL with hash chain |
| `FINTETHER_AUDIT_CAPTURE_REDACTED=1` | Opt-in redacted args capture (legacy path; never tokens/keys) |

**Standard mode** (`--owner-origin`): gateway audit is always
`<data-dir>/owner-audit.jsonl` (0600, hash-chained). `--audit-log` and
`FINTETHER_AUDIT_LOG` are **not** used. Device side: `<device-data-dir>/owner-wss-audit/events.jsonl`;
approved execution history: `<device-data-dir>/execution-ledger/history.jsonl` (different format;
not verified by `audit-verify`).

Verify: `fintether-cli audit-verify --audit-log <path>`. Legacy rotation uses new segment files (`audit.0001.jsonl`, …) without breaking the chain (Windows-safe: no rename of open files).

Cert/key **reload** via file watcher or `SIGHUP` applies to **legacy** mode only. **Restart** the Standard gateway after TLS certificate renewal.

## Allow-list reload (device)

A Standard device reads `<data-dir>/access.toml` again on every call. A file that is missing or does not parse makes calls return `access_file_invalid` until it is fixed. A file that differs from the content the owner approved makes calls return `access_file_changed` until the owner runs `fintetherd approve-access` at a terminal on the device; automation cannot answer that prompt, so roll out allow-list edits with an owner present.

Standard devices keep their own call log at `<device-data-dir>/standard-audit/events.jsonl` (hash-chained). The gateway `owner-audit.jsonl` records Standard-path calls, grant and pairing lifecycle events, OAuth refresh reuse, and other §10 minimum kinds—see [Standard §10 audit events](standard-section-10-audit-events.md).

## Docker Compose test TLS

`docker-compose.yml` is a **test harness**, not a production stack. The e2e path generates TLS under `/data/tls` via `scripts/gen-test-tls.sh` and uses `wss://` by default. See [developer-guide.md#docker-compose-e2e-test-only-harness](developer-guide.md#docker-compose-e2e-test-only-harness).


## GitHub release binaries (hybrid)

See **[releasing.md](releasing.md)** for the full flow.

A manual workflow, [`.github/workflows/release.yml`](../.github/workflows/release.yml), prepares a **draft** release from a commit you choose. It runs only via **Actions → Release → Run workflow** when that workflow is enabled. It does not run on push, pull request, or tag.

**Hosted (Actions):** gateway Docker images (`docker save`, linux/amd64 and linux/arm64), standalone gateway tarballs (musl, linux x64 and arm64; each contains **`fintether-gateway` and `fintether-cli`**), `fintetherd` for Linux x64 (musl), macOS arm64, and Windows x64, `release-metadata.json`, and `SHA256SUMS`.

**Owner Mac (optional, same SHA):** replace the CI macOS archive with `scripts/attach-macos-draft-release.py` if needed.

Production **Standard** gateways on Linux use the **musl gateway + CLI tarball** or `install-gateway.sh` from the published release (pin `FINTETHER_VERSION=0.4.0`). **Standard owner mode in Docker** is documented in [packaging/gateway/README.md](../packaging/gateway/README.md): load the release `*.docker.tar` or build the image and optional [docker-compose.yml](../packaging/gateway/docker-compose.yml) from this repository, mount operator TLS, set `FINTETHER_OWNER_ORIGIN`, and publish **`127.0.0.1:8790:8790`** and **`127.0.0.1:8788:8788`** on the host only — not the primary supported install yet. The root `docker-compose.yml` and legacy-token image defaults remain **developer / e2e** paths. Production image build: `packaging/gateway/Dockerfile` (distinct from the root e2e `Dockerfile`). To hack on unreleased changes, build from `main` ([build-from-source.md](build-from-source.md)).

After a version is published on GitHub, the multi-arch gateway image (`linux/amd64` + `linux/arm64`) may be pulled from **GHCR**, **Docker Hub**, or **Alibaba ACR** when operators have run the manual **Publish images** workflow (see [releasing.md](releasing.md#phase-4--multi-arch-ghcr-index-and-mirror-manual-post-publish)). Compare `crane digest` (or `docker buildx imagetools inspect`) across registries to confirm digest equality for a given `<version>` tag.

The binaries are **not** code-signed or notarized. macOS Gatekeeper and Windows SmartScreen may warn the first time someone opens them. Signing can be added later.

**Install scripts** at the repository root (`install.sh` for `fintetherd`, `install-gateway.sh` for the gateway) download release assets, verify the matching line in `SHA256SUMS` from the same tag, and install without `sudo` (device) or with explicit `sudo` (gateway). That checksum step catches accidental corruption in transit; it does **not** protect you if the release itself or GitHub is compromised. Pin versions with `FINTETHER_VERSION` when you deploy.
