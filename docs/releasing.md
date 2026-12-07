# Release process

This repository ships **hosted** gateway Docker images (linux/amd64 and linux/arm64), standalone gateway binaries, Linux x64 / macOS arm64 / Windows x64 `fintetherd`, and metadata from GitHub Actions on a **manual** release workflow. Publication and registry promotion are **explicit, separate** steps. Owner Mac attach remains an optional fallback to replace the CI macOS archive at the same SHA.

## Scope

| Component | Where built | In draft release |
|-----------|-------------|------------------|
| Gateway Docker image (`docker save`, **linux/amd64**) — Standard owner mode via image entrypoint; **not** the primary Standard server path ([packaging/gateway/README.md](../packaging/gateway/README.md), [gateway-setup.md](gateway-setup.md)) | `ubuntu-latest` (Actions) | Yes |
| Gateway Docker image (`docker save`, **linux/arm64**) — same as amd64 row | `ubuntu-24.04-arm` (Actions) | Yes |
| Gateway + CLI tar.gz (linux x64, **musl**) — **supported Standard server path** ([gateway-setup.md](gateway-setup.md)) | `ubuntu-latest` (Actions) | Yes |
| Gateway + CLI tar.gz (linux arm64, **musl**) — **supported Standard server path** | `ubuntu-24.04-arm` (Actions) | Yes |
| Linux x64 `fintetherd` tar.gz (musl) | `ubuntu-latest` (Actions) | Yes |
| Windows x64 `fintetherd` zip | `windows-latest` (Actions) | Yes |
| macOS ARM64 `fintetherd` tar.gz | `macos-latest` (Actions) | Yes |
| `install-gateway.sh` (gateway Linux install bootstrap) | Copied from repo root at collect time | Yes |
| `install-windows.ps1` / `install-fintetherd.cmd` (Windows device bootstrap) | Copied from repo root at collect time | Yes |

The workflow [`.github/workflows/release.yml`](../.github/workflows/release.yml) is **manual dispatch only** and remains **disabled in GitHub** until operators enable it. This document does not authorize enabling it.

## Phase 1 — Hosted draft (multi-arch gateway + device daemons)

1. Ensure `[workspace.package] version` in `Cargo.toml` on the commit to ship.
2. When authorized, enable/run **Release** workflow on that commit with matching `version` input (no `v` prefix).
3. Jobs build native per-arch artifacts (no QEMU):
   - `fintether-gateway-v<ver>-linux-amd64.docker.tar` and `fintether-gateway-v<ver>-linux-arm64.docker.tar` from [`packaging/gateway/Dockerfile`](../packaging/gateway/Dockerfile) via `scripts/build-release-docker-image.sh` (gateway + CLI inside the image; **no** test TLS generation).
   - `fintether-gateway-v<ver>-linux-x64.tar.gz` and `fintether-gateway-v<ver>-linux-arm64.tar.gz` — standalone **`fintether-gateway` and `fintether-cli`**, linked with **musl** (`x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`) for portability on common Linux servers without pinning glibc.
   - `fintetherd-v<ver>-linux-x64.tar.gz` — musl static (`x86_64-unknown-linux-musl`), same portability rationale as standalone gateway binaries (avoids linking against ubuntu-latest glibc 2.39+).
   - `fintetherd-v<ver>-macos-arm64.tar.gz` — native Apple silicon (`aarch64-apple-darwin`).
   - `fintetherd-v<ver>-windows-x64.zip` — native Windows x64 (`x86_64-pc-windows-msvc`).
   - `release-metadata.json` with **full 40-character** `source_commit_sha`, `image_archives`, and `gateway_binary_link`
   - `SHA256SUMS` for hosted files only (including `install-gateway.sh` and the Windows bootstrap scripts copied from the repository root)
4. A **draft** GitHub release `v<ver>` is created at `github.sha`. **No git tag** until publish.

Production images set `FINTETHER_GATEWAY_IN_CONTAINER=1` so published container ports reach the process; prefer host binds to `127.0.0.1`. Operator TLS is always required; legacy admin/MCP tokens apply only without Standard `FINTETHER_OWNER_ORIGIN`. See [`packaging/gateway/README.md`](../packaging/gateway/README.md).

## Phase 2 — Owner Mac attach (optional, same SHA)

Normally the draft is complete after Phase 1. Use owner attach only to **replace** the CI macOS archive (same SHA, matching version). See [`packaging/OWNER-BUILD-macos-device.md`](../packaging/OWNER-BUILD-macos-device.md).

```bash
python3 scripts/attach-macos-draft-release.py \
  --version "<ver>" --sha "<full-sha>" --repo finogeeks/fintether \
  --mac-archive "dist/macos-attach/fintetherd-v<ver>-macos-arm64.tar.gz" \
  --dry-run
```

`--dry-run` is optional (default). Add `--upload` only when ready. The helper refuses wrong SHA, version mismatch, non-draft or published releases, dirty trees, or non–Apple-silicon hosts. It **downloads only `SHA256SUMS`** from the draft (not the hosted docker/linux payloads), confirms the draft lists every hosted asset name, checks that the existing sums file lists exactly the hosted payloads, **preserves hosted hash lines unchanged**, adds or replaces only the local macOS archive line, and verifies checksums for files actually present in staging.

## Phase 3 — Validate and publish (authorized)

Validation only (default):

```bash
python3 scripts/finalize-draft-release.py \
  --version "<ver>" --sha "<full-sha>" --repo finogeeks/fintether
```

Finalize checks the complete asset set, checksums, and that `release-metadata.json` `source_commit_sha` matches `--sha`.

After the GitHub release is **published** (assets downloadable from the Releases page), on **Linux x86_64** run the controllable smoke check against the hosted binaries:

```bash
FINTETHER_VERSION="<ver>" bash scripts/first-task-check.sh
```

That script downloads gateway and `fintetherd` archives from the published release; it cannot pass before publish.

Publish GitHub release (creates tag) — **maintainer approval required**:

```bash
python3 scripts/finalize-draft-release.py \
  --version "<ver>" --sha "<full-sha>" --repo finogeeks/fintether \
  --publish-github
```

## Phase 4 — Multi-arch GHCR index and mirror (manual, post-publish)

After the GitHub release `v<ver>` is **published** (not draft) and the git tag exists, operators may mirror the same **multi-arch** gateway image (`linux/amd64` + `linux/arm64`) to additional registries. Nothing in this phase runs automatically on publish.

| Registry | Image reference |
|----------|-----------------|
| GitHub Container Registry (source) | `ghcr.io/finogeeks/fintether-gateway:<ver>` |
| Docker Hub | `docker.io/<DOCKERHUB_NAMESPACE>/fintether-gateway:<ver>` |
| Alibaba Cloud ACR | `<ACR_REGISTRY>/<ACR_NAMESPACE>/fintether-gateway:<ver>` |

Workflow: [`.github/workflows/publish-images.yml`](../.github/workflows/publish-images.yml) — **`workflow_dispatch` only** (same restriction as Release). Inputs: `version`, optional `dockerhub` and `acr` (default `true`). Top-level `permissions: {}`; the job uses `contents: read` and `packages: read` only (GHCR is read-only; the workflow never pushes to GHCR).

**Repository variables (names only):** `DOCKERHUB_NAMESPACE`, `DOCKERHUB_USERNAME`, `ACR_REGISTRY`, `ACR_NAMESPACE`, `ACR_USERNAME`.

**Repository secrets (names only):** `DOCKERHUB_TOKEN`, `ALIYUN_ACR_PASSWORD`.

If a destination’s variables or secrets are unset, that registry is **skipped** with a job notice. Each destination must match the GHCR index **digest** exactly; the workflow job summary lists digests and platforms. Users can verify with `crane digest <ref>` (or `docker buildx imagetools inspect <ref>`) and compare across registries. **No `latest` tag** is created or moved.

**Dispatch:** GitHub → Actions → **Publish images** → Run workflow → set `version` to the published semver (no `v` prefix).

**Prerequisite:** `ghcr.io/finogeeks/fintether-gateway:<ver>` must already exist as a manifest list with **exactly** `linux/amd64` and `linux/arm64` (pushed during release promotion, not by this mirror workflow). If `crane manifest` or `crane digest` fails, or platforms are wrong, the job **fails** and does not write to GHCR. The workflow only `crane copy`s that index to Docker Hub and ACR when configured.

Local equivalent (with `crane`, `gh`, and registry logins; read-only on GHCR):

```bash
export VERSION="<ver>"
export MIRROR_DOCKERHUB=true MIRROR_ACR=true
# set DOCKERHUB_* / ACR_* / ALIYUN_ACR_PASSWORD as needed
bash scripts/mirror-gateway-image.sh
```

Legacy single-arch promotion from one `docker save` tarball (maintainer shell, amd64-only) remains available:

```bash
gh release download "v<ver>" --repo finogeeks/fintether -D /tmp/release-check
bash scripts/promote-release-container.sh <ver> \
  /tmp/release-check/fintether-gateway-v<ver>-linux-amd64.docker.tar \
  ghcr.io/<org>/fintether-gateway
```

`promote-release-container.sh` rejects version `latest` and image refs ending in `:latest`. Pass the **registry repository name you operate**; this repo does not assume an existing registry configuration. Authentication uses normal `gh auth` / `docker login` — no credentials in git.

### Recovery

- **GitHub published, registry push failed:** re-run `promote-release-container.sh` with the same tarball; do not republish GitHub.
- **Registry pushed, GitHub still draft:** complete GitHub publish when ready; image digest is already recorded locally from `docker push`.
- **Rollback:** publish a **previous** release version again (re-run workflow or re-publish old draft). **Do not** retag an old digest with a new version number.

## Official MCP Registry listing

The gateway image can be listed in the [Official MCP Registry](https://modelcontextprotocol.io/registry/quickstart) as `io.github.finogeeks/fintether`. The registry stores metadata only; it does not host or run the image.

- **Label.** `packaging/gateway/Dockerfile` sets `io.modelcontextprotocol.server.name="io.github.finogeeks/fintether"`. For an OCI package, the registry fetches the public image and requires this label to equal the `name` in `server.json`. Images built before the label was added (including `0.1.2`) do not carry it and cannot be listed as they are. Update the registry `server.json` package reference each release that should be listed.
- **Package.** `server.json` uses one `oci` package whose `identifier` is the full labeled image reference (registry, repository and tag) and whose `version` matches the release. It declares the `streamable-http` transport with the URL template `https://{gateway}/mcp`, where `gateway` is the host (and port, if not 443) of the operator's own gateway. There is no `remotes` entry, because no hosted gateway exists.
- **Publish.** Run `mcp-publisher validate`, authenticate as an owner of the `finogeeks` GitHub organization (`mcp-publisher login github`), then `mcp-publisher publish`. Publishing is a separate, explicitly authorized step, like the registry promotion above.
- **Verify.** `curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.finogeeks/fintether"`, and check the label on every platform with `crane config <image>@<platform-digest>`.

## Limitations (unchanged)

- macOS ARM64 and Linux/Windows binaries are **unsigned / unnotarized** (see `package-release.sh` README stubs).
- No auto-updater in this path.
- Root [`Dockerfile`](../Dockerfile) remains the **e2e test harness** only; production gateway packaging uses `packaging/gateway/Dockerfile`.
- Gateway remains **Linux-only** in release artifacts (no macOS/Windows gateway tarballs).

## Builder-neutral release binaries and tarballs

Hosted Actions jobs (Linux, macOS, Windows) and optional owner Mac rebuilds should **source** `scripts/release-rustflags.sh` before `cargo build --release` so panic paths and debug metadata use neutral prefixes (`/cargo`, `/rustc`, `/build`, `/home`) instead of the builder’s absolute paths. The helper preserves any `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` already set.

`scripts/package-release.sh` wraps every `.tar.gz` it writes:

- `COPYFILE_DISABLE=1` (no AppleDouble `._*` entries on macOS)
- root ownership in the archive (`0:0`)
- `scripts/check-release-artifact.sh` on the tarball (fails on home/username path leaks in binaries, `._*` members, or non-root ownership)

Owner Mac steps are documented in [`packaging/OWNER-BUILD-macos-device.md`](../packaging/OWNER-BUILD-macos-device.md). The **Release packaging hygiene** workflow runs reduced release builds plus `check-release-artifact.sh` on pull requests that touch packaging scripts (Linux, macOS, and Windows jobs).

## Local release-script tests

Run offline unit checks (no uploads, no Docker required):

```bash
python3 scripts/tests/test_release_scripts.py -v
```

`scripts/test-ci-local.sh` (via `make test-ci`) runs the same Python suite **before** Cargo workspace tests. Hosted GitHub Actions CI may still be disabled; do not treat a disabled workflow as having executed these tests.
