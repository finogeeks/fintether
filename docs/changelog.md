# User-facing changelog

Short notes for operators and first-time installers. Engineering release automation is in [releasing.md](releasing.md).

## v0.2.0 (2026-12-07)

Published Standard release: [GitHub release v0.2.0](https://github.com/finogeeks/fintether/releases/tag/v0.2.0).

Highlights for setup:

- **`install-gateway.sh`** is shipped as a [release asset](https://github.com/finogeeks/fintether/releases/tag/v0.2.0) (not only via `raw.githubusercontent.com`). Download `SHA256SUMS` from the same page and verify before running.
- **Gateway setup host** stays **`http://127.0.0.1:8790`**. In Docker, publish **`127.0.0.1:8790:8790`**; host port 8790 cannot be remapped the way HTTPS 8788 can.
- **Hermes** should use **`auth: oauth`** with default CIMD/DCR; you do not need `cimd: false` on v0.2.0. Finish `fintetherd install` within about a minute while the sign-in page is open.
- **Device installs:** macOS arm64 and Linux x64. A Windows `fintetherd` zip is on the release for convenience; Windows is not part of Standard support.

Changes since v0.1.2 that matter to installers but were easy to miss in the published GitHub release notes:

- [#97](https://github.com/finogeeks/fintether/pull/97) — raised the CIMD redirect-URI cap (Hermes default CIMD works without disabling CIMD).
- [#98](https://github.com/finogeeks/fintether/pull/98) — leftover owner consent handling for some CIMD authorize paths.
- [#99](https://github.com/finogeeks/fintether/pull/99) — `install-gateway.sh` added to release assets.