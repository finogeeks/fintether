#!/usr/bin/env bash
# Merge hosted artifacts, write release-metadata.json and SHA256SUMS (hosted scope only).
# Usage: collect-hybrid-release-assets.sh <version> <sha> <assets-dir> [artifact-tree...]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [[ $# -lt 3 ]]; then
  echo "usage: $0 <version> <sha> <out-dir> [paths-to-copy-from...]" >&2
  exit 2
fi

VERSION="$1"
SHA="$2"
OUT_DIR="$3"
shift 3

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

while [[ $# -gt 0 ]]; do
  src="$1"
  shift
  if [[ -d "$src" ]]; then
    find "$src" -type f \( -name '*.zip' -o -name '*.tar.gz' -o -name '*.docker.tar' \) -exec cp {} "$OUT_DIR/" \;
  elif [[ -f "$src" ]]; then
    cp "$src" "$OUT_DIR/"
  fi
done

for bootstrap in install-gateway.sh install-windows.ps1 install-fintetherd.cmd; do
  src="${ROOT}/${bootstrap}"
  if [[ -f "$src" ]]; then
    cp "$src" "$OUT_DIR/"
  else
    echo "missing release bootstrap script: ${src}" >&2
    exit 1
  fi
done

IMG_AMD64="fintether-gateway-v${VERSION}-linux-amd64.docker.tar"
IMG_ARM64="fintether-gateway-v${VERSION}-linux-arm64.docker.tar"
GW_X64="fintether-gateway-v${VERSION}-linux-x64.tar.gz"
GW_ARM64="fintether-gateway-v${VERSION}-linux-arm64.tar.gz"
DAEMON_X64="fintetherd-v${VERSION}-linux-x64.tar.gz"
DAEMON_MAC="fintetherd-v${VERSION}-macos-arm64.tar.gz"
DAEMON_WIN="fintetherd-v${VERSION}-windows-x64.zip"

python3 - "$VERSION" "$SHA" "$OUT_DIR" "$IMG_AMD64" "$IMG_ARM64" "$GW_X64" "$GW_ARM64" "$DAEMON_X64" "$DAEMON_MAC" "$DAEMON_WIN" "$ROOT/scripts" <<'PY'
import sys
from pathlib import Path

(
    version,
    sha,
    out_dir,
    img_amd64,
    img_arm64,
    gw_x64,
    gw_arm64,
    daemon_x64,
    daemon_mac,
    daemon_win,
    _scripts,
) = sys.argv[1:12]
sys.path.insert(0, _scripts)
from release_common import release_metadata, write_release_metadata, write_sha256sums
out = Path(out_dir)
meta = release_metadata(
    version=version,
    sha=sha,
    image_ref=f"fintether-gateway:{version}",
    image_archive=img_amd64,
)
meta["image_archives"] = {
    "linux/amd64": img_amd64,
    "linux/arm64": img_arm64,
}
meta["gateway_binary_archives"] = [gw_x64, gw_arm64]
meta["gateway_binary_link"] = "musl-static (x86_64-unknown-linux-musl / aarch64-unknown-linux-musl)"
meta["linux_device_archive"] = daemon_x64
meta["linux_device_link"] = "musl-static (x86_64-unknown-linux-musl)"
meta["macos_device_archive"] = daemon_mac
meta["macos_device_link"] = "aarch64-apple-darwin (GitHub Actions macos-latest)"
meta["windows_device_archive"] = daemon_win
meta["windows_device_link"] = "x86_64-pc-windows-msvc (GitHub Actions windows-latest)"
write_release_metadata(out / "release-metadata.json", meta)
write_sha256sums(out)
PY

echo "release assets in ${OUT_DIR}:"
ls -la "$OUT_DIR"
cat "${OUT_DIR}/SHA256SUMS"