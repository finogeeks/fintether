#!/usr/bin/env sh
# Install fintetherd from GitHub releases (finogeeks/fintether).
# Intended usage (pin the script to a release tag; main tracks development):
#   VER=0.1.2
#   curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
# Convenience (tracks main, not recommended for production):
#   curl -fsSL https://raw.githubusercontent.com/finogeeks/fintether/main/install.sh | sh
# Local archive (checksum not verified — use release SHA256SUMS separately):
#   sh install.sh /path/to/fintetherd-vX-macos-arm64.tar.gz

# FINTETHER_INSTALL_LIB_INLINE
fintether_die() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

fintether_info() {
  printf '==> %s\n' "$1" >&2
}

fintether_need_cmd() {
  command -v "$1" >/dev/null 2>&1 || fintether_die "missing required command: $1"
}

fintether_strip_v() {
  # shellcheck disable=SC2001
  echo "$1" | sed 's/^v//'
}

fintether_validate_version() {
  ver="$1"
  printf '%s\n' "$ver" | awk '
    /^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$/ { ok=1 }
    END { exit ok ? 0 : 1 }
  ' || fintether_die "invalid version: ${ver} (expected semver like 0.1.0, optional -/+ suffix)"
}

fintether_validate_repo() {
  repo="$1"
  printf '%s\n' "$repo" | awk -F/ '
    NF == 2 && $1 ~ /^[A-Za-z0-9._-]+$/ && $2 ~ /^[A-Za-z0-9._-]+$/ { ok = 1 }
    END { exit ok ? 0 : 1 }
  ' || fintether_die "invalid FINTETHER_REPO: ${repo} (expected owner/name)"
}

fintether_validate_download_base() {
  base="${1:-}"
  [ -n "$base" ] || return 0
  case "$base" in
    http://*)
      fintether_die "FINTETHER_DOWNLOAD_BASE must not use http://"
      ;;
    --*)
      fintether_die "invalid FINTETHER_DOWNLOAD_BASE: ${base}"
      ;;
    -*)
      fintether_die "invalid FINTETHER_DOWNLOAD_BASE: ${base}"
      ;;
  esac
}

fintether_reject_unexpanded_tilde() {
  case "$1" in
    "~"|"~"/*|"~root"|"~root"/*)
      fintether_die "please expand ~ in path (use an absolute path like \$HOME/...)"
      ;;
  esac
}

fintether_reject_writable_install_dir() {
  dir="$1"
  if [ ! -d "$dir" ]; then
    return 0
  fi
  if perms="$(stat -c '%a' "$dir" 2>/dev/null)"; then
    :
  elif perms="$(stat -f '%OLp' "$dir" 2>/dev/null)"; then
    :
  else
    return 0
  fi
  others="${perms#"${perms%?}"}"
  rest="${perms%?}"
  group="${rest#"${rest%?}"}"
  case "$others" in 2|3|6|7)
    fintether_die "refusing group- or world-writable install dir: ${dir} (mode ${perms})"
    ;;
  esac
  case "$group" in 2|3|6|7)
    fintether_die "refusing group- or world-writable install dir: ${dir} (mode ${perms})"
    ;;
  esac
}

fintether_stat_mode() {
  path="$1"
  if stat -c '%a' "$path" 2>/dev/null; then
    return 0
  fi
  stat -f '%OLp' "$path"
}

fintether_xml_escape() {
  # shellcheck disable=SC2001
  printf '%s' "$1" | sed \
    -e 's/&/\&amp;/g' \
    -e 's/</\&lt;/g' \
    -e 's/>/\&gt;/g' \
    -e 's/"/\&quot;/g'
}

fintether_curl_https() {
  url="$1"
  dest="$2"
  case "$url" in
    https://*) ;;
    *)
      fintether_die "refusing non-HTTPS download URL: ${url}"
      ;;
  esac
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --retry-delay 1 -o "$dest" -- "$url" \
    || fintether_die "download failed: ${url}"
}

fintether_gateway_test_mode() {
  [ "${FINTETHER_INSTALL_GATEWAY_ALLOW_NONROOT:-0}" = "1" ] \
    && [ -n "${FINTETHER_GATEWAY_TEST_ROOT:-}" ]
}

fintether_safe_tar_extract() {
  archive="$1"
  if ! tar -tzf "$archive" | awk '
    /^\// { exit 1 }
    {
      n = split($0, a, "/")
      for (i = 1; i <= n; i++) {
        if (a[i] == "..") {
          exit 1
        }
      }
    }
    END { exit 0 }
  '; then
    fintether_die "archive contains unsafe paths (absolute or ..): ${archive}"
  fi
  tar -xzf "$archive"
}

fintether_resolve_version() {
  if [ -z "${VERSION_RAW:-}" ]; then
    if [ -n "${FINTETHER_DOWNLOAD_BASE:-}" ]; then
      if [ -f "${FINTETHER_DOWNLOAD_BASE%/}/release-metadata.json" ]; then
        if command -v python3 >/dev/null 2>&1; then
          VERSION_STRIP="$(
            python3 - "${FINTETHER_DOWNLOAD_BASE%/}/release-metadata.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    print(json.load(f).get("version", "") or "")
PY
          )"
        else
          VERSION_STRIP="$(
            sed -En 's/.*"version"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p' \
              "${FINTETHER_DOWNLOAD_BASE%/}/release-metadata.json" | head -n 1
          )"
        fi
      else
        fintether_die "FINTETHER_VERSION unset and no release-metadata.json under FINTETHER_DOWNLOAD_BASE"
      fi
    else
      # shellcheck disable=SC2153
      fintether_info "resolving latest release for https://github.com/${REPO}"
      latest_json="$(mktemp)"
      if ! curl --proto '=https' --proto-redir '=https' -fsSL \
        -o "$latest_json" -- "https://api.github.com/repos/${REPO}/releases/latest"; then
        rm -f "$latest_json"
        fintether_die "could not fetch latest release from GitHub; pin a version with FINTETHER_VERSION=x.y.z"
      fi
      if command -v python3 >/dev/null 2>&1; then
        VERSION_STRIP="$(
          python3 - "$latest_json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    d = json.load(f)
tag = d.get("tag_name", "") or ""
print(tag.lstrip("v"))
PY
        )"
      else
        VERSION_STRIP="$(
          sed -En 's/.*"tag_name"[[:space:]]*:[[:space:]]*"(v?[0-9][^"]*)".*/\1/p' "$latest_json" | head -n 1 | sed 's/^v//'
        )"
      fi
      rm -f "$latest_json"
    fi
    [ -n "${VERSION_STRIP:-}" ] || fintether_die "could not parse latest release tag; pin a version with FINTETHER_VERSION=x.y.z"
  else
    VERSION_STRIP="$(fintether_strip_v "$VERSION_RAW")"
  fi
  fintether_validate_version "$VERSION_STRIP"
  version_tag="v${VERSION_STRIP}"
}

fintether_fetch_file() {
  url="$1"
  dest="$2"
  case "$url" in
    file://*)
      if [ -z "${FINTETHER_DOWNLOAD_BASE:-}" ]; then
        fintether_die "file:// fetch requires FINTETHER_DOWNLOAD_BASE (offline tests only)"
      fi
      cp "${url#file://}" "$dest" || fintether_die "could not copy ${url}"
      ;;
    /*|./*|../*)
      if [ -z "${FINTETHER_DOWNLOAD_BASE:-}" ]; then
        fintether_die "local path fetch requires FINTETHER_DOWNLOAD_BASE (offline tests only)"
      fi
      cp "$url" "$dest" || fintether_die "could not copy ${url}"
      ;;
    https://*)
      fintether_curl_https "$url" "$dest"
      ;;
    *)
      fintether_die "refusing download URL (HTTPS required): ${url}"
      ;;
  esac
}

fintether_release_base() {
  if [ -n "${FINTETHER_DOWNLOAD_BASE:-}" ]; then
    fintether_validate_download_base "$FINTETHER_DOWNLOAD_BASE"
    base="${FINTETHER_DOWNLOAD_BASE%/}"
    case "$base" in
      /*|./*|../*)
        printf '%s' "$base"
        ;;
      file://*)
        printf '%s' "${base#file://}"
        ;;
      *)
        printf '%s' "$base"
        ;;
    esac
  else
    printf 'https://github.com/%s/releases/download/%s' "$REPO" "$version_tag"
  fi
}

fintether_verify_archive_checksum() {
  archive_name="$1"
  if [ "${SKIP_CHECKSUM:-0}" = "1" ]; then
    fintether_info "WARNING: skipping checksum verification (${SKIP_CHECKSUM_ENV_NAME}=1)"
    return 0
  fi
  sums_name="${2:-SHA256SUMS}"
  [ -f "$sums_name" ] || fintether_die "missing ${sums_name}"
  c="$(
    awk -v f="$archive_name" 'NF >= 2 && $NF == f { c++ } END { print c + 0 }' "$sums_name"
  )"
  if [ "$c" -ne 1 ]; then
    fintether_die "expected exactly one SHA256 line for ${archive_name} in ${sums_name} (found ${c})"
  fi
  expected_hash="$(
    awk -v f="$archive_name" 'NF >= 2 && $NF == f { print $1; exit }' "$sums_name"
  )"
  [ -n "$expected_hash" ] || fintether_die "empty hash in ${sums_name} for ${archive_name}"
  if ! printf '%s\n' "$expected_hash" | awk 'length($0)==64 && $0 ~ /^[0-9a-fA-F]+$/ { ok=1 } END { exit ok?0:1 }'; then
    fintether_die "invalid SHA256 in ${sums_name} for ${archive_name} (expected 64 hex chars)"
  fi
  expected_hash="$(printf '%s' "$expected_hash" | tr '[:upper:]' '[:lower:]')"
  if command -v shasum >/dev/null 2>&1; then
    actual_hash="$(shasum -a 256 "$archive_name" | awk '{print $1}')"
  elif command -v sha256sum >/dev/null 2>&1; then
    actual_hash="$(sha256sum "$archive_name" | awk '{print $1}')"
  else
    fintether_die "neither shasum nor sha256sum is available; install one, or set ${SKIP_CHECKSUM_ENV_NAME}=1"
  fi
  actual_hash="$(printf '%s' "$actual_hash" | tr '[:upper:]' '[:lower:]')"
  if [ "$expected_hash" != "$actual_hash" ]; then
    fintether_die "SHA256 mismatch for ${archive_name} (expected ${expected_hash}, got ${actual_hash})"
  fi
  fintether_info "checksum OK (${archive_name})"
}

fintether_gateway_mkdir_owned() {
  dir="$1"
  if fintether_gateway_test_mode; then
    install -d -m 700 "$dir"
  else
    install -d -m 700 -o fintether -g fintether "$dir" \
      || fintether_die "could not create ${dir} owned by fintether:fintether"
  fi
}

fintether_gateway_tighten_dir() {
  dir="$1"
  if [ ! -d "$dir" ]; then
    return 0
  fi
  if fintether_gateway_test_mode; then
    chmod 700 "$dir" 2>/dev/null || true
    return 0
  fi
  chmod 700 "$dir" || fintether_die "could not chmod 700 ${dir}"
  chown fintether:fintether "$dir" || fintether_die "could not chown fintether:fintether ${dir}"
}

fintether_gateway_preflight_enable() {
  env_file="$1"
  tls_dir="$2"
  cert="${tls_dir}/fullchain.pem"
  key="${tls_dir}/privkey.pem"
  if [ ! -f "$cert" ] || [ ! -f "$key" ]; then
    fintether_die "--enable requires TLS files ${cert} and ${key}"
  fi
  if grep -q 'gw\.example\.com' "$env_file" 2>/dev/null; then
    fintether_die "--enable refused: edit ${env_file} and set a real FINTETHER_OWNER_ORIGIN (template still references gw.example.com)"
  fi
}
usage() {
  cat <<'EOF' >&2
Usage:
  install.sh [--version <x.y.z|vx.y.z>] [--service] [path/to/local.tar.gz]

Environment:
  FINTETHER_VERSION                 Install this version (default: latest release).
  FINTETHER_INSTALL_DIR             Override install directory.
  FINTETHER_REPO                    GitHub owner/name (default: finogeeks/fintether).
  FINTETHER_DOWNLOAD_BASE           Local directory for offline tests only.
  FINTETHER_INSECURE_SKIP_CHECKSUM  Set to 1 to skip SHA256 verification (not recommended).
  FINTETHER_MOCK_UNAME_S / _M       Override uname for tests only.

Platforms: macOS arm64 and Linux x86_64 (this script). Windows x64: install-windows.ps1 or install-fintetherd.cmd.
Local archive path: checksum is not verified (verify against SHA256SUMS yourself).
EOF
}

main() {
  set -eu

  REPO="${FINTETHER_REPO:-finogeeks/fintether}"
  VERSION_RAW="${FINTETHER_VERSION:-}"
  SKIP_CHECKSUM="${FINTETHER_INSECURE_SKIP_CHECKSUM:-0}"
  SKIP_CHECKSUM_ENV_NAME="FINTETHER_INSECURE_SKIP_CHECKSUM"
  WRITE_SERVICE=0
  LOCAL_ARCHIVE=""

  fintether_validate_repo "$REPO"
  if [ -n "${FINTETHER_DOWNLOAD_BASE:-}" ]; then
    fintether_validate_download_base "$FINTETHER_DOWNLOAD_BASE"
  fi

  while [ "$#" -gt 0 ]; do
    case "$1" in
      -h|--help)
        usage
        return 0
        ;;
      --version)
        [ "$#" -ge 2 ] || fintether_die "--version requires a value"
        VERSION_RAW="$2"
        shift 2
        ;;
      --service)
        WRITE_SERVICE=1
        shift
        ;;
      *)
        if [ -f "$1" ]; then
          LOCAL_ARCHIVE="$1"
          shift
        else
          fintether_die "unknown argument: $1 (see --help)"
        fi
        ;;
    esac
  done

  effective_uid="$(id -u)"
  if [ -n "${FINTETHER_MOCK_ID_U:-}" ]; then
    effective_uid="$FINTETHER_MOCK_ID_U"
  fi
  if [ "$effective_uid" -eq 0 ]; then
    fintether_die "install.sh is a user-level installer; do not run as root"
  fi

  os="${FINTETHER_MOCK_UNAME_S:-$(uname -s)}"
  arch="${FINTETHER_MOCK_UNAME_M:-$(uname -m)}"

  INSTALL_KIND=""
  case "$os" in
    Darwin)
      case "$arch" in
        arm64)
          INSTALL_KIND="macos-arm64"
          DEFAULT_INSTALL_DIR="${HOME}/Library/Application Support/FinTether/bin"
          ;;
        x86_64|i386)
          fintether_die "macOS on Intel (x86_64) is not supported; FinTether device installs require Apple silicon (arm64)."
          ;;
        *)
          fintether_die "unsupported macOS machine: ${arch}"
          ;;
      esac
      ;;
    Linux)
      case "$arch" in
        x86_64|amd64)
          INSTALL_KIND="linux-x64"
          DEFAULT_INSTALL_DIR="${HOME}/.local/bin"
          ;;
        aarch64|arm64)
          fintether_die "Linux arm64 device installs are not supported yet; use Linux x86_64 or macOS arm64."
          ;;
        *)
          fintether_die "unsupported Linux machine: ${arch}"
          ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*|Windows*)
      fintether_die "use install-windows.ps1 or install-fintetherd.cmd (see docs/fintetherd.md). install.sh is Unix-only."
      ;;
    *)
      fintether_die "unsupported OS: ${os}"
      ;;
  esac

  INSTALL_DIR="${FINTETHER_INSTALL_DIR:-$DEFAULT_INSTALL_DIR}"
  fintether_reject_unexpanded_tilde "$INSTALL_DIR"
  fintether_reject_writable_install_dir "$INSTALL_DIR"

  stage="$(mktemp -d)"
  cleanup_stage() {
    rm -rf "$stage" >/dev/null 2>&1 || true
  }
  trap cleanup_stage INT TERM EXIT

  if [ -n "$LOCAL_ARCHIVE" ]; then
    archive_name="$(basename "$LOCAL_ARCHIVE")"
    case "$archive_name" in
      *-macos-arm64.tar.gz)
        [ "$INSTALL_KIND" = "macos-arm64" ] \
          || fintether_die "archive ${archive_name} is for macOS arm64; this host is ${os}/${arch}"
        ;;
      *-linux-x64.tar.gz)
        [ "$INSTALL_KIND" = "linux-x64" ] \
          || fintether_die "archive ${archive_name} is for Linux x64; this host is ${os}/${arch}"
        ;;
      *)
        fintether_die "local archive name must be fintetherd-v<ver>-macos-arm64.tar.gz or fintetherd-v<ver>-linux-x64.tar.gz"
        ;;
    esac
    fintether_info "local archive: skipping checksum verification (verify against release SHA256SUMS if needed)"
    cp "$LOCAL_ARCHIVE" "$stage/$archive_name"
    cd "$stage" || fintether_die "could not enter temp directory"
    inner_dir="${archive_name%.tar.gz}"
  else
    fintether_need_cmd curl
    fintether_need_cmd mkdir
    fintether_need_cmd mktemp
    fintether_need_cmd tar
    fintether_need_cmd install
    fintether_resolve_version
    archive_name="fintetherd-v${VERSION_STRIP}-${INSTALL_KIND}.tar.gz"
    inner_dir="fintetherd-v${VERSION_STRIP}-${INSTALL_KIND}"
    base="$(fintether_release_base)"
    sums_url="${base}/SHA256SUMS"
    archive_url="${base}/${archive_name}"
    cd "$stage" || fintether_die "could not enter temp directory"
    fintether_info "downloading ${archive_url}"
    fintether_fetch_file "$archive_url" "$archive_name"
    if [ "$SKIP_CHECKSUM" != "1" ]; then
      fintether_info "downloading ${sums_url}"
      fintether_fetch_file "$sums_url" SHA256SUMS
      fintether_verify_archive_checksum "$archive_name"
    else
      fintether_info "WARNING: skipping checksum verification (${SKIP_CHECKSUM_ENV_NAME}=1)"
    fi
  fi

  fintether_need_cmd tar
  fintether_need_cmd install
  fintether_info "extracting ${archive_name}"
  fintether_safe_tar_extract "$archive_name"
  [ -d "$inner_dir" ] || fintether_die "expected directory missing after extract: ${inner_dir}"
  bin="$inner_dir/fintetherd"
  [ -f "$bin" ] || fintether_die "expected binary missing: ${inner_dir}/fintetherd"

  fintether_info "installing to ${INSTALL_DIR}"
  mkdir -p "$INSTALL_DIR" || fintether_die "could not create install dir: ${INSTALL_DIR}"
  install -m 0755 "$bin" "${INSTALL_DIR}/fintetherd"

  if [ "$INSTALL_KIND" = "macos-arm64" ]; then
    MAC_ROOT="${HOME}/Library/Application Support/FinTether"
    UNINSTALL_DEST="${MAC_ROOT}/uninstall-macos.sh"
    mkdir -p "$MAC_ROOT"
    # FINTETHER_MACOS_UNINSTALL_INLINE
    cat > "$UNINSTALL_DEST" <<'UNINSTALL'
#!/usr/bin/env bash
# Remove user-local fintetherd installed by install.sh (does not delete enrollment data elsewhere).
set -euo pipefail

ROOT="${HOME}/Library/Application Support/FinTether"
for label in ai.finaios.fintetherd com.fintether.review.daemon; do
  PLIST="${HOME}/Library/LaunchAgents/${label}.plist"
  if [[ -f "$PLIST" ]]; then
    launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
    rm -f "$PLIST"
  fi
done

rm -f "${ROOT}/launchd/ai.finaios.fintetherd.plist"
rmdir "${ROOT}/launchd" 2>/dev/null || true
rm -f "${ROOT}/bin/fintetherd"
rmdir "${ROOT}/bin" 2>/dev/null || true
rm -f "${ROOT}/README-INSTALLED.txt" "${ROOT}/uninstall-macos.sh"
rmdir "${ROOT}" 2>/dev/null || true

echo "Removed FinTether user install under ${ROOT} (if present)."
UNINSTALL
    chmod 0755 "$UNINSTALL_DEST"
    cat > "${MAC_ROOT}/README-INSTALLED.txt" <<README
FinTether device daemon (unsigned).

Binary: ${INSTALL_DIR}/fintetherd
Uninstall: ${UNINSTALL_DEST}

Pair and connect before enabling a background service.
See https://github.com/finogeeks/fintether/blob/main/docs/fintetherd.md
README
    fintether_info "Uninstall: ${UNINSTALL_DEST}"
    fintether_info "macOS Gatekeeper may block unsigned fintetherd until you allow it in System Settings → Privacy & Security (see docs/fintetherd.md)."
  fi

  if [ "$WRITE_SERVICE" -eq 1 ]; then
    if [ "$INSTALL_KIND" = "linux-x64" ]; then
      UNIT_DIR="${HOME}/.config/systemd/user"
      mkdir -p "$UNIT_DIR"
      cat > "${UNIT_DIR}/fintetherd.service" <<UNIT
[Unit]
Description=FinTether device daemon
After=network-online.target

[Service]
ExecStart=${INSTALL_DIR}/fintetherd connect \\
  --data-dir %h/.local/share/fintetherd \\
  --read-root %h/.local/share/fintetherd/read \\
  --write-root %h/.local/share/fintetherd/write \\
  --policy-file %h/.local/share/fintetherd/policy.json
Restart=on-failure

[Install]
WantedBy=default.target
UNIT
      fintether_info "Wrote ${UNIT_DIR}/fintetherd.service (not enabled). After pairing:"
      fintether_info "  systemctl --user daemon-reload"
      fintether_info "  systemctl --user enable --now fintetherd"
      fintether_info "  loginctl enable-linger \"\$USER\""
    else
      MAC_ROOT="${HOME}/Library/Application Support/FinTether"
      PLIST_STAGED="${MAC_ROOT}/launchd/ai.finaios.fintetherd.plist"
      PLIST_DEST="${HOME}/Library/LaunchAgents/ai.finaios.fintetherd.plist"
      mkdir -p "${MAC_ROOT}/launchd"
      bin_x="$(fintether_xml_escape "${INSTALL_DIR}/fintetherd")"
      data="${HOME}/.local/share/fintetherd"
      data_x="$(fintether_xml_escape "$data")"
      data_rx="$(fintether_xml_escape "${data}/read")"
      data_wx="$(fintether_xml_escape "${data}/write")"
      data_px="$(fintether_xml_escape "${data}/policy.json")"
      log_x="$(fintether_xml_escape "${data}/daemon.log")"
      err_x="$(fintether_xml_escape "${data}/daemon.err.log")"
      cat > "$PLIST_STAGED" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>ai.finaios.fintetherd</string>
  <key>ProgramArguments</key>
  <array>
    <string>${bin_x}</string>
    <string>connect</string>
    <string>--data-dir</string><string>${data_x}</string>
    <string>--read-root</string><string>${data_rx}</string>
    <string>--write-root</string><string>${data_wx}</string>
    <string>--policy-file</string><string>${data_px}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${log_x}</string>
  <key>StandardErrorPath</key><string>${err_x}</string>
</dict>
</plist>
PLIST
      fintether_info "Wrote staged LaunchAgent ${PLIST_STAGED} (not loaded)."
      fintether_info "After pairing, copy it into LaunchAgents and bootstrap:"
      fintether_info "  cp \"${PLIST_STAGED}\" \"${PLIST_DEST}\""
      fintether_info "  launchctl bootstrap \"gui/$(id -u)\" \"${PLIST_DEST}\""
      fintether_info "  launchctl enable \"gui/$(id -u)/ai.finaios.fintetherd\""
    fi
  fi

  if command -v fintetherd >/dev/null 2>&1; then
    first="$(command -v fintetherd)"
    fintether_info "installed: ${INSTALL_DIR}/fintetherd (first on PATH: ${first})"
  else
    fintether_info "installed: ${INSTALL_DIR}/fintetherd (not on PATH yet)"
    fintether_info "add to your shell session: export PATH=\"${INSTALL_DIR}:\$PATH\""
  fi

  fintether_info "done"
}

main "$@"
