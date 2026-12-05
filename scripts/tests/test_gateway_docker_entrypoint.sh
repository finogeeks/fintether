#!/usr/bin/env bash
# Exercise packaging/gateway/docker-entrypoint.sh (Standard vs legacy paths).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ENTRYPOINT="$ROOT/packaging/gateway/docker-entrypoint.sh"

tmpdir=""
mock_bin=""
cleanup() {
  if [[ -n "$tmpdir" && -d "$tmpdir" ]]; then
    rm -rf "$tmpdir"
  fi
}
trap cleanup EXIT

setup_mock_gateway() {
  tmpdir="$(mktemp -d)"
  mock_bin="$tmpdir/bin"
  mkdir -p "$mock_bin" "$tmpdir/tls" "$tmpdir/data"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$tmpdir/tls/key.pem" -out "$tmpdir/tls/cert.pem" \
    -days 1 -subj "/CN=entrypoint-test" >/dev/null 2>&1
  cat >"$mock_bin/fintether-gateway" <<'STUB'
#!/usr/bin/env bash
echo "GATEWAY_EXEC:$*"
echo "ENV_OWNER_ORIGIN:${FINTETHER_OWNER_ORIGIN:-}"
echo "ENV_HTTP_BIND:${FINTETHER_HTTP_BIND:-}"
echo "ENV_ADMIN_TOKEN_SET:$([[ -n ${FINTETHER_ADMIN_TOKEN:-} ]] && echo yes || echo no)"
echo "ENV_SETUP_BIND:${FINTETHER_OWNER_SETUP_BIND:-}"
echo "ENV_SETUP_CONFIRM:${FINTETHER_OWNER_SETUP_CONFIRM_CONTAINER_BIND:-}"
exit 0
STUB
  chmod +x "$mock_bin/fintether-gateway"
}

run_entrypoint() {
  env PATH="$mock_bin:${PATH#:}" \
    FINTETHER_GATEWAY_IN_CONTAINER=1 \
    FINTETHER_TLS_CERT="$tmpdir/tls/cert.pem" \
    FINTETHER_TLS_KEY="$tmpdir/tls/key.pem" \
    FINTETHER_DATA_DIR="$tmpdir/data" \
    bash "$ENTRYPOINT" "$@" 2>&1
}

fail_entrypoint() {
  if run_entrypoint "$@" >/dev/null 2>&1; then
    echo "expected entrypoint failure: $*" >&2
    exit 1
  fi
}

setup_mock_gateway

# Standard: owner origin via env, no legacy tokens
export FINTETHER_OWNER_ORIGIN='https://gw.example.com:8788'
out="$(run_entrypoint)"
unset FINTETHER_OWNER_ORIGIN
echo "$out" | grep -q 'ENV_ADMIN_TOKEN_SET:no'
echo "$out" | grep -q 'ENV_HTTP_BIND:0.0.0.0:8788'
echo "$out" | grep -q 'ENV_OWNER_ORIGIN:https://gw.example.com:8788'
echo "$out" | grep -q 'ENV_SETUP_BIND:0.0.0.0:8790'
echo "$out" | grep -q 'ENV_SETUP_CONFIRM:1'
echo "$out" | grep -q '127.0.0.1:8790:8790'
echo "$out" | grep -q 'GATEWAY_EXEC:'

# Standard: owner origin via argv
out="$(run_entrypoint --owner-origin https://argv.example:8788)"
echo "$out" | grep -q 'ENV_ADMIN_TOKEN_SET:no'

# Standard still requires TLS
env PATH="$mock_bin:$PATH" FINTETHER_GATEWAY_IN_CONTAINER=1 \
  FINTETHER_OWNER_ORIGIN=https://x:8788 FINTETHER_TLS_CERT=/missing/cert.pem \
  FINTETHER_TLS_KEY="$tmpdir/tls/key.pem" FINTETHER_DATA_DIR="$tmpdir/data" \
  bash "$ENTRYPOINT" >/dev/null 2>&1 && { echo 'expected missing cert failure' >&2; exit 1; }

# Named-volume style perms (0755) are tightened to 0700 before exec
loose="$tmpdir/data-loose"
mkdir -p "$loose"
chmod 755 "$loose"
env PATH="$mock_bin:${PATH#:}" \
  FINTETHER_GATEWAY_IN_CONTAINER=1 \
  FINTETHER_TLS_CERT="$tmpdir/tls/cert.pem" \
  FINTETHER_TLS_KEY="$tmpdir/tls/key.pem" \
  FINTETHER_DATA_DIR="$loose" \
  FINTETHER_OWNER_ORIGIN=https://gw.example.com:8788 \
  bash "$ENTRYPOINT" >/dev/null
mode="$(stat -c '%a' "$loose")"
[[ "$mode" == "700" ]] || { echo "expected data dir mode 700, got $mode" >&2; exit 1; }

# Legacy: tokens required when owner origin absent
fail_entrypoint

export FINTETHER_ADMIN_TOKEN='01234567890123456789012345678901'
export FINTETHER_MCP_ACCESS_TOKEN='mcp-test-token-value'
out="$(run_entrypoint)"
unset FINTETHER_ADMIN_TOKEN FINTETHER_MCP_ACCESS_TOKEN
echo "$out" | grep -q 'ENV_ADMIN_TOKEN_SET:yes'
echo "$out" | grep -q 'ENV_HTTP_BIND:0.0.0.0:8788'

# Optional: real binary reaches owner-mode startup (no admin/MCP tokens).
REAL_GATEWAY="$ROOT/target/debug/fintether-gateway"
if [[ -x "$REAL_GATEWAY" ]]; then
  owner_data="$tmpdir/data-owner"
  mkdir -p "$owner_data"
  chmod 755 "$owner_data"
  set +e
  timeout 3 env PATH="$ROOT/target/debug:/usr/bin:/bin" \
    FINTETHER_GATEWAY_IN_CONTAINER=1 \
    FINTETHER_OWNER_ORIGIN=https://localhost:8788 \
    FINTETHER_TLS_CERT="$tmpdir/tls/cert.pem" \
    FINTETHER_TLS_KEY="$tmpdir/tls/key.pem" \
    FINTETHER_DATA_DIR="$owner_data" \
    bash "$ENTRYPOINT" >/dev/null 2>&1
  rc=$?
  set -e
  # 124 = timeout (gateway stayed up); 0 = unexpected immediate exit
  if [[ "$rc" != 124 ]]; then
    echo "expected real gateway Standard start to run until timeout (got $rc)" >&2
    exit 1
  fi
fi

echo "test_gateway_docker_entrypoint.sh: ok"