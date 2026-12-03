#!/usr/bin/env bash
# Offline checks for scripts/first-task-preflight.sh. No gateway and no release download.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PRE="$ROOT/scripts/first-task-preflight.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

run() {
  env -u FINTETHER_OWNER_ORIGIN -u FINTETHER_TLS_CA_FILE -u FINTETHER_DATA_DIR \
    -u FINTETHER_READ_ROOT -u FINTETHER_CONNECT_LOG -u FINTETHER_POLICY_FILE \
    "$@"
}

assert_fail() {
  local name="$1" code="$2"
  shift 2
  local out
  set +e
  out="$(run "$@" 2>&1)"
  local rc=$?
  set -e
  printf '%s\n' "$out" | grep -q "RESULT ${code} fail" || {
    printf 'expected %s fail in %s\n%s\n' "$code" "$name" "$out" >&2
    exit 1
  }
  [[ "$rc" -ne 0 ]] || {
    printf '%s expected nonzero exit\n' "$name" >&2
    exit 1
  }
  printf 'ok %s\n' "$name"
}

assert_ok() {
  local name="$1"
  shift
  local out
  out="$(run "$@")"
  printf '%s\n' "$out" | grep -q 'fintether-first-task-preflight: passed' || {
    printf 'expected pass in %s\n%s\n' "$name" "$out" >&2
    exit 1
  }
  printf 'ok %s\n' "$name"
}

DATA="$TMP/device"
mkdir -p -m 700 "$DATA"
assert_fail not_paired not_paired FINTETHER_DATA_DIR="$TMP/missing-device" "$PRE"

python3 - "$DATA/pairing.json" <<'PY'
import json, sys
json.dump({
  "version": 1,
  "gateway_origin": "https://gw.example.com:8788",
  "device_id": "abc123",
  "device_public_key": "11",
  "owner": {"issuer": "https://gw.example.com:8788", "subject": "owner"},
  "gateway_public_key": "22",
  "device_token": "secret-token-must-not-print",
  "enrolled_at_ms": 1,
}, open(sys.argv[1], "w"))
PY

LOG="$TMP/connect.log"
: >"$LOG"
assert_fail connect_not_running connect_not_running \
  FINTETHER_DATA_DIR="$DATA" FINTETHER_CONNECT_LOG="$LOG" "$PRE"
out="$(run FINTETHER_DATA_DIR="$DATA" FINTETHER_CONNECT_LOG="$LOG" "$PRE" || true)"
printf '%s\n' "$out" | grep -q 'Do not run fintetherd pair again' || {
  printf 'resume hint missing\n%s\n' "$out" >&2
  exit 1
}
printf '%s\n' "$out" | grep -q 'secret-token-must-not-print' && {
  printf 'preflight printed the device token\n' >&2
  exit 1
}
printf 'ok resume_without_repair_and_token_hidden\n'

printf '%s\n' 'Owner-authenticated WSS connected; signed rooted file tools configured; writes require exact owner approval.' >"$LOG"
READ="$TMP/read"
mkdir -p "$READ"
POLICY="$TMP/policy.json"
printf '%s\n' '{"default":"deny","tiers":{"read":"allow"}}' >"$POLICY"
chmod 644 "$POLICY"
assert_fail policy_not_private policy_not_private \
  FINTETHER_DATA_DIR="$DATA" FINTETHER_CONNECT_LOG="$LOG" \
  FINTETHER_READ_ROOT="$READ" FINTETHER_POLICY_FILE="$POLICY" "$PRE"

chmod 600 "$POLICY"
assert_fail fixture_missing fixture_missing \
  FINTETHER_DATA_DIR="$DATA" FINTETHER_CONNECT_LOG="$LOG" \
  FINTETHER_READ_ROOT="$READ" FINTETHER_POLICY_FILE="$POLICY" "$PRE"

printf '%s\n' 'hello from my device' >"$READ/hello.txt"
assert_ok v0_1_1_log_without_directory_line \
  FINTETHER_DATA_DIR="$DATA" FINTETHER_CONNECT_LOG="$LOG" \
  FINTETHER_READ_ROOT="$READ" FINTETHER_POLICY_FILE="$POLICY" "$PRE"

printf '%s\n' "shared read directory ${READ}" >>"$LOG"
assert_ok directory_line_matches \
  FINTETHER_DATA_DIR="$DATA" FINTETHER_CONNECT_LOG="$LOG" \
  FINTETHER_READ_ROOT="$READ" FINTETHER_POLICY_FILE="$POLICY" "$PRE"

printf '%s\n' 'shared read directory /somewhere/else' >>"$LOG"
assert_fail shared_directory_mismatch shared_directory_mismatch \
  FINTETHER_DATA_DIR="$DATA" FINTETHER_CONNECT_LOG="$LOG" \
  FINTETHER_READ_ROOT="$READ" FINTETHER_POLICY_FILE="$POLICY" "$PRE"

assert_fail gateway_unreachable gateway_unreachable \
  FINTETHER_OWNER_ORIGIN="https://127.0.0.1:1" "$PRE"

printf 'first-task preflight tests passed\n'
