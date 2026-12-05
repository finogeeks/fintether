#!/usr/bin/env bash
# Controllable first-task check using published release binaries (no cargo build).
# Linux x86_64 only: v0.1.2 publishes fintetherd for linux-x64, not linux-arm64.
# This is not the manual Cursor or Codex check. See docs/first-task.md.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER="${FINTETHER_VERSION:-0.1.2}"
REPO="${FINTETHER_REPO:-finogeeks/fintether}"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) ;;
  *)
    printf 'first-task-check: this script runs on Linux x86_64 (got %s %s)\n' "$(uname -s)" "$(uname -m)" >&2
    exit 2
    ;;
esac

FT="$(mktemp -d "${TMPDIR:-/tmp}/fintether-first-task.XXXXXX")"
chmod 700 "$FT"
GW_PID=""
DEV_PID=""
RESULT="fail"
FAILURE_POINT="not_started"
ASSISTANCE_REQUESTS=0
now_s() { python3 -c 'import time; print(f"{time.time():.3f}")'; }
T0="$(now_s)"
T_BIN=""
T_READ=""
NOTES=""

redact_tree() {
  rm -rf "$FT"
}

finish() {
  local rc=$?
  if [[ -n "$DEV_PID" ]]; then kill "$DEV_PID" 2>/dev/null || true; fi
  if [[ -n "$GW_PID" ]]; then kill "$GW_PID" 2>/dev/null || true; fi
  local tend now_read elapsed_total elapsed_after_bins
  tend="$(now_s)"
  elapsed_total="$(python3 -c 'import sys; print(f"{float(sys.argv[1]) - float(sys.argv[2]):.3f}")' "$tend" "$T0")"
  if [[ -n "$T_BIN" && -n "$T_READ" ]]; then
    elapsed_after_bins="$(python3 -c 'import sys; print(f"{float(sys.argv[1]) - float(sys.argv[2]):.3f}")' "$T_READ" "$T_BIN")"
    now_read="$(python3 -c 'import sys; print(f"{float(sys.argv[1]) - float(sys.argv[2]):.3f}")' "$T_READ" "$T0")"
  else
    elapsed_after_bins=""
    now_read=""
  fi
  {
    printf 'kind=automated_scripted_oauth_client\n'
    printf 'who=cursor-cloud-agent\n'
    printf 'host=%s %s\n' "$(uname -s)" "$(uname -m)"
    printf 'release=v%s\n' "$VER"
    printf 'repo=%s\n' "$REPO"
    printf 'git_head=%s\n' "$(git -C "$ROOT" rev-parse HEAD)"
    printf 'result=%s\n' "$RESULT"
    printf 'failure_point=%s\n' "$FAILURE_POINT"
    printf 'assistance_requests=%s\n' "$ASSISTANCE_REQUESTS"
    printf 'seconds_script_start_to_exit=%s\n' "$elapsed_total"
    printf 'seconds_script_start_to_fixture_read=%s\n' "${now_read:-unmeasured}"
    printf 'seconds_binaries_ready_to_fixture_read=%s\n' "${elapsed_after_bins:-unmeasured}"
    printf 'proposed_target=none\n'
    printf 'notes=%s\n' "$NOTES"
    printf 'exit_code=%s\n' "$rc"
    if [[ -f "$FT/gateway.log" ]]; then
      printf '\n--- gateway.log tail ---\n'
      tail -n 30 "$FT/gateway.log"
    fi
    if [[ -f "$FT/connect.log" ]]; then
      printf '\n--- connect.log tail ---\n'
      tail -n 30 "$FT/connect.log"
    fi
  } >"$FT/attempt.txt"
  printf '\n--- attempt record ---\n'
  cat "$FT/attempt.txt"
  if [[ -n "${FINTETHER_ATTEMPT_LOG:-}" ]]; then
    cp "$FT/attempt.txt" "$FINTETHER_ATTEMPT_LOG"
  fi
  redact_tree
}
trap finish EXIT

note() { NOTES="${NOTES} $*"; }

download_release() {
  local name="$1" dest="$2"
  local base="https://github.com/${REPO}/releases/download/v${VER}"
  curl -fsSL -o "$dest/$name" "${base}/$name"
  if [[ ! -f "$dest/SHA256SUMS" ]]; then
    curl -fsSL -o "$dest/SHA256SUMS" "${base}/SHA256SUMS"
  fi
  local count expected actual
  count="$(awk -v f="$name" 'NF >= 2 && $NF == f { c++ } END { print c + 0 }' "$dest/SHA256SUMS")"
  [[ "$count" -eq 1 ]] || {
    printf 'checksum lines for %s: %s\n' "$name" "$count" >&2
    exit 1
  }
  expected="$(awk -v f="$name" 'NF >= 2 && $NF == f { print $1; exit }' "$dest/SHA256SUMS" | tr '[:upper:]' '[:lower:]')"
  actual="$(sha256sum "$dest/$name" | awk '{print $1}')"
  [[ "$expected" == "$actual" ]] || {
    printf 'checksum mismatch for %s\n' "$name" >&2
    exit 1
  }
  printf 'checksum ok %s\n' "$name"
}

printf 'first-task-check: downloading v%s release binaries\n' "$VER"
mkdir -p "$FT/dist" "$FT/bin" "$FT/read" "$FT/write" "$FT/device" "$FT/gateway-data" "$FT/tls"
chmod 700 "$FT/dist" "$FT/bin" "$FT/read" "$FT/write" "$FT/device" "$FT/gateway-data"
download_release "fintether-gateway-v${VER}-linux-x64.tar.gz" "$FT/dist"
download_release "fintetherd-v${VER}-linux-x64.tar.gz" "$FT/dist"
tar -xzf "$FT/dist/fintether-gateway-v${VER}-linux-x64.tar.gz" -C "$FT/dist"
tar -xzf "$FT/dist/fintetherd-v${VER}-linux-x64.tar.gz" -C "$FT/dist"
install -m 755 "$FT/dist/fintether-gateway-v${VER}-linux-x64/fintether-gateway" "$FT/bin/fintether-gateway"
install -m 755 "$FT/dist/fintetherd-v${VER}-linux-x64/fintetherd" "$FT/bin/fintetherd"
T_BIN="$(now_s)"
FAILURE_POINT="binaries_ready"
printf 'binaries ready under temp prefix (not a root install-gateway.sh, not install.sh into the home directory)\n'

bash "$ROOT/scripts/gen-test-tls.sh" "$FT/tls"
HTTP_PORT="$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')"
SETUP_PORT="$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')"
export O="https://127.0.0.1:${HTTP_PORT}"
export CA="$FT/tls/ca.pem"
export FT
export FINTETHER_TLS_CA_FILE="$CA"

RUST_LOG=warn,fintether_owner_web_refusal=info "$FT/bin/fintether-gateway" \
  --owner-origin "$O" \
  --http-bind "127.0.0.1:${HTTP_PORT}" \
  --owner-setup-bind "127.0.0.1:${SETUP_PORT}" \
  --data-dir "$FT/gateway-data" \
  --tls-cert "$FT/tls/fullchain.pem" \
  --tls-key "$FT/tls/privkey.pem" \
  >"$FT/gateway.log" 2>&1 &
GW_PID=$!

for _ in $(seq 1 75); do
  if curl -sf -o /dev/null "http://127.0.0.1:${SETUP_PORT}/setup"; then
    break
  fi
  sleep 0.2
done
curl -sf -o /dev/null "http://127.0.0.1:${SETUP_PORT}/setup" || {
  printf 'setup page did not come up\n' >&2
  tail -n 40 "$FT/gateway.log" >&2 || true
  exit 1
}

FAILURE_POINT="owner_not_provisioned"
pre_out=""
pre_rc=1
for _ in $(seq 1 25); do
  set +e
  pre_out="$(
    FINTETHER_OWNER_ORIGIN="$O" FINTETHER_TLS_CA_FILE="$CA" \
      bash "$ROOT/scripts/first-task-preflight.sh"
  )"
  pre_rc=$?
  set -e
  if printf '%s\n' "$pre_out" | grep -q 'RESULT owner_not_provisioned fail'; then
    break
  fi
  sleep 0.2
done
printf '%s\n' "$pre_out" | grep -q 'RESULT owner_not_provisioned fail' || {
  printf '%s\n' "$pre_out" >&2
  exit 1
}
[[ "$pre_rc" -ne 0 ]]
printf 'preflight before owner: owner_not_provisioned\n'

(umask 077; openssl rand -base64 24 >"$FT/owner-password.txt")
setup_html="$FT/setup.html"
curl -sS -c "$FT/setup.jar" -b "$FT/setup.jar" -o "$setup_html" "http://127.0.0.1:${SETUP_PORT}/setup"
CH="$(sed -n 's/.*name="challenge" value="\([^"]*\)".*/\1/p' "$setup_html")"
CS="$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$setup_html")"
[[ -n "$CH" && -n "$CS" ]]
setup_code="$(curl -sS -c "$FT/setup.jar" -b "$FT/setup.jar" -o "$FT/setup-result.html" -w '%{http_code}' \
  -H "Origin: http://127.0.0.1:${SETUP_PORT}" \
  --data-urlencode "challenge=${CH}" \
  --data-urlencode "csrf=${CS}" \
  --data-urlencode "password@${FT}/owner-password.txt" \
  --data-urlencode "confirm@${FT}/owner-password.txt" \
  "http://127.0.0.1:${SETUP_PORT}/setup")"
[[ "$setup_code" == "201" ]] || {
  printf 'owner setup HTTP %s\n' "$setup_code" >&2
  exit 1
}
printf 'owner created\n'
FAILURE_POINT="owner_created"

(umask 077; : >"$FT/owner.jar")
oc() { curl -sS --cacert "$CA" -b "$FT/owner.jar" -c "$FT/owner.jar" -H "Origin: $O" "$@"; }
oc -o "$FT/login.html" "$O/owner/login"
LC="$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$FT/login.html")"
login_code="$(oc -o /dev/null -w '%{http_code}' --data-urlencode "csrf=${LC}" \
  --data-urlencode "password@${FT}/owner-password.txt" "$O/owner/login")"
[[ "$login_code" == "303" ]] || {
  printf 'owner login HTTP %s\n' "$login_code" >&2
  exit 1
}
oc -o "$FT/owner.html" "$O/owner"
OCSRF="$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$FT/owner.html")"
printf '%s' "$OCSRF" >"$FT/owner-csrf.txt"
export OCSRF

oc -o "$FT/mint.html" --data-urlencode "csrf=${OCSRF}" "$O/v1/enroll/mint"
(umask 077; sed -n 's/.*<strong>\([^<]*\)<\/strong>.*/\1/p' "$FT/mint.html" >"$FT/pair-code.txt")
[[ -s "$FT/pair-code.txt" ]] || {
  printf 'pairing code was not on the mint page\n' >&2
  exit 1
}
export FINTETHER_PAIR_CODE_FILE="$FT/pair-code.txt"
python3 "$ROOT/scripts/first-task-pair.py" "$FT/bin/fintetherd" "$FT/device" "$O"
rm -f "$FT/pair-code.txt"
unset FINTETHER_PAIR_CODE_FILE
[[ -f "$FT/device/pairing.json" ]]
DEVICE_ID="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["device_id"])' "$FT/device/pairing.json")"
PAIR_SUM="$(sha256sum "$FT/device/pairing.json" | awk '{print $1}')"
printf 'paired device_id=%s\n' "$DEVICE_ID"
FAILURE_POINT="paired"

printf '%s\n' '{"default":"deny","tiers":{"read":"allow","write":"deny"}}' >"$FT/policy.json"
chmod 600 "$FT/policy.json"
# Intentionally no fixture yet.
"$FT/bin/fintetherd" connect --data-dir "$FT/device" \
  --read-root "$FT/read" --write-root "$FT/write" --policy-file "$FT/policy.json" \
  >"$FT/connect.log" 2>&1 &
DEV_PID=$!
for _ in $(seq 1 75); do
  if grep -Fq 'Owner-authenticated WSS connected' "$FT/connect.log"; then
    break
  fi
  sleep 0.2
done
grep -Fq 'Owner-authenticated WSS connected' "$FT/connect.log" || {
  printf 'connect did not authenticate\n' >&2
  tail -n 40 "$FT/connect.log" >&2 || true
  exit 1
}

set +e
pre_out="$(
  FINTETHER_OWNER_ORIGIN="$O" FINTETHER_TLS_CA_FILE="$CA" \
  FINTETHER_DATA_DIR="$FT/device" FINTETHER_READ_ROOT="$FT/read" \
  FINTETHER_CONNECT_LOG="$FT/connect.log" FINTETHER_POLICY_FILE="$FT/policy.json" \
    bash "$ROOT/scripts/first-task-preflight.sh"
)"
pre_rc=$?
set -e
printf '%s\n' "$pre_out" | grep -q 'RESULT fixture_missing fail' || {
  printf '%s\n' "$pre_out" >&2
  exit 1
}
printf '%s\n' "$pre_out" | grep -q 'Do not run fintetherd pair again' || {
  printf 'missing resume hint\n%s\n' "$pre_out" >&2
  exit 1
}
[[ "$pre_rc" -ne 0 ]]
[[ "$(sha256sum "$FT/device/pairing.json" | awk '{print $1}')" == "$PAIR_SUM" ]]
printf 'preflight fixture_missing; pairing.json unchanged\n'
FAILURE_POINT="fixture_missing_then_resumed"

printf '%s\n' 'hello from my device' >"$FT/read/hello.txt"
FINTETHER_OWNER_ORIGIN="$O" FINTETHER_TLS_CA_FILE="$CA" \
  FINTETHER_DATA_DIR="$FT/device" FINTETHER_READ_ROOT="$FT/read" \
  FINTETHER_CONNECT_LOG="$FT/connect.log" FINTETHER_POLICY_FILE="$FT/policy.json" \
  bash "$ROOT/scripts/first-task-preflight.sh"
[[ "$(sha256sum "$FT/device/pairing.json" | awk '{print $1}')" == "$PAIR_SUM" ]]

export CID="https://first-task.example/client.json"
export REDIR="http://127.0.0.1:53682/callback"
export DEV="$DEVICE_ID"
# shellcheck disable=SC1091
source "$ROOT/scripts/standard-quickstart-helpers.sh"
oc -H 'Content-Type: application/json' -H "X-CSRF-Token: ${OCSRF}" \
  -d "{\"client_id\":\"${CID}\",\"client_name\":\"First task check\",\"redirect_uris\":[\"${REDIR}\"]}" \
  "$O/v1/oauth/clients" >"$FT/register.json"
python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));assert d.get("registered") is True' "$FT/register.json"
authorize fs_read
python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));assert d.get("access_token")' "$FT/token-fs_read.json"
python3 - "$FT/consent.html" "$DEVICE_ID" <<'PY'
import sys
html = open(sys.argv[1], encoding="utf-8", errors="replace").read()
device = sys.argv[2]
if device not in html:
    sys.exit("consent page did not show the paired device id")
if 'name="scope"' not in html:
    sys.exit("consent page has no explicit tool field")
if "fs_write" in html.split('name="scope"', 1)[0] and 'value="fs_write"' in html:
    sys.exit("consent page pre-granted fs_write")
print("consent_shows_device_and_empty_tool_field")
PY

list_out="$(mcp "$FT/token-fs_read.json" '{"name":"list_devices","arguments":{}}')"
printf '%s\n' "$list_out" | python3 -c '
import json, sys
raw = sys.stdin.read()
d = json.loads(raw)
if isinstance(d, dict) and "devices" in d:
    devs = d["devices"]
elif isinstance(d, list):
    devs = d
else:
    sys.stderr.write(raw[:500] + "\n")
    sys.exit("list_devices payload was not a device list")
device = sys.argv[1]
match = [x for x in devs if isinstance(x, dict) and x.get("device_id") == device]
if not match:
    sys.stderr.write(raw[:500] + "\n")
    sys.exit("device missing from list_devices")
if match[0].get("online") is not True or match[0].get("callable") is not True:
    sys.stderr.write(json.dumps({k: match[0].get(k) for k in ("device_id", "online", "callable", "display_name")}) + "\n")
    sys.exit("device not online and callable")
print("list_devices_online")
' "$DEVICE_ID"

read_out="$(mcp "$FT/token-fs_read.json" "{\"name\":\"call_device_tool\",\"arguments\":{\"device_id\":\"${DEVICE_ID}\",\"tool\":\"fs_read\",\"args\":{\"path\":\"hello.txt\"},\"intent\":\"read\"}}")"
printf '%s\n' "$read_out" | python3 -c '
import json, sys
raw = sys.stdin.read()
d = json.loads(raw)
if "content" not in d and "result" in d:
    d = d["result"]
assert d.get("content") == "hello from my device\n", d
assert d.get("path") == "hello.txt"
print("fixture_read_ok")
'
T_READ="$(now_s)"
# Second read still uses the same pairing.
read_out2="$(mcp "$FT/token-fs_read.json" "{\"name\":\"call_device_tool\",\"arguments\":{\"device_id\":\"${DEVICE_ID}\",\"tool\":\"fs_read\",\"args\":{\"path\":\"hello.txt\"},\"intent\":\"read\"}}")"
printf '%s\n' "$read_out2" | python3 -c '
import json, sys
d = json.loads(sys.stdin.read())
assert d.get("content") == "hello from my device\n"
print("second_read_without_repair_ok")
'
[[ "$(sha256sum "$FT/device/pairing.json" | awk '{print $1}')" == "$PAIR_SUM" ]]
if grep -Fq 'shared read directory ' "$FT/connect.log"; then
  note "connect log includes shared read directory."
else
  note "v${VER} fintetherd connect did not print shared read directory; preflight accepted the configured --read-root. The consent paragraph id=first-task-visibility is in this source tree and is not in the v${VER} gateway binary."
fi
RESULT="pass"
FAILURE_POINT="none_after_intentional_fixture_missing"
printf 'first-task-check: pass\n'
