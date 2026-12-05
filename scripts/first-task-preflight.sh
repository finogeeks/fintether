#!/usr/bin/env bash
# First-task setup checks. Read-only: does not pair, enroll, or write credentials.
# Re-run after a fix. When pairing.json already exists, failures say not to pair again.
# These result codes are for this setup journey. They are not the I02 diagnostic catalog.
set -euo pipefail

FAILED=0

ok() { printf 'RESULT %s ok %s\n' "$1" "$2"; }
skip() { printf 'RESULT %s skip %s\n' "$1" "$2"; }
fail() {
  local code="$1"
  shift
  printf 'RESULT %s fail %s\n' "$code" "$*"
  if [[ -n "${FINTETHER_DATA_DIR:-}" && -f "${FINTETHER_DATA_DIR}/pairing.json" ]]; then
    printf 'RESUME pairing.json is present. Do not run fintetherd pair again. Fix the failed check and re-run this script.\n'
  fi
  FAILED=1
}

ORIGIN="${FINTETHER_OWNER_ORIGIN:-}"
ORIGIN="${ORIGIN%/}"
CA_FILE="${FINTETHER_TLS_CA_FILE:-}"
DATA_DIR="${FINTETHER_DATA_DIR:-}"
READ_ROOT="${FINTETHER_READ_ROOT:-}"
CONNECT_LOG="${FINTETHER_CONNECT_LOG:-}"
POLICY_FILE="${FINTETHER_POLICY_FILE:-}"
FIXTURE_NAME="${FINTETHER_FIXTURE_NAME:-hello.txt}"

if [[ -n "$ORIGIN" ]]; then
  body="$(mktemp)"
  err="$(mktemp)"
  trap 'rm -f "$body" "$err"' EXIT
  curl_args=(-sS --max-time 15)
  if [[ -n "$CA_FILE" ]]; then
    if [[ ! -r "$CA_FILE" ]]; then
      fail gateway_tls "FINTETHER_TLS_CA_FILE is not readable ($CA_FILE). Point it at the CA that signed the gateway certificate. Do not disable certificate checks, and do not pair again for a TLS failure."
    else
      curl_args+=(--cacert "$CA_FILE")
    fi
  fi
  if [[ "$FAILED" -eq 0 || -r "${CA_FILE:-/nonexistent}" || -z "$CA_FILE" ]]; then
    set +e
    http="$(curl "${curl_args[@]}" -o "$body" -w '%{http_code}' "${ORIGIN}/.well-known/oauth-protected-resource" 2>"$err")"
    rc=$?
    set -e
    if [[ "$rc" -ne 0 ]]; then
      detail="$(tr '\n' ' ' <"$err" | cut -c1-240)"
      case "$detail" in
        *certificate*|*SSL*|*tls*|*TLS*)
          fail gateway_tls "Could not verify the gateway certificate at ${ORIGIN}. Set FINTETHER_TLS_CA_FILE to that gateway's CA for a private certificate, or use the public name on the certificate. Detail: ${detail}"
          ;;
        *)
          fail gateway_unreachable "Could not reach ${ORIGIN}. Check that fintether-gateway is running, the owner origin is the exact scheme, host and port, and DNS points at that host with no reverse proxy. Detail: ${detail}"
          ;;
      esac
    elif [[ "$http" == "503" ]] && grep -q 'Request refused' "$body"; then
      fail owner_not_provisioned "The gateway is up and refusing work because no owner exists yet (owner_not_provisioned). Create the owner on the loopback setup page (http://127.0.0.1:8790/setup through an SSH tunnel). Do not pair a device before that page says the owner was created."
    elif [[ "$http" != "200" ]]; then
      fail gateway_metadata "Gateway metadata returned HTTP ${http} from ${ORIGIN}/.well-known/oauth-protected-resource. Use the same owner origin everywhere. A 403 forwarded_header_forbidden means a proxy is in front; connect directly."
    elif ! grep -q '/mcp' "$body"; then
      fail gateway_metadata "Gateway metadata did not advertise the /mcp resource. Confirm FINTETHER_OWNER_ORIGIN is the FinTether gateway, not another service on that port."
    else
      ok gateway_metadata "OAuth protected-resource metadata is reachable and names /mcp."
    fi
  fi
  rm -f "$body" "$err"
  trap - EXIT
else
  skip gateway_metadata "FINTETHER_OWNER_ORIGIN unset"
fi

if [[ -z "$DATA_DIR" ]]; then
  skip pairing "FINTETHER_DATA_DIR unset"
else
  if [[ ! -d "$DATA_DIR" ]]; then
    fail not_paired "Data directory does not exist: ${DATA_DIR}. Create it with mode 700, then run fintetherd pair --data-dir ${DATA_DIR} in a terminal. This is the step that enrolls the device."
  elif [[ ! -f "$DATA_DIR/pairing.json" ]]; then
    fail not_paired "No pairing.json in ${DATA_DIR}. In a terminal run: fintetherd pair --data-dir ${DATA_DIR}. Enter the owner origin and the pairing code from the owner Devices page. Do not pass the code on the command line."
  else
    pair_meta="$(python3 - "$DATA_DIR/pairing.json" <<'PY'
import json, sys
rec = json.load(open(sys.argv[1]))
origin = rec.get("gateway_origin", "")
device = rec.get("device_id", "")
if not origin or not device or "device_token" not in rec:
    sys.exit(2)
sys.stdout.write(origin + "\n" + device + "\n")
PY
)" || pair_meta=""
    if [[ -z "$pair_meta" ]]; then
      fail pairing_unreadable "pairing.json is not a FinTether pairing record. Leave it in place and pair into a new empty data directory if this file is corrupt. Do not print the file; it holds the device token."
    else
      paired_origin="$(printf '%s\n' "$pair_meta" | sed -n '1p')"
      device_id="$(printf '%s\n' "$pair_meta" | sed -n '2p')"
      ok pairing "Device ${device_id} is paired to ${paired_origin}. Do not pair again unless you intend to replace this enrollment."
      if [[ -n "$ORIGIN" && "$paired_origin" != "$ORIGIN" ]]; then
        fail pairing_origin_mismatch "pairing.json gateway is ${paired_origin} but FINTETHER_OWNER_ORIGIN is ${ORIGIN}. Connect the agent to the paired gateway, or pair a new data directory to the gateway you mean. Do not reuse this pairing.json against a different origin."
      fi
    fi
  fi
fi

if [[ -z "$READ_ROOT" ]]; then
  skip read_root "FINTETHER_READ_ROOT unset"
elif [[ ! -d "$READ_ROOT" ]]; then
  fail read_root_missing "Read directory does not exist: ${READ_ROOT}. Create it and pass that path as --read-root. Do not point it at your home directory or the fintetherd data directory."
else
  fixture="${READ_ROOT%/}/${FIXTURE_NAME}"
  if [[ ! -f "$fixture" ]]; then
    fail fixture_missing "Fixture file is missing: ${fixture}. Create it with the text you expect the agent to read (for the documented first task, hello.txt containing 'hello from my device'). The device does not need to be paired again."
  else
    ok fixture "Fixture ${fixture} is present. The agent reads this live file, not a copy stored by FinTether."
  fi
fi

if [[ -z "$POLICY_FILE" ]]; then
  skip policy "FINTETHER_POLICY_FILE unset"
elif [[ ! -f "$POLICY_FILE" ]]; then
  fail policy_missing "Policy file is missing: ${POLICY_FILE}. Write a mode 600 policy. The first task needs read allowed. Write may be allowed in policy and still waits for a separate owner approval."
else
  perms="$(stat -c '%a' "$POLICY_FILE" 2>/dev/null || stat -f '%OLp' "$POLICY_FILE")"
  case "$perms" in
    600|400) ok policy "Policy file mode is ${perms}." ;;
    *) fail policy_not_private "Policy file mode is ${perms}. Run chmod 600 ${POLICY_FILE}. fintetherd connect refuses a policy other people can read. Do not pair again." ;;
  esac
fi

if [[ -z "$CONNECT_LOG" ]]; then
  skip connect "FINTETHER_CONNECT_LOG unset"
elif [[ ! -r "$CONNECT_LOG" ]]; then
  fail connect_not_running "Connect log is missing or unreadable: ${CONNECT_LOG}. Start fintetherd connect with the same --data-dir, --read-root, --write-root and --policy-file, and tee its output to this log. If pairing.json exists, do not pair again."
elif ! grep -Fq 'Owner-authenticated WSS connected' "$CONNECT_LOG"; then
  fail connect_not_running "Connect log does not contain 'Owner-authenticated WSS connected'. The device is not in a session the agent can call. Leave pairing.json in place, fix the connect error (TLS CA, policy mode, or gateway reachability), and start connect again."
else
  ok connect "Connect log shows an owner-authenticated session."
  if grep -Fq 'shared read directory ' "$CONNECT_LOG"; then
    last_directory="$(grep -F 'shared read directory ' "$CONNECT_LOG" | tail -n 1)"
    if [[ -z "$READ_ROOT" ]]; then
      skip shared_directory "Connect log names a shared read directory. Set FINTETHER_READ_ROOT to confirm it."
    elif [[ "$last_directory" == "shared read directory ${READ_ROOT}" || "$last_directory" == "shared read directory ${READ_ROOT};"* ]]; then
      ok shared_directory "Connect log names shared read directory ${READ_ROOT}."
    else
      fail shared_directory_mismatch "The latest connect line does not name shared read directory ${READ_ROOT}. Stop connect and start it again with that --read-root. Do not pair again."
    fi
  elif [[ -n "$READ_ROOT" ]]; then
    printf 'NOTE v0.1.1 did not print shared read directory lines; v0.1.2 does. This connect log has no shared-directory line — confirm --read-root is %s before you approve the client.\n' "$READ_ROOT"
    ok shared_directory "Using the --read-root you configured (${READ_ROOT}) because this connect log has no shared-directory line."
  fi
fi

if [[ "$FAILED" -ne 0 ]]; then
  printf 'fintether-first-task-preflight: failed\n'
  exit 1
fi
printf 'fintether-first-task-preflight: passed\n'
