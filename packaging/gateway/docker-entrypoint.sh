#!/usr/bin/env bash
# Production container entrypoint: operator-supplied secrets and TLS only.
set -euo pipefail

DATA_DIR="${FINTETHER_DATA_DIR:-/var/lib/fintether}"

prepare_data_dir() {
  mkdir -p "$DATA_DIR"
  # Docker named volumes often arrive as 0755; owner storage requires 0700 (see local_owner.rs).
  chmod 700 "$DATA_DIR"
}

prepare_data_dir

owner_mode_requested() {
  if [[ -n "${FINTETHER_OWNER_ORIGIN:-}" ]]; then
    return 0
  fi
  local arg next=0
  for arg in "$@"; do
    if [[ "$next" == 1 ]]; then
      [[ -n "$arg" ]] && return 0
      next=0
      continue
    fi
    case "$arg" in
      --owner-origin=*)
        return 0
        ;;
      --owner-origin)
        next=1
        ;;
    esac
  done
  return 1
}

TLS_CERT="${FINTETHER_TLS_CERT:-}"
TLS_KEY="${FINTETHER_TLS_KEY:-}"

if [[ -z "$TLS_CERT" || -z "$TLS_KEY" ]]; then
  echo "FINTETHER_TLS_CERT and FINTETHER_TLS_KEY are required (mount PEM paths or env)." >&2
  exit 1
fi

if [[ ! -f "$TLS_CERT" || ! -f "$TLS_KEY" ]]; then
  echo "TLS cert or key not found at configured paths." >&2
  exit 1
fi

export FINTETHER_TLS_CERT="$TLS_CERT"
export FINTETHER_TLS_KEY="$TLS_KEY"
export FINTETHER_DATA_DIR="$DATA_DIR"

if owner_mode_requested "$@"; then
  # Standard owner mode: TLS + durable data dir; no legacy admin/MCP tokens.
  if [[ "${FINTETHER_GATEWAY_IN_CONTAINER:-}" == "1" ]]; then
    export FINTETHER_HTTP_BIND="${FINTETHER_HTTP_BIND:-0.0.0.0:8788}"
  else
    export FINTETHER_HTTP_BIND="${FINTETHER_HTTP_BIND:-127.0.0.1:8788}"
  fi
  if [[ "${FINTETHER_GATEWAY_IN_CONTAINER:-}" == "1" ]]; then
    export FINTETHER_OWNER_SETUP_BIND="${FINTETHER_OWNER_SETUP_BIND:-0.0.0.0:8790}"
    export FINTETHER_OWNER_SETUP_CONFIRM_CONTAINER_BIND=1
  fi
  echo "Standard owner setup: on the Docker host, publish only 127.0.0.1:8790:8790 and open http://127.0.0.1:8790/setup ." >&2
  exec fintether-gateway "$@"
fi

# Legacy token mode (developer / backward compatibility only).
if [[ -z "${FINTETHER_ADMIN_TOKEN:-}" ]]; then
  echo "FINTETHER_ADMIN_TOKEN is required (no default)." >&2
  exit 1
fi

if [[ ${#FINTETHER_ADMIN_TOKEN} -lt 32 ]]; then
  echo "FINTETHER_ADMIN_TOKEN must be at least 32 bytes." >&2
  exit 1
fi

if [[ -z "${FINTETHER_MCP_TOKENS_JSON:-}" && -z "${FINTETHER_MCP_ACCESS_TOKEN:-}" ]]; then
  echo "Set FINTETHER_MCP_TOKENS_JSON or FINTETHER_MCP_ACCESS_TOKEN for agent MCP access." >&2
  exit 1
fi

# Production image defaults FINTETHER_GATEWAY_IN_CONTAINER=1 so docker -p / compose
# port publishing can reach the process. Override binds explicitly if needed.
# Listening on 0.0.0.0 still requires FINTETHER_GATEWAY_CONFIRM_PUBLIC_BIND=1
# (set automatically in container mode). Prefer publishing only to 127.0.0.1 on the host.
if [[ "${FINTETHER_GATEWAY_IN_CONTAINER:-}" == "1" ]]; then
  export FINTETHER_BIND="${FINTETHER_BIND:-0.0.0.0:8787}"
  export FINTETHER_HTTP_BIND="${FINTETHER_HTTP_BIND:-0.0.0.0:8788}"
  export FINTETHER_MCP_BIND="${FINTETHER_MCP_BIND:-0.0.0.0:8789}"
  export FINTETHER_GATEWAY_CONFIRM_PUBLIC_BIND="${FINTETHER_GATEWAY_CONFIRM_PUBLIC_BIND:-1}"
else
  export FINTETHER_BIND="${FINTETHER_BIND:-127.0.0.1:8787}"
  export FINTETHER_HTTP_BIND="${FINTETHER_HTTP_BIND:-127.0.0.1:8788}"
  export FINTETHER_MCP_BIND="${FINTETHER_MCP_BIND:-127.0.0.1:8789}"
fi

if [[ "${FINTETHER_BIND}" == 0.0.0.0:* || "${FINTETHER_HTTP_BIND}" == 0.0.0.0:* || "${FINTETHER_MCP_BIND}" == 0.0.0.0:* ]]; then
  if [[ -z "${FINTETHER_GATEWAY_CONFIRM_PUBLIC_BIND:-}" ]]; then
    echo "Refusing to listen on 0.0.0.0 without FINTETHER_GATEWAY_CONFIRM_PUBLIC_BIND=1." >&2
    exit 1
  fi
fi

exec fintether-gateway "$@"