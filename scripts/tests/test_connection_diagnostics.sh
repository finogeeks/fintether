#!/usr/bin/env bash
# Offline unit checks for I02 diagnostic catalog and redaction.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
cargo test -p fintether-diagnostics --quiet
cargo test -p fintether-server owner_web::diagnostics::tests --quiet
cargo test -p fintetherd pairing_cli::diagnostics::tests --quiet
cargo test -p fintether-server inspect_mcp_tests --quiet
echo "connection diagnostics tests passed"