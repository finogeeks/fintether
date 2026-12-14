# Standard §10 audit events (operator reference)

Normative requirements live in [Remote approval and FinShield governance](design/2026-11-21_remote-approval-and-finshield-governance.md) §10. This page maps those minimum events to the **JSONL `kind` values** the shipped gateway and device writers emit today, and to the HTTP routes or flows that append them. It reflects owner-web audit emission for AC-9 S-2 (pairing lifecycle, grant revoke, refresh-token reuse, and integrator verify on existing routes), covered by `fintether-server/src/owner_web/tests/standard_s2_events.rs` since the v0.1.0 public release.

## Logs and verification

| Side | Path (Standard `--owner-origin`) | Verify |
|------|-----------------------------------|--------|
| Gateway | `<data-dir>/owner-audit.jsonl` (mode `0600`, hash-chained) | `fintether-cli audit-verify --audit-log <path>` |
| Device (owner path) | `<device-data-dir>/owner-wss-audit/events.jsonl` | same CLI |
| Device (Standard tool path) | `<device-data-dir>/standard-audit/events.jsonl` | same CLI |

Pairing codes, refresh tokens, assertions, device-key proofs, and file contents are never logged. Device public keys appear as `device_public_digest` (`sha256:…`); fields whose names contain `key` are redacted. Grant identifiers in gateway records use an `id:` prefix so they are not mistaken for bearer material. Client metadata URLs are sanitized (no userinfo, query, or fragment); correlation also uses `client_id_digest` (`sha256:…` with a domain-separated prefix). Audit append failure is **fail-closed**: the operation that triggered the write is refused and the gateway audit writer is poisoned until restart.

Maintainers can check §10 coverage on a defined L2 set with `scripts/standard_ac9_audit_coverage.py` (S-1 chain verify + S-2 event catalog).

## Gateway `owner-audit.jsonl` — enrollment and lifecycle

| `kind` | Emitted when | Typical payload fields |
|--------|----------------|------------------------|
| `pairing_pending` | Successful `POST /v1/enroll` after code redeem | `owner`, `enrollment_id`, `device_public_digest`, `path` (`code_redeem`) |
| `pairing_confirmed` | Successful `POST /v1/enroll/confirm` | above plus `device_id`, `path` (`confirm`) |
| `pairing_declined` | Successful `POST /v1/enroll/cancel` | `owner`, `enrollment_id`, `device_public_digest`, `path` (`cancel`) |
| `pairing_expired` | Expired `POST /v1/enroll/confirm` (HTTP 410), or TTL cleanup during `POST /v1/enroll/mint` / `POST /v1/enroll` | `enrollment_id`, `path` (`confirm` or `cleanup`) |
| `unpair` | Successful `POST /v1/devices/unpair` | `device_id`, `denylisted` (`false`), `path` (`unpair`) |
| `revoke` | Successful `POST /v1/devices/revoke` | `device_id`, `denylisted` (`true`), `path` (`revoke`) |
| `grant_revoke` | Successful `POST /v1/grants/revoke`, or grants cascaded in the same transaction as unpair/revoke | `grant_id` (`id:…`), `client_id`, `client_id_digest`, `device_ids`, `owner` |
| `refresh_token_reuse` | A used refresh token is presented at `POST /oauth/token` (family revoked; HTTP `invalid_grant`) | `grant_id`, `client_id`, `client_id_digest`, `result` (`refresh_reuse_detected`) |
| `verify_result` | After a successful integrator assertion verify, immediately before an approval decision is applied (`POST /v1/approvals/{request_id}/decision`) | `issuer`, `subject`, `auth_time`, `result` (e.g. `ok`) — not the assertion or tokens |

Other gateway kinds used for §10 correlation elsewhere in Standard (documented in [http-api.md](http-api.md) under owner-mode audit) include `cimd_fetch_result`, `mcp_request`, `approval`, `tool_read`, `environment`, `standard_call`, and `standard_revoke`.

## Device `owner-wss-audit` — §10 notes

| `kind` | Emitted when | Notes |
|--------|----------------|--------|
| `owner_mismatch` | Welcome / owner binding refused on the device | Pre-existing; defense-in-depth audit only |
| `approval_decision` | Owner approval outcome on a paused read / tool call | Deny and `approval_stale` records include `request_id` alongside `call_id` and `args_digest` |

Full device-side event vocabulary for paired execution is spread across [fintetherd](fintetherd.md) and the governance design §10 bullets; gateway and device logs are correlated with `request_id` / `call_id` and `args_digest` where both sides participate.

## Related docs

- [http-api.md](http-api.md) — route contracts and owner-mode audit behaviour
- [production-deployment.md](production-deployment.md) — audit paths and `audit-verify`
- [standard-contract.md](standard-contract.md) — Standard-path call audit (`standard-audit`)