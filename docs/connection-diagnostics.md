# Connection and authentication diagnostics (I02)

FinTether separates **chat or UI connectivity** from **whether the original machine can run tools**. Use these diagnostics to check each layer without exposing secrets or re-pairing when enrollment is still valid.

## Device operator: `fintetherd diagnose`

Read-only. Never writes `pairing.json`, never runs `pair`, and never starts `connect`.

```sh
export FINTETHER_TLS_CA_FILE=/path/to/ca.pem   # private CA only
fintetherd diagnose --data-dir "$FINTETHER_DATA_DIR" \
  --connect-log "$FINTETHER_CONNECT_LOG" \
  --export
```

| Flag | Purpose |
|------|---------|
| `--data-dir` | Paired state directory (default `./fintetherd-data`) |
| `--origin` | Override reachability checks only; device credential checks always use the paired gateway origin and never send tokens to a mismatched override |
| `--connect-log` | Log file that should contain `Owner-authenticated WSS connected` |
| `--export` | Write redacted `diagnostics-export.json` under the data directory (Unix: file mode `0600`) |
| `--json` | Print redacted JSON only |

Re-run after each fix. A successful enrollment check does **not** require pairing again.

### Stable codes (device command)

| Code | Layer | Meaning |
|------|-------|---------|
| `gateway_unreachable` | reachability | DNS, TCP, or wrong owner origin |
| `gateway_tls_failed` | tls | Certificate trust (set `FINTETHER_TLS_CA_FILE`) |
| `gateway_metadata_invalid` | reachability | Not a FinTether gateway or metadata missing `/mcp` |
| `owner_not_provisioned` | owner | Finish loopback `/setup` on the gateway host |
| `device_not_paired` | device_local | Missing data dir or `pairing.json` |
| `pairing_origin_mismatch` | device_local | `--origin` differs from paired gateway |
| `device_enrollment_valid` | device_enrollment | Token matches gateway enrollment |
| `device_credential_expired` | device_enrollment | Token lease expired; start `connect` to renew |
| `device_unpaired` / `device_revoked` | device_enrollment | Enrollment ended or key revoked |
| `device_session_offline` | device_session | Enrolled but `connect` not active |
| `device_connect_not_running` | device_session | Connect log check failed |

Remediation text for each code is returned in the JSON `remediation` field and printed after `FAIL` lines.

Remote check summaries are prefixed with an origin target so support exports stay unambiguous:

| Summary prefix | Meaning |
|----------------|---------|
| `target=reachability_override origin=<URL>:` | Reachability/metadata checked the `--origin` URL (or the only origin when unpaired) |
| `target=paired_gateway origin=<URL>:` | Device credential or gateway enrollment checks used the origin stored in `pairing.json` only |

Device credential HTTP requests use the paired origin from `pairing.json`, do not follow redirects, and never use `--origin` or other overrides for the token POST.

## MCP client: `GET /v1/diagnostics/connection`

Use the same OAuth **access token** as `/mcp`. No cookies.

```sh
curl -sS -H "Authorization: Bearer $ACCESS_TOKEN" \
  "https://owner.example.com:8788/v1/diagnostics/connection"
```

| Code | Layer | Meaning |
|------|-------|---------|
| `oauth_access_valid` | oauth_access | Token and grant are live |
| `oauth_access_expired` | oauth_access | Re-authenticate or refresh at `POST /oauth/token` |
| `oauth_access_unknown` | oauth_access | Token not recognized |
| `oauth_grant_revoked` | oauth_grant | Owner revoked the grant; browser consent required |
| `oauth_family_revoked` | oauth_grant | Whole token family revoked (e.g. refresh reuse) |
| `oauth_resource_mismatch` | client_transport | MCP client `resource` does not match gateway |
| `mcp_device_offline` | device_session | Granted device not connected |
| `policy_denied` | oauth_grant | Grant/default binding no longer matches token |

Owner browser login on a phone does **not** renew host-side owner credentials. For expired **owner** sessions (owner app API), sign in again on the gateway host or through your SSH tunnel to `/owner/login`.

## Gateway device check: `POST /v1/diagnostics/device`

Used by `fintetherd diagnose`. Bearer is the **device token** (never log it); do not send browser cookies on this route. Per-IP throttling runs before the handler rejects cookie headers or parses the body. Until enrollment verifies, every outcome returns HTTP 200 with the same `device_credential_invalid` support export (same JSON bytes for wrong token, owner mismatch, device id, public key, or an unprovisioned gateway — no distinct 503 for “owner not created yet”). Repeated unverified failures use a **separate** limiter from owner password sign-in, so exhausting diagnostics does not lock out browser login from the same address and a successful diagnostics check does not reset sign-in backoff.

```json
{
  "device_id": "…",
  "device_public_key": "…",
  "owner": { "tenant_id": "…", "issuer": "…", "subject": "…" }
}
```

## Owner web

A signed-in owner can open `/owner/diagnostics`. The page lists session checks for paired devices (`device_session_online`, `device_session_offline`, or `device_not_paired` when none are paired) with `code`, `layer`, `status`, `summary`, `remediation`, `correlation_id`, and the gateway version. The support-export box is the same redacted `fintether.connection_diagnostics.v1` document. It does not accept or display access tokens, device tokens, or keys. Host repair stays on `fintetherd diagnose`.

## Support export

`--export` and API responses use schema `fintether.connection_diagnostics.v1` with a `correlation_id`. On Unix, `diagnostics-export.json` is written through a private temporary file in the same directory (mode `0600`, `O_NOFOLLOW`), then renamed over the destination so an existing file cannot keep looser permissions and a symlink at the destination is replaced without writing through it. Human-readable `diagnose` stdout applies string redaction to check summaries and remediation lines.

Gateway reachability summaries prefix failures with `target=paired_gateway origin=<URL>:` or `target=reachability_override origin=<URL>:` (the URL is the origin under test). The label delimiter is the **first** `": "` after `origin=`; anything after that is the message tail (remote diagnostic text cannot inject a second `target=… origin=…:` prefix into the kept origin). Support-export check `summary` values keep that `target=…` label with the origin rewritten to **scheme and `<host>` only** (`https://<host>` or `wss://<host>` — lowercase scheme in export, no userinfo, port, path, query, or fragment). Scheme matching is case-insensitive (`HTTPS://…` is scrubbed the same as `https://…`). A schemeless `origin=host:port:` in the label is rewritten to `origin=<host>:`. Apply stable templates for documented failure codes on the message tail (no raw HTTP/TLS error chains), then scrub credentials and replace any remaining URL occurrences the same way (including mixed-case schemes in the tail) and paths with `<path>` (Windows `C:\...` paths, `~/` / `~/…` home-relative paths). Bare `host:port` without a URL scheme elsewhere in text, filesystem paths containing spaces, and UNC paths (`\\server\share\...`) are not matched today.

Redaction covers:

- JSON object keys treated as sensitive (case-insensitive, `-`/`_` equivalent), including `access_token`, `refresh_token`, `device_token`, `authorization`, `password`, `client_secret`, `private_key`, `api_key` / `apiKey` / `x-api-key`, `cookie`, `set-cookie`, keys starting with `session` or `credential`, `pairing_code`, and names ending in `_token` or containing `secret`
- `Bearer` tokens and `name=value` credential parameters in free text (`token`, `code`, `secret`, `key`, `password` in the name), including values that are not part of a URL
- Long opaque runs (32+ hexadecimal or base64url characters), matched with ASCII token boundaries so a run directly before or after non-ASCII text is still redacted
- Entire URLs that carry `code=`, `token=`, or `access_token=` query parameters

Non-secret diagnostic fields such as stable `code` values, `device_id`, and ordinary error prose are left unchanged.

## Related

- First-task preflight (`scripts/first-task-preflight.sh`) covers onboarding setup only; it is not this catalog.
- Task state after disconnect (I03) and permission explanations (I04) are separate issues.