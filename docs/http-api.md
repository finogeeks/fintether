# FinTether gateway: HTTP and MCP API

This document describes the **operator-facing APIs** implemented by the `fintether-gateway` binary (`fintether-server`). It is derived from `fintether-server/src/gateway.rs`, `http_auth.rs`, `mcp.rs`, `mcp_auth.rs`, and `mcp_server.rs`.

Device connectivity uses a separate **WebSocket** on `FINTETHER_BIND` (default `127.0.0.1:8787`) with signed JSON envelopes; wire types are in `fintether-protocol/artifacts/schemas.json` (`envelope`, `device_hello`, `device_welcome`). This page does not document the full device session protocol.

---

## Listen addresses

| Surface | Default bind | Path |
|---------|----------------|------|
| HTTP operator API | `FINTETHER_HTTP_BIND` → `127.0.0.1:8788` | `/v1/*` |
| MCP (Streamable HTTP) | `FINTETHER_MCP_BIND` → `127.0.0.1:8789` | `/mcp` |
| Device WebSocket | `FINTETHER_BIND` → `127.0.0.1:8787` | (upgrade on `/`) |

---

## Trust models (HTTP vs MCP)

**HTTP `/v1/*` (admin operator API)**

- Authentication is a single shared secret: `Authorization: Bearer <FINTETHER_ADMIN_TOKEN>`, unless `FINTETHER_INSECURE_HTTP=1` (or `true`), which disables checks for local development (`http_auth.rs`).
- If `FINTETHER_ADMIN_TOKEN` is unset and insecure mode is off, every request fails with **401** and body `{"error":"server misconfigured: ..."}` or `{"error":"unauthorized"}`.
- **`POST /v1/tools/call` is not user-scoped on the gateway.** Any caller with a valid admin bearer may target any `device_id` that is online. Enrollment still records `user_id` per device, but HTTP tool calls do not filter by that field (`gateway.rs` uses `CallRouter::call_tool`, not `call_tool_for_user`).

**MCP `/mcp` (cloud agent API)**

- Authentication is `Authorization: Bearer <mcp_access_token>`, mapped to a **`user_id`** via `Authority::verify_mcp_access_token`, unless `FINTETHER_INSECURE_MCP=1`, which injects `FINTETHER_MCP_USER_ID` (default `mcp-dev-user`) (`mcp_auth.rs`).
- MCP tools use **`call_tool_for_user`**: devices enrolled under another user return errors containing `forbidden: device not in caller scope` (`router.rs`, `mcp_server.rs`).
- `get_task` checks the task was created by the same MCP user (`ensure_task_caller`); mismatch → MCP invalid request.

---

## HTTP operator API

**Base URL:** `http://<FINTETHER_HTTP_BIND>/v1/...`  
**Content-Type:** JSON request and response bodies.  
**Auth:** `Authorization: Bearer <FINTETHER_ADMIN_TOKEN>` when HTTP auth is enabled (see above).

Unless noted, successful handler paths return **HTTP 200** with a JSON body. Auth failures return **HTTP 401**. Handler errors from `?` (e.g. bad JSON, enrollment failure) may fail the connection handler (typically **5xx** from Hyper) rather than a structured JSON error.

### `POST /v1/enroll/mint`

Mint a one-time enrollment code for a user.

**Request body**

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `user_id` | string | no | `"dev-user"` |

**Response 200**

```json
{ "one_time_code": "<string>" }
```

**Errors**

- **401** if admin auth fails.
- Upstream `Authority::mint_enrollment_code` failures propagate as handler errors.

---

### `POST /v1/enroll`

Exchange a one-time code and device public key for a device id and token.

**Request body** — matches `EnrollRequest` in `fintether-server/src/traits.rs`:

| Field | Type | Required |
|-------|------|----------|
| `one_time_code` | string | yes |
| `public_key_hex` | string (32-byte Ed25519 key, hex) | yes |
| `user_id` | string | yes |
| `platform` | string | yes |

**Response 200** — `EnrollResponse`:

| Field | Type | Description |
|-------|------|-------------|
| `device_id` | string | Derived from public key |
| `device_token` | string | Used by device on WebSocket |
| `gateway_public_key` | string | Hex-encoded gateway verifying key |

**Errors (authority)**

Typical messages from `DevAuthority` / `FileAuthority` (`authority.rs`, `file_authority.rs`):

- `invalid or expired enrollment code` (code missing or reused)
- `bad public key length` / Ed25519 parse errors

---

### `GET /v1/devices/online`

List device IDs currently marked online in the presence store.

**Query**

| Parameter | Required | Description |
|-----------|----------|-------------|
| `user_id` | no | If set, only devices for that user |

**Response 200**

```json
{ "devices": ["<device_id>", ...] }
```

**Note:** This reflects **presence**, not guaranteed readiness for tool calls (session may still be opening).

---

### `POST /v1/tools/call`

Forward a synchronous tool invocation to an online device over WebSocket.

**Request body**

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `device_id` | string | yes | — |
| `tool` | string | yes | — |
| `call_id` | string | no | New ULID |
| `arguments` | JSON value | no | `{}` |
| `intent` | string | no | `"read"` |
| `deadline_unix_ms` | integer | no | none |

`intent` is one of `read`, `write`, `destructive`, `human` (see `ToolIntent` in `fintether-protocol`; schema: `schemas.json` → `tool_call_request`).

**`delegate_task`:** Set `"tool": "delegate_task"` and pass task parameters in `arguments`. Shape matches `DelegateTaskParams` in `fintether-protocol/src/task.rs` and `schemas.json` → `delegate_task` (`v`, `call_id`, `bot`, `goal`, `scope`, `deadline_unix_ms`, optional `max_steps`). The dev CLI builds this shape in `fintether-cli/src/main.rs`.

**Response 200 — success**

```json
{
  "call_id": "<id>",
  "result": { ... }
}
```

`result` is the JSON value returned from the device for that call (often a `ToolCallResponse`-like object with `ok`, `result`, `error_code`, `error_message`; see `fintether-protocol/src/tool.rs`).

**Response 200 — gateway routing error**

```json
{
  "call_id": "<id>",
  "error": "<message>"
}
```

Common `error` strings from the router / gateway:

| Message (substring) | Meaning |
|---------------------|---------|
| `device_offline` | Not present in presence |
| `device not connected` | Online in presence but no active WS session |
| `call timed out` | No device response within 30s |
| `task_expired` | `deadline_unix_ms` in the past |

Device-side denial uses structured fields inside `result` (e.g. `error_code`: `approval_denied`, `out_of_allowlist`, `intent_mismatch`). Canonical codes: `fintether-protocol/src/error.rs` (`ErrorCode`).

**Idempotency:** Repeated `call_id` with the same tool call returns the cached JSON from `processed_calls` (`router.rs`).

---

### `GET /v1/tasks/{call_id}`

Poll asynchronous task outcome after `delegate_task`.

**Path:** `call_id` is the remainder after `/v1/tasks/`.

**Response 200 — found**

JSON serialization of `TaskResult` (`fintether-protocol/src/task.rs`, schema `schemas.json` → `task_result`):

| Field | Type | Notes |
|-------|------|-------|
| `call_id` | string | required |
| `status` | enum | `succeeded`, `failed`, `denied`, `timed_out`, `cancelled`, `device_offline` |
| `summary` | string? | |
| `outputs` | array | default `[]` |
| `local_audit_refs` | string[] | default `[]` |
| `steps_n` | integer? | |

**Response 200 — not found**

```json
{ "error": "not_found" }
```

**Note:** HTTP `get-task` does not enforce MCP user scope; any admin bearer can read any stored task result.

---

### Unmatched routes

**Response 200**

```json
{ "error": "not_found" }
```

---

## MCP API (Streamable HTTP)

**URL:** `http://<FINTETHER_MCP_BIND>/mcp`  
**Protocol:** [Streamable HTTP MCP](https://modelcontextprotocol.io/) (JSON-RPC 2.0) via `rmcp`; server protocol version **2024-11-05** (`mcp_server.rs`).

**Auth:** `Authorization: Bearer <token>` verified by `Authority::verify_mcp_access_token`, unless `FINTETHER_INSECURE_MCP=1`.

**Dev token configuration** (gateway process env):

- `FINTETHER_MCP_ACCESS_TOKEN` + `FINTETHER_MCP_USER_ID`
- or `FINTETHER_MCP_TOKENS_JSON` — JSON object mapping token string → `user_id`

**401 Unauthorized:** Missing/invalid bearer when insecure mode is off (empty body from Axum middleware).

### Session setup

Clients should send, in order:

1. `POST /mcp` — `initialize` (see `fintether-integration/tests/mcp_e2e.rs`)
2. `POST /mcp` — `notifications/initialized`
3. Optional: `tools/list` to discover tool names

Requests use headers `Content-Type: application/json` and `Accept: application/json, text/event-stream`.

### MCP tools (server-implemented)

All tool results are returned as MCP `CallToolResult` whose **text content** is a pretty-printed JSON string (parse the string to use structured data).

#### `list_devices`

**Input:** empty object.

**Output JSON (inside text):**

```json
{
  "devices": [
    {
      "device_id": "...",
      "user_id": "...",
      "online": true,
      "enrolled_at_ms": 0
    }
  ]
}
```

Revoked devices are omitted. Only devices whose `user_id` matches the MCP caller are listed.

#### `call_device_tool`

**Input** (`CallDeviceToolArgs` in `mcp_server.rs`):

| Field | Type | Default |
|-------|------|---------|
| `device_id` | string | required |
| `tool` | string | required |
| `args` | JSON | `{}` |
| `intent` | string | `"read"` |

The gateway generates a new ULID `call_id` per invocation.

**Success text JSON:**

```json
{ "ok": true, "result": { ... } }
```

**Failure text JSON** (`tool_result_err`):

```json
{
  "ok": false,
  "error_code": "device_offline | forbidden | timed_out | error",
  "error_message": "<string>"
}
```

#### `delegate_task`

**Input** (`DelegateTaskArgs`):

| Field | Type | Default |
|-------|------|---------|
| `device_id` | string | required |
| `bot` | string | required |
| `goal` | string | required |
| `scope` | JSON (`TaskScope`) | Built from `bot` if omitted |

If `scope` is omitted, the server uses a default `TaskScope` with `intent_max: read` and `tools_allow: [bot]`. Full scope: `schemas.json` → `delegate_task` definitions → `TaskScope`.

Gateway sets `deadline_unix_ms` to **now + 120000 ms** and registers the MCP user as task owner.

**Success text JSON:**

```json
{
  "call_id": "<ulid>",
  "accepted": { ... }
}
```

`accepted` is the immediate tool response from the device (often includes `status: "accepted"`).

**Failure text JSON:**

```json
{
  "ok": false,
  "error_code": "error",
  "error_message": "..."
}
```

#### `get_task`

**Input:**

| Field | Type |
|-------|------|
| `call_id` | string |

**Success text JSON:** `TaskResult` object (`schemas.json` → `task_result`).

**Failures**

- MCP invalid request if the task belongs to another user (`forbidden: task not in caller scope`).
- Text JSON `ok: false`, `error_code: "not_found"` if no result is stored yet.

#### `cancel_task`

Cancel an in-flight task on the device that owns the original `call_id` (including long-running tools started via `call_device_tool` or `delegate_task`).

**Input:**

| Field | Type |
|-------|------|
| `call_id` | string |

The gateway resolves the enrolled device for that `call_id`, verifies the MCP caller owns the task (`ensure_task_caller`), then forwards a device tool call for built-in tool name `cancel_task` with the same `call_id`.

**Success text JSON:**

```json
{
  "call_id": "<original>",
  "result": { ... }
}
```

**Failures**

- MCP invalid request if the task belongs to another user or is unknown.
- Text JSON `ok: false` with `error_code` such as `error` when the device rejects or is offline (`device_offline`).

There is **no HTTP** `/v1` route dedicated to cancel; use MCP `cancel_task` or `POST /v1/tools/call` with `"tool": "cancel_task"` and appropriate arguments if exposed on the device tool surface.

---

## JSON Schema index

Generated artifacts (run `cargo run -p fintether-protocol --bin export-schemas -- fintether-protocol/artifacts`):

| Schema key | Rust type / use |
|------------|-----------------|
| `delegate_task` | `DelegateTaskParams` |
| `tool_call_request` | Device-bound tool call params |
| `task_result` | Async task outcome |
| `envelope` | Signed WS wire envelope |
| `device_hello` | Device session hello |
| `device_welcome` | Gateway welcome after auth |
| `device_posture` | Device key backing and the plaintext-payload disclosure |
| `hardware_device_key` | Hardware-backed device key status (`available: false` in this release) |
| `sealed_tool_payload` | Reserved HPKE seal. Not accepted on a live tool call |

File: `fintether-protocol/artifacts/schemas.json`

`SealedToolPayload` is `version`, `algorithm` (`hpke-x25519-hkdf-sha256-chacha20poly1305`), `recipient` (`device` or `owner`), `encapsulated_key`, `ciphertext`, and `aad_digest`. Live `ReadCall` and MCP `call_device_tool` do not carry it. Tool arguments and results pass through the gateway in plaintext. The gateway can read them until encrypted payloads ship.

---

## Protocol error codes (device-enforced)

When failures are structured on the device, `error_code` strings match `ErrorCode::as_str()` in `fintether-protocol/src/error.rs`:

`device_offline`, `needs_approval`, `approval_denied`, `timed_out`, `call_id_replay`, `task_expired`, `out_of_allowlist`, `destructive_requires_confirm`, `key_copied`, `invalid_signature`, `invalid_auth_proof`, `auth_nonce_expired`, `auth_nonce_replay`, `unauthorized`, `intent_mismatch`, `malformed`, `internal`

The gateway and MCP layers may also return plain-text `error` messages (HTTP) or coarse MCP `error_code` buckets (`device_offline`, `forbidden`, `timed_out`, `error`) before or instead of device-specific codes.

Standard owner-read and grant-bound MCP results also use a separate, exact `error_code` set accepted by `ReadResult` in `fintether-protocol/src/owner_read.rs`. These are **not** `ErrorCode` variants. Integrators must handle at least:

- `approval_stale` — an already-approved call can no longer be executed. The device re-resolves the declared target (`path` or `argv`) and re-runs policy and governance at continue time; drift, a later deny, or fail-closed governance finishes the call as `approval_stale` and does not execute. Long-running tools follow `pending_approval` → `accepted` → a later terminal state, and can also finish as `approval_stale` if the bound work changes after the decision.
- `approval_limit` — the device already has 16 paused calls (`paused.len() >= 16`) and refuses another pause. Independently, the gateway refuses to admit a sixth live approval (`pending`, `approved`, `executing`, or `deciding`) on one grant, a 17th live approval on one device, or more than 10,000 approval rows in total (`PairingError::Limited`; owner-store admission is HTTP 429). The 17th concurrent device pause in the A-12 contract is this limit.
- Also accepted on the same `ReadResult` path: `execution_uncertain`, `execution_unavailable`, `approval_denied`, `timed_out`, `read_refused`, `policy_denied`, `invalid_request`, `replayed_call`, `result_too_large`, `cancelled`.

`default_grant_disabled` is an HTTP 409 error from first-party default bootstrap when a tombstone exists for that `(Principal, mcp_client_id, device_id)` key. It is documented with `POST /v1/integrations/bootstrap` below, not as a `ReadResult` code.

## Opt-in protected Standard owner service milestone

With `--owner-origin`, the gateway starts separate loopback setup and direct-TLS owner/pairing listeners and returns without mounting the legacy `/v1` admin, device and MCP listeners. Standard is not accepted. The implemented owner, pairing, grant, OAuth, MCP, approval, WSS and device-removal contracts, and the remaining gaps, are documented below. See [implementation recipe and security limits](implementation/standard-owner-web.md).

- Loopback only: GET `/setup` renders source/context-bound challenge+CSRF; POST `/setup` requires exact Host+Origin and URL-encoded `challenge,csrf,password,confirm`;201 creates the sole owner without a plaintext cookie. Afterwards410; setup on public TLS404.
- TLS only: GET `/owner`/`/owner/login` renders static forms; POST `/owner/login` requires preauth Secure cookie+CSRF+password;303 redirects only to `/owner`, rotating an existing browser owner session.
- TLS only: GET `/owner/session` requires owner cookie and returns `principal`, server `auth_time`, `expires_at`, `fresh` (not a bearer token).
- TLS only: POST `/owner/reauth` requires owner cookie+CSRF+password and rotates session; POST `/owner/logout` requires owner cookie+CSRF and revokes it; both303 `/owner`.
- TLS only: GET `/owner/upgrade?build=…` requires an owner cookie and exactly one `build` query (1..128 ASCII graphic characters, no other fields). 200 HTML tells the owner a supported daemon build is required; it does not download software or reset pairing. Malformed query400; missing session401.
- TLS only: GET `/v1/device/ws` is the pinned owner-mode WebSocket upgrade (RFC6455 v13). Cookie, Authorization, query, absolute-form targets, forwarded headers, Content-Length, Transfer-Encoding, `Sec-Fetch-Dest`, subprotocol and extensions are refused (403, or400 for a malformed upgrade). Origin, if present, must match exactly. Unprovisioned owner503; successful handshake101. The session authenticates a paired device; it does not dispatch tools or create grants.
- New boundaries reject Authorization bearer credentials as owner auth (401); missing/invalid session401; source/Host/Origin/forwarded-header/CSRF/frame mismatch403; unknown path404; invalid/duplicate/extra fields, malformed UTF-8/form or query/absolute request target400; method405; body413; content-type415; attempt/state caps429; unprovisioned owner or busy hash pool503; competing provision409 or already-closed410. Body deadline408. Responses have no-store/CSP/XFO/nosniff, with HSTS on TLS. `form-action` is `'self'` on every owner page except the OAuth consent document and the 303 that follows its approve or deny: those also name the one redirect URI already validated for that pending request (scheme, host, port and safe path; never `*`). Chromium applies `form-action` to the redirect after a form POST, so without that source the browser stays on the consent page after the gateway has issued the code. The authorization code is not written into the policy. HTML uses Referrer-Policy same-origin so ordinary same-origin form POSTs retain the exact Origin; cross-origin referrers remain suppressed. Non-HTML retains no-referrer. Missing/null/foreign Origin remains refused. A long `Referer` is reduced to its origin in the refusal log and is not an authorization input. No new password recovery/reset route is present.

These owner-cookie routes do not accept agent/admin bearer credentials. Owner login does not silently unlock agent MCP, approval or device-upgrade authority. Pre-registered native-client OAuth, the bounded MCP adapter, owner approval APIs, explicit grant management, pinned WSS authentication and owner device removal are implemented as the flows below. WSS authentication does not dispatch tools.

### Protected Standard pairing (different authority from legacy endpoints above)

- TLS GET `/owner/devices`: signed-in owner-only paired keys and in-app notifications/failed-budget alert; escaped labels, manual refresh, no raw token or past code.
- TLS POST `/v1/enroll/mint`: owner cookie + exact Origin +15min password freshness. Form `csrf` returns one-time-code HTML; JSON `{display_hint?,platform_hint?}` with `X-CSRF-Token` returns §2.2 JSON. Hints are validated, not owner identity. Owner API access tokens remain unsupported. GET does not mint.
- TLS JSON POST `/v1/enroll`: strict `PairEnrollRequest`;80bit code + exact domain-separated key proof;200 pending with display-only owner hint, enrollment ID and2min deadline. Code consumed atomically, not an active device.
- TLS JSON POST `/v1/enroll/confirm`: strict `PairConfirmRequest`, same key possession+pending binding;200 `device_id,device_token,gateway_public_key,owner,enrolled_at`. Stable real gateway key, exact Principal. Replay fails.
- TLS JSON POST `/v1/enroll/cancel`: same proof shape;200 `{cancelled:true}`; pending removed, cannot activate.

Device proof paths require a provisioned gateway owner, **never** an owner session on the device: Cookie and Authorization headers are rejected. Origin may be absent only on these device proof paths; if present it must match exactly. No CSRF exemption for owner mint/login/logout. All prior Host/forwarded-header/framing/limits/no-store/TLS controls remain. Invalid/expired/reused code or proof400; revoked key403; ownership/pending conflict409; pending expired410; rate429; bounded DB worker/storage503. Separate2-worker admission pool retains permits after disconnect and rechecks owner auth/freshness after acquisition. See [exact scope/reproduction](implementation/standard-pairing-core.md). Owner unpair and revoke are documented in the device-removal section below; no password-recovery/reset route is present.


### Protected Standard explicit grant-management slice (not OAuth acceptance)

Only the direct-TLS owner service mounts these routes. They reuse the exact
Host/Origin, framing/forwarding, body/query limits, private owner database and
bounded two-worker admission controls above. An agent/admin/device bearer is
never owner authentication. The session is rechecked after worker acquisition.

| Route | Contract |
|---|---|
| GET `/owner/grants` | Owner-cookie HTML. Inert GET, escaped client host/identifier, device, tool names and `grant_kind`; all clients labelled **Unverified**. The page loads `/owner/grant-signer.js` and signs a new explicit grant in the browser (1 hour or 24 hours). A password does not replace the signature. The page states that tool arguments are plaintext. Listed rows include explicit grants and `current_device_default` history; a disabled default shows a re-enable review link, which never itself restores permission. No identity metadata is fetched. |
| GET `/owner/grant-signer.js` | Owner cookie. Same-origin script that signs approvals and grants. Anonymous GET is 401. |
| GET `/v1/grants` | Owner cookie; JSON array of this full Principal's grants, including revoked history and any `current_device_default` grants from the bootstrap flow below. A signed grant also includes `expires_at`, `grant_signature`, and `signer_id`. |
| GET `/v1/device-posture` | Owner cookie. JSON `DevicePosture` from the gateway's clock: payloads are plaintext, hardware backing is unavailable. Bearer credentials are 401. |
| GET `/v1/hardware-device-key` | Owner cookie. JSON `HardwareDeviceKey` with `available: false` and `reason: hardware_backend_not_enrolled`. The live device key remains the file `device.key`. |
| POST `/v1/grants` | Owner cookie, exact Origin, password authentication at most 15 minutes old, CSRF. JSON `{client_id,device_ids:[device_id],scope:[tool_name,...]}` plus `X-CSRF-Token`. Optional owner signature, all six or none: `request_id` (26 alphanumeric), `args_digest` (`sha256:` of the canonical `{client_id,device_id,scope}` with scope sorted), `expires_at` (unix ms, after now and at most 24 hours plus 10 minutes of skew), `nonce` (32 lowercase hex), `grant_signature` (128 lowercase hex), `signer_id`. A partial set is 400. The gateway checks shape, expiry, and the digest. It does not hold the owner private key. Form `csrf,client_id,device_id,scope` stays unsigned. Exactly **one** currently owned, enrolled, non-denylisted device per grant. Returns201 with the grant, never credentials. An identical live intent returns the existing grant ID without widening or another event. |
| POST `/v1/grants/revoke` | Same fresh-owner/Origin/CSRF gates. JSON `{grant_id}` or form `csrf,grant_id`;200 with revoked grant. Idempotent for that owner's existing grant; original revocation time retained. |

Grant response: `grant_id,owner` (full Principal), `client_id,device_ids,scope,
grant_kind` (`"explicit"` for create/identical-intent reuse from these routes,
or `"current_device_default"` for a first-party default listed from the bootstrap
flow below), `created_at,revoked_at` (Unix milliseconds; revoked_at may
be null). A signed grant also returns `expires_at`, `grant_signature`, and
`signer_id`. IDs are identifiers, **not bearer credentials**. Unsigned explicit
grants, including OAuth consent, do not expire by themselves. A signed grant
stops being live after `expires_at`. Future OAuth access/refresh credentials
require their separate lifetimes. This grant-management slice itself issues no
credentials; the separate OAuth flow below now supplies guarded issuance/refresh.
An unsigned grant does not authorize a write on a device that has an enrolled
owner key: that write still needs the per-call approval signature.

Current client identifiers must be HTTPS metadata-document URLs with a host and
non-root path, <=2048 bytes, without userinfo, query or fragment. This records
owner intent; it is **not** CIMD metadata/redirect validation, pre-registration,
first-party status or compatibility proof. No network fetch occurs. Scope must
be1..32 distinct explicit ASCII tool identifiers, each1..64 characters
(alphanumeric, `_`, `.`, `-`, first alphabetic). `*` is refused for all clients
until pre-registration and explicit wildcard consent exist. Unknown JSON/form
fields, including owner or grant_kind injection, are refused. At most1000 grant
records per owner (including retained revoked history); cap429. Malformed
input400, missing/expired/stale owner session401, CSRF/Origin/bearer/ownership
refusal401/403, wrong content-type415, bounded worker/storage503. These grant routes do not
themselves unpair or revoke a device; owner unpair/revoke are documented in the
device-removal section below.

The internal live-grant predicate checks full Principal, client_id, grant_id,
selected device and explicit tool plus current enrollment/denylist state. It is
**not** an OAuth verifier or execution permission by itself: the bounded MCP
adapter below authenticates role/audience/resource/lifetime and intersects with
live device tools, allowlist and roots before dispatch. Production store-level
unpair/permanent-revoke now revokes affected single-device grants in the same
SQLite transaction as device removal; rollback leaves both unchanged. Local
grant create/revoke event rows join the immutable grant metadata. Explicit
`POST /v1/grants/revoke` appends a gateway `grant_revoke` owner-audit record;
device unpair/revoke cascades the same kind for affected grants. Owner-mode
hash-chained audit, pending-approval cancellation and token-family revocation
on device removal are documented below; see [Standard §10 audit events](standard-section-10-audit-events.md)
for gateway `kind` values and routes (AC-9 S-2).

Still absent from this grant-management slice: confidential clients,
multi-device grant picker and wildcard grants. First-party defaults/bootstrap,
remote approvals, MCP routing and owner device-removal UI are implemented in
the later sections. Existing owner/grant UI is a bounded implementation
checkpoint, not the complete Standard onboarding or browser acceptance journey.


### Public native OAuth reference flow (partial Standard, not MCP tools)

This is an actual authorization-code + S256 flow for public clients, using
operator pre-registration first or vetted HTTPS Client ID Metadata Documents
(CIMD) for unknown clients. Grant intent and metadata retrieval never auto-consent
or issue credentials. AS metadata advertises CIMD **true** and a public
`registration_endpoint` for Standard dynamic client registration (CIMD is preferred;
DCR is the documented fallback when metadata cannot be fetched). DCR/device-code/implicit/password grants and confidential
clients remain absent from this OAuth slice. First-party default bootstrap is a
separate owner-app flow below, not a shortcut on these routes. No universal client
compatibility or full MCP execution is claimed.

| Route | Implemented contract |
|---|---|
| GET `/.well-known/oauth-protected-resource`, `/.well-known/oauth-protected-resource/mcp` | Public TLS metadata: canonical `resource=https://<gateway>/mcp`, AS issuer, coarse `fintether.device` scope and header bearer method. |
| GET `/.well-known/oauth-authorization-server` | Canonical issuer; actual authorize/token endpoints; code, authorization_code/refresh_token, S256, public `none` auth, resource indicators and response iss; CIMD true. |
| POST `/v1/oauth/clients` | Fresh owner cookie + exact Origin + `X-CSRF-Token`, JSON `{client_id,client_name,redirect_uris}`. Explicit operator registration, **not public DCR**. HTTPS metadata-style client IDs only in this slice;1..8 approved HTTPS or IP-literal HTTP-loopback redirect URIs. Immutable records: exact repeat succeeds, conflicting update409.100 clients cap. Registration never grants first-party status. |
| GET `/oauth/authorize` | **Standard** (`resource` = `{origin}/mcp`, no `grant_id`): no owner cookie. Known DCR clients or a vetted CIMD `client_id` show the device sign-in code page (or redirect after device approval). Invalid CIMD, unknown non-CIMD clients, and bad redirects are refused locally (400/503), never sent to `/owner`. **Leftover owner-app path:** owner session required for registered owner OAuth clients and owner CIMD consent. Recognised query keys: `response_type=code,client_id,redirect_uri,resource,scope,code_challenge,code_challenge_method=S256,state`, optional `grant_id` for the default-device broker only. Unknown query parameters are ignored (up to 32); duplicates, `request`, and `request_uri` are refused. `scope` is required. `resource` must equal canonical `/mcp` for MCP authorize. Unsafe redirect or invalid proof parameters are refused locally with static HTML error bodies, never redirected. Owner consent success returns an escaped isolated consent form, not a code. |
| POST `/oauth/consent` | Form `csrf,request_id,device_id,scope,decision` under fresh owner cookie and exact Origin. Scope is an explicit tool list. Request is bound to full Principal and the initiating owner session;5-minute deadline,256 pending cap. Deny is the first/default submit control; approve is separate and explicit. New/reused explicit single-device intent and pending consumption/code creation commit atomically.303 only to the validated registered redirect, with `state,iss` and code or access_denied. The consent page and that 303 allow `form-action` for `'self'` and that redirect only, so the browser can open a cross-origin loopback callback such as `http://localhost:8787/callback`. An unregistered redirect is refused before a consent page exists and is never added to `form-action`. The pending request stays bound to the initiating owner session: a later password login rotates that session, and submitting the old form is refused (`consent_pending_rejected` or `consent_csrf_mismatch`) until authorization is restarted. A stale password verification is `consent_session_stale` (401). No auto-consent from an existing grant. |
| POST `/oauth/token` | Native public client: URL-encoded fields, **no Cookie or Authorization**. Code form: `grant_type=authorization_code,client_id,redirect_uri,resource,code,code_verifier`. Refresh form: `grant_type=refresh_token,client_id,resource,refresh_token`. This endpoint does **not** fetch CIMD; it validates tokens against the stored grant/client association and `live()` checks only. No secret query parameters, client_secret or owner credential fallback. Returns standard bearer/access/refresh response or static OAuth error (`invalid_grant`, etc.); no secret logging and no 503 from CIMD retrieval. |
| GET/POST `/mcp` | Missing/invalid/expired/revoked/wrong-role credentials401 + resource_metadata challenge. GET remains503 (no SSE stream). POST JSON is the bounded adapter below (`list_devices`, rooted `fs_read`/`fs_write`, `get_task`, `cancel_task`); an owner cookie is not MCP authority. |
| GET `/v1/diagnostics/connection` | **Connection diagnostics (I02).** OAuth access token in `Authorization: Bearer` (same as `/mcp`). Returns redacted JSON report (`fintether.connection_diagnostics.v1`) with per-layer codes for expired access, revoked grants, resource mismatch, offline device, and policy denial. Signed-in owners can open the same session codes at `GET /owner/diagnostics` (no tokens rendered). |
| POST `/v1/diagnostics/device` | **Device credential diagnostics (I02).** JSON `device_id`, `device_public_key`, `owner`; bearer is the 64-hex device token. Read-only; no pairing or session admission. |

HTTPS redirects match the registered literal string exactly. Native loopback HTTP
(RFC 8252) uses `http://127.0.0.1:<port>/…`, `http://[::1]:<port>/…`, or
`http://localhost:<port>/…`; scheme/host/path/query must match the registration
except the port may differ at callback time. Custom URI schemes are refused.
Fragments, user
credentials, reserved callback parameters and non-ASCII/control/space characters
are refused. The original HTTPS URI spelling (including existing escaped query)
is preserved when appending callback parameters; URL parser reserialization must
not rewrite it. Code exchange requires the exact redirect selected during
that request, including its actual ephemeral native port. S256 verifier must be
43..128 unreserved ASCII characters; state is nonempty, bounded and echoed from
immutable pending state, never accepted as an owner-consent replacement field.
Native reference clients must validate returned state and issuer before exchange.

Random256-bit codes are domain-hashed at rest, expire after60 seconds and are
single-use. Invalid PKCE/client/redirect/resource does not consume them. A
correctly bound used-code replay invalidates issued families for its grant.
Opaque access and refresh handles are separately domain-hashed; server-side
claims bind MCP-agent role, gateway issuer/canonical audience, full Principal,
client_id, grant_id, device_ids and explicit tool scope. No ID/JWT/owner/device
credential is treated as one of these handles. Access lifetime1 hour; refresh
family has an **absolute7-day lifetime from initial issuance**, not a sliding
7-day extension on every rotation. Every refresh rotates; reuse invalidates all
families for that grant, including newer access/refresh descendants. Explicit
fresh owner consent may subsequently authorize again; old credentials stay dead.
Used refresh handles are retained for replay detection until family expiry;
active family/rotation/code counts are capped. Storage failures fail closed.

Every `/mcp` request live-checks family state, exact claims/grant bindings,
revocation and current owner/device enrollment/denylist. Grant revoke/unpair
therefore blocks access and refresh even if access expiry is still in the future.
The bounded adapter below consumes that authenticated context, enforces
target/tool intersections and device roots, and requires owner approval for
prompted reads and for every write. A successful grant/store predicate or an
authorized GET503 does not by itself prove execution. OAuth state persists across gateway
restart while browser sessions do not. Pending consent remains bound to the
old session; restart/re-auth requires restarting that consent request. Automatic
login-and-resume is not implemented; owner must already be signed in.

Evidence is the native local reference callback/token/refresh/restart fixture,
not a real third-party client, browser suite, Windows or containerized cloud-agent
journey. Full correlated/hash-chained audit and CIMD result audit,
client-management UI/recovery and complete MCP compatibility remain required.
Narrow remote approval is implemented below; Standard is not accepted.

#### CIMD retrieval and consent boundary

Production uses direct HTTPS with public webpki roots and hostname verification,
never system proxies or a second DNS lookup. Every resolved address is vetted;
private/loopback/link-local/CGNAT/metadata, mapped/transition and other special
ranges are refused before dialing. Only the exact vetted socket is connected.
**Client metadata URLs must use HTTPS on port 443** (non-443 authorities are refused).
Unresolvable DNS or empty/private address sets are **`400`** with the static invalid
metadata HTML (same body for DNS failure and private-IP refusal). Upstream HTTP **5xx**
or **429**, connect/timeouts, concurrency limits and other transport faults are **`503`**
with the static transient HTML. Two concurrent retrievals; a timed-out OS DNS job retains
its slot until it actually returns. One overall5-second deadline,16-KiB HTTP header buffer and
64-KiB declared/streamed document limit bound retrieval. No cookies, credentials,
compression, logos or secondary-resource fetches. All redirects are refused,
including same-host: conservative direct200 compatibility per CIMD draft03,
not a relaxation of merged R25 cross-host prohibition.

Metadata `client_id` must match the authorize query string exactly. Documents must
include at least one `authorization_code` grant and `code` response type when those
arrays are present; **`client_secret`**, **`client_secret_expires_at`**, and
`token_endpoint_auth_method` values other than public **`none`** are refused. Client name
is self-asserted; the host is prominent, identity is Unverified/not first-party and
strings are escaped. Only public `none` authentication and at least one validated redirect are
supported. Explicit owner consent selects a singleton device and explicit tools; wildcard
grants remain denied. HTTPS redirect exact matching and native IP-loopback variable-port
rules are unchanged.

If retrieved JSON contains a `client_id` that does **not** equal the requested metadata
URL, the server treats this as **`ClientIdMismatch`**: in one transaction it revokes that
owner's active **agent grants** for that `client_id`, revokes related **OAuth refresh
families**, deletes unredeemed **authorization codes**, deletes outstanding **`oauth_pending`**
consent rows for that client, and removes the stored **`oauth_cimd_clients`** snapshot.
Stale consent forms rendered before the mismatch cannot approve afterward. Other clients'
grants and registrations are unaffected. Non-mismatch failures (invalid metadata, bad
redirects, 404, timeout, upstream 5xx/429) do **not** trigger this revocation.

A bounded128-entry in-memory metadata cache follows Cache-Control/Age/Expires,
never exceeds24h and never serves stale data on failure (this deliberate behaviour differs from draft-ietf-oauth-client-id-metadata-document-03 §6.1 stale serving). No-cache/private/no-store
are not cached. An immutable per-request metadata snapshot binds consent to
what the owner saw. The durable client association is for already-issued
credentials, NOT a cache that skips retrieval on new authorization; after
restart/no-store a fresh authorization still needs validated metadata. Existing
credentials/grants retain their normal expiry/revocation checks.

Test-only constructors inject DNS/socket routing and private test roots while
still exercising production IP vetting and actual TLS. No production flags,
private-address bypass or custom insecure certificate verifier exist. Current
component evidence includes actual HTTPS unknown-client consent/code/token and
an authorized503 resource boundary; that503 is deliberately not a tool success.
Browser O-6, complete CIMD result/correlated audit O-5, whole-process CIMD restart
and the complete reference MCP/approved-write journey remain acceptance gaps.

### Owner-mode audit and typed OAuth read-only MCP adapter

Owner mode opens a private0600 `owner-audit.jsonl` in the existing private owner
storage directory. It reuses the existing rotating/fsynced hash-chain, checks the
verification report on reopen and refuses symlink/nonprivate/tampered base files
without repairing permissions or trust. Audit append failure refuses the operation
and poisons this writer until restart; no success/pending consent is issued on a
known audit error. Disk failure/concurrent-process writers and recovery from a
torn log are not claimed as tested. This is not operator-proof signing.

Implemented gateway §10 minimum events (pairing lifecycle, `grant_revoke`,
`refresh_token_reuse`, integrator `verify_result`, and related kinds) are listed
in [Standard §10 audit events](standard-section-10-audit-events.md).

CIMD accepted and refused results carry a server UUID request_id, complete owner
Principal, bounded result/source and safe metadata URL. Query values, userinfo
and fragments are never logged; a domain-separated `sha256:` client_id_digest
correlates the exact original identifier, including query, without logging it.
Raw metadata, names, proofs, credentials and callback/code URLs are not recorded.
Cache acceptance is labelled cache, not a fabricated network fetch. Retrieval
failures are an attempt, not an assertion a network request reached a host. Grant
is null here because metadata retrieval precedes authorization. Caller disconnect
or owner-session expiry during fetch is not a completed end-to-end audit guarantee.

Every accepted MCP HTTP request obtains a new non-serializable, non-constructible
outside its store module typed context from the access/family/live-grant/enrollment
transaction. It binds the full Principal, issuer/audience, client, exact grant,
singleton device, tool scope and expiry. This is not a boolean check attached to
the legacy Authority. The context is immediate and never retained as a session
capability. A chained mcp_request event and `X-FinTether-Request-Id` correlate this
admission. Public grant IDs use an `id:` prefix in audit to avoid the existing
secret-looking-hex redactor; client identifiers use the same URL sanitization.
No device tool_call audit is fabricated for inventory or unsupported execution.

POST `/mcp` supports stateless JSON-RPC2.0; negotiated wire revisions
**2025-06-18**, **2025-03-26**, and **2024-11-05**. On `initialize`, an exact
match echoes the client's `protocolVersion`; an unknown value falls back to
**2025-06-18** (missing `protocolVersion` is rejected). Duplicate or non-UTF-8
`MCP-Protocol-Version` request headers return **400**
`invalid_mcp_protocol_header`; a single supported header value is honored.
Request `params` may carry the MCP-reserved `_meta` object (for example
`{"progressToken":…}`) on every method; it is accepted and ignored, never
forwarded to the device, and no progress notifications are sent. Any other
extra field in `tools/call` params is `-32602 invalid_tool_arguments`, and in
`tools/list` or `notifications/initialized` params is refused. `_meta` inside
`arguments` is a tool argument and is refused by the tool's strict schema.
- `initialize`, `notifications/initialized` (202), and `tools/list`.
- `tools/call` `list_devices` with empty arguments: only the grant's singleton
  device. `online` requires authenticated WSS; `callable` also requires its
  explicitly configured signed reader, not owner pairing alone.
- `tools/call` `call_device_tool` with strict arguments
  `{"device_id":"…","tool":"fs_read"|"fs_write","args":{"path":"relative/file","content?":"…"},"intent":"read"|"write"}`
  and optional `call_id` (UUID) for exact scoped redelivery. `fs_read` requires
  `intent=read`. `fs_write` requires `intent=write`, matching live grant scope,
  an explicit device `--write-root`, and required `content` of at most2048 characters.
  Writes always need single-use owner approval; an absent write root admits no
  write. Optional `args.expected_content_sha256` on `fs_write` refuses a write
  when on-disk content no longer matches (error `content_stale`). Result is MCP
  text containing the actual bounded device result, a static error, or
  `needs_approval` with `request_id` and `approval_url`
  `{origin}/approvals/{request_id}`. Successful file-tool JSON may also include
  `content_sha256` (content-version guarantee), `mtime_unix_ms` (metadata
  only),   `target` (device id, display name, `workspace_roots` metadata from the
  connected session), and `data_provenance` (notes that tool bytes may reach the
  agent model). MCP-facing `workspace_roots` and `target.workspace_roots` expose
  only `read_root_id` / `read_root_label` and, when the grant includes `fs_write`,
  `write_root_id` / `write_root_label` (stable ids and short labels derived on
  the gateway from the device’s configured roots — not absolute host paths in
  those fields). Read-only grants omit all write-root fields. No special gateway
  or device upgrade order is required for labels: Hello still carries the same
  `workspace_roots` fields as older releases.
  Tool stdout/stderr, environment-preparation logs, and file bodies may still
  contain paths as operational data. File tool `args.path` values are relative
  to the granted read or write root. Absolute host paths appear only on
  owner-authenticated UI surfaces (for example OAuth consent device options while
  a device is connected). `list_devices` includes `workspace_roots` while the
  device WSS is up. Wrong or offline `device_id`
  values return `grant_denied` or
  `device_unavailable`; the gateway does not switch devices.
- `tools/call` `get_task` with `{"request_id":"…"}` polls this client/grant's
  durable approval and signed file-operation result. A `pending` record is
  returned as `state:"pending_approval"`. `approved` alone never means executed;
  `execution_available` is true only when a signed result is present.
- `tools/call` `cancel_task` with `{"request_id":"…"}` (26-character ULID)
  cancels only this OAuth client/grant's live pending approval. Executing,
  expired and terminal work are refused. No rollback.

Enable this narrow builtin reader with `fintetherd connect --data-dir PATH
--read-root OWNED_ROOT --policy-file PRIVATE_POLICY`. Both reader options are
required together. The existing JSON tier-policy format must explicitly allow
read; prompt/deny/missing/invalid policy refuses execution and is re-read for
EACH call. The policy must be current-uid, single-link regular0600 and<=16KiB.
No reader options means authentication-only. Selected non-builtin execution
backends fail closed; no silent FinSafe/external fallback. Normal governance
selection remains checked before connect. Device roots use the existing safe
relative, no-symlink traversal provider. This reader cannot execute commands or
writes even though the underlying legacy provider has other tools.

OAuth full Principal/client/grant/device/fs_read scope and current enrollment
are rechecked at admission, immediately before dispatch and before returning a
result. The device independently enforces pinned signed gateway/Principal/device,
session nonce, directional counter, call UUID/digest/expiry, supported tool,
current local policy and roots. Client/grant IDs on the device are correlation
from the trusted gateway, NOT independent device verification of its OAuth ledger.
No legacy Authority or boolean-authenticated fallback is used.

Each direction has independent signed counters; the outer envelope call_id is
still the SESSION nonce, while the inner MCP/ReadCall ID identifies the operation.
One active plus one queued read per device,16 global retained job permits,10s
absolute call deadline and256 non-evicted seen call IDs per device connection
bound resources. Device serialized results over4096 bytes are refused. Audit
correlates gateway dispatch/result with device admission/success/result by
request/call UUID and canonical args digest; file content is never logged.
Device audit remains private/bounded1MiB and fails closed when unavailable.

Unknown methods/arguments/versions, `fs_list`, `delegate_task` and other
mutable tools remain honest errors, not legacy routing or fabricated task success.
Long-running executable tasks are unavailable. GET remains
503/no SSE. Revocation blocks subsequent requests. Real TLS fault fixtures now
verify signed result operation/digest/session/sequence/replay refusal and grant
revoke AFTER dispatch but BEFORE result, with no hostile content returned. Actual
native daemon tests verify command operation/digest/session/sequence/expiry,
envelope-counter and repeated-call-ID replay, with exactly two intentional reads
and no extra success/content leak. One active+one queued/third-busy, retained
queued-client-disconnect permits, deadline cleanup, device disconnect and a fresh
healthy authenticated reconnect are measured. These are NOT process restart,
global16 saturation, best-effort active cancel, enrollment-revoke race, audit I/O
faults or approval/durable-once acceptance. Gateway hostile-result peers are
protocol fault injectors, not fake filesystem successes. Actual native TLS OAuth + real signed daemon filesystem oracle
is measured, not named-client/complete MCP compatibility, browser, Windows or
containerized proof.


### Standard owner approval (implemented)

Only the direct-TLS owner service mounts these routes. They reuse the same
Host/Origin, framing/forwarding, body/query limits and bounded two-worker
admission controls as the other owner-cookie routes. GET never decides. An
agent/admin/device bearer is never owner authentication (401). Owner login
alone does not authorize a tool call.

| Route | Contract |
|---|---|
| GET `/v1/approvals/{request_id}` | Owner cookie. `request_id` is a ULID; any other path shape is404. Returns200 JSON of the durable record for this Principal, including `state`, `client_name`, `call` and `needs` (`request_id`, tool, intent, `args_digest`, device-generated `summary`/`target`, `expires_at`). Unknown request404; a record owned by a different Principal403. |
| GET `/approvals/{request_id}` | Same owner cookie and ID rule;200 HTML. Clients are labelled unverified. Device summary and target are escaped, not redacted. A pending page loads `/owner/grant-signer.js` and offers Approve, which signs `{request_id, args_digest, device_id, expires_at, nonce}` and POSTs JSON. Deny stays a CSRF form. The page states that tool arguments are plaintext and that a password does not replace the signature. There is no password field. |
| POST `/v1/approvals/{request_id}/decision` | Fresh owner cookie (password authentication at most15 minutes old), exact Origin and CSRF. JSON `{request_id,args_digest,decision}` plus optional `grant_signature` (128 lowercase hex) and `signer_id`, and `X-CSRF-Token`. Form `csrf,request_id,args_digest,decision` sends no signature. `decision` is `approve` or `deny`. A JSON body must not include `password`. The path ID must equal the body `request_id`. Returns200 JSON `{request_id,state,execution_available}`. HTML `/approvals/…/decision` is not a decision route. The gateway stores the signature and forwards it. The device verifies it when an owner key is enrolled. |

A decision continues only the exact paused operation; it never creates permission
for future calls. Stale owner freshness is401; bad CSRF/Origin403; malformed
fields or an invalid decision400; digest mismatch or a non-pending record409;
expired or cancelled410; unknown request404; bounded worker/storage or audit
failure503. Grant revocation atomically cancels live non-terminal records (`pending`, `approved`, `executing`, `deciding`). After a long-running call has already
moved to `accepted`, revoke also best-effort cancels the executing job (gateway
list cap 16) via the daemon inflight cancel path.
`fs_write` still requires the explicitly granted tool, selected device write
root and current local policy. Declared command tools may bind a decision to
`path` or `argv`; the device re-resolves that binding before execute, and
argv/path drift finishes as `approval_stale` with no execution. Long-running
tools are supported: after approve they report `accepted` and later a terminal
state (`succeeded`, `failed`, `cancelled`, `timed_out`, or `approval_stale`).
A sixth live approval on one grant, or a 17th on one device, is refused as
`approval_limit` / HTTP 429 as described under protocol error codes.

### Standard protected owner device removal (implemented)

This supersedes the earlier staged statement that no owner-mode unpair/revoke
HTTP endpoint exists. It does not expose the legacy admin-bearer listener.

| Endpoint | Required proof and result |
|---|---|
| POST `/v1/devices/unpair` | Fresh Standard owner cookie, exact Origin and CSRF, explicit `confirm=unpair`. Atomically removes this Principal's enrollment, revokes affected grants/token families and cancels pending approvals. Does **not** denylist the key. |
| POST `/v1/devices/revoke` | Same fresh owner guards; explicit `confirm=revoke`. Same removal plus permanent gateway-local public-key denylist; explicit device-key rotation is required before re-enrollment. |

JSON requires `Content-Type: application/json`, `X-CSRF-Token`, and exactly
`{"device_id":"…","confirm":"unpair"}` (or `revoke`). Form requests contain
exactly `csrf,device_id,confirm`; owner device-page checkboxes explain each
consequence. An owner/tenant field is never accepted as authority. Agent/access,
device and legacy admin credentials do not replace the owner session. Stale owner
freshness is401; bad CSRF/Origin403; malformed/unknown fields, wrong confirmation
or a non-owned/unknown device400; bounded worker/storage failures503.

200 means durable enrollment removal, not rollback or an acknowledgement from an
offline device. Response: `device_id`, `state` (`device_unpaired` or
`device_revoked`), `enrollment_active:false`. The gateway owner-audit log records
`unpair` or `revoke` (with `denylisted`) and a `grant_revoke` row per grant
revoked in the same transaction. The current proved device session
receives the existing signed full-context lifecycle control and a distinct
WebSocket close code from `fintether-protocol/src/session_policy.rs` (also
via `SessionEnd` in `owner_frame.rs`):

- `WS_CLOSE_DEVICE_UNPAIRED` (`4406`) — benign unpair (`POST /v1/devices/unpair`). Enrollment ends; the key is not denylisted.
- `WS_CLOSE_DEVICE_REVOKED` (`4405`) — permanent revoke (`POST /v1/devices/revoke`). The key is denylisted until explicit rotation.
- Nearby session-only codes, not used for unpair/revoke: `WS_CLOSE_DUPLICATE_SESSION` (`4404`) and `WS_CLOSE_DAEMON_VERSION_UNSUPPORTED` (`4407`).
- `WS_CLOSE_LIVE_SESSION_ENDED` (`4408`) — an embedder closed the live socket (suspend, break-glass, or a failed lease renewal). Pairing is unchanged. The daemon treats it as a transport close and may reconnect; the next claim decides admission. Operator unpair is `OperatorHooks::unpair_device` on the running gateway, with no owner browser session and no separate HTTP route.

Only that authenticated control clears device pairing pins/token. Idle
ACK/pause cleanup refusals after removal must not replace it with an unsigned
close. No control is synthesized for a live enrollment or mismatched durable
terminal context; storage/send failure remains fail-closed. Root policy and
execution ledger are not widened, rewritten or retried. Already-completed effects
are not undone. Re-pairing requires a new owner code and local confirmation, and
never resurrects old OAuth credentials. First-party defaults are described below. Gateway key-roster preparation and
successor activation are documented in the later sections; in-place cross-owner
transfer remains unimplemented.


## Standard owner-app OAuth and enrolled-device default bootstrap

This role is separate from MCP authorization and owner browser approval. It does
**not** implement a general IdP or a production FinDesk broker/secure store.
Grant-bound default MCP issuance and the native reference broker are described below.
New-device enrollment without a one-time pairing code is `POST /v1/enroll/direct`
(owner API bearer plus a `purpose=bootstrap` key proof). `POST /v1/integrations/bootstrap`
still requires an already-enrolled, live admitted device and does not itself enroll.

An operator explicitly configures `owner-apps.json` beside the protected gateway's
`--data-dir/owner.sqlite3` (directly in `--data-dir`, **not** an `auth/` child).
Missing file enables no owner apps. The OS-owner file must be0600, regular,
not symlinked/hardlinked; the existing private directory/owner guards apply.
Invalid/insecure configuration fails startup. Loaded once; restart is required
for changes and invalidates all owner-app codes/access/nonces. Example public
registration metadata (never add a password, token or key here):

```json
{"owner_apps":[{"client_id":"https://owner-app.example/owner.json","redirect_uris":["https://owner-app.example/callback"],"mcp_client_ids":["https://owner-app.example/mcp.json"]}]}
```

Maximum16 apps,8 exact HTTPS redirects/app,16 associated HTTPS MCP identifiers/app;
URLs reject credentials/query/fragment, duplicate registrations and unknown
fields. This is not dynamic CIMD registration or an assertion that an unknown
client is first-party. The associated MCP client must also be registered to this owner. Listing an
identifier here does not issue MCP credentials or authorize a broker exchange.

- GET `/oauth/authorize`: existing authorization-code fields, exact
  `resource=<gateway-origin>/v1`, `scope=owner.enroll owner.grants`, S256,
  registered client/redirect and bounded state. Requires a fresh current local
  owner browser sign-in and shows separate privileged owner-app consent, not
  the MCP device/tool picker. POST `/oauth/owner-consent` accepts exactly
  `csrf,request_id,decision` (`approve` or `deny`) with same current fresh owner
  session, exact Origin and CSRF. Redirect binds `iss,state` and one-use code or
  `error=access_denied`.
- POST `/oauth/token`: cookie-free authorization-code/S256 exchange, same exact
  owner resource/client/redirect. Owner codes expire120s and are consumed on
  owner-code verification attempts. Access is opaque server-side role state,
  audience `<gateway-origin>/v1`, scopes exactly the two owner scopes, lifetime
  at most300s and capped by local-owner freshness/session expiry. No refresh,
  MCP, ID or device credential is returned. Current Principal/live parent
  sign-in is rechecked; logout/reauth/restart removes this authority.
- POST `/v1/devices/challenge`: JSON `{}`, only the owner API bearer, **no
  cookies** or caller-supplied Principal. Returns `nonce,expires_at` (Unix ms),
  `expires_in:120`. Nonce binds full Principal, allowlisted owner app and live
  owner sign-in. Machine admission is limited to the exact owner API POST
  routes (`/v1/devices/challenge`, `/v1/integrations/bootstrap`,
  `/v1/enroll/direct`, `/v1/grants/default/reenable/request`); TLS/Host/query/wrong-Origin checks remain.
- POST `/v1/enroll/direct`: owner API bearer only (no cookies),
  `Content-Type: application/json`. Body `{proof,daemon}`: `proof` is the same
  typed design 4.3 bootstrap body as `/v1/integrations/bootstrap`
  (`device_public_key_hex`, `device_key_proof`, `platform`, `display_name`,
  `mcp_client_id`, `scope`, `grant_mode`) and `daemon` is a `DaemonBuild`
  (`daemon_security_version`, `daemon_build_id`, `capabilities`). The proof is
  a `purpose=bootstrap` Ed25519 key proof bound to the challenge nonce, the
  current Principal, `mcp_client_id` and `grant_mode=current_device_default`.
  There is no one-time pairing code. This route enrolls the key and returns a
  device session token; it does **not** create a grant (default grant still
  follows live WSS admission and `/v1/integrations/bootstrap`). It does not
  rotate or reuse an already-enrolled key. 200 JSON is flat (not nested under
  `device`): `{device_id,device_token,gateway_public_key,owner,enrolled_at}`,
  the same shape as `/v1/enroll/confirm`. Non-POST is 405. A cookie, missing or
  invalid bearer, stale owner freshness (password authentication older than 15
  minutes, logout or session mismatch), a replayed, cross-context or invalid
  proof, or an `mcp_client_id` not associated with this owner app is 401.
  Malformed JSON, `grant_mode` other than `current_device_default`, or an
  invalid `display_name`/`scope` is 400. An unadmitted `daemon` build is 426.
  A denylisted key is 403. A key already enrolled, or bound to another
  Principal, is 409 and does not reveal the other Principal. The 1000-device
  cap is 429. Storage or bounded-worker failure is 503.
- POST `/v1/integrations/bootstrap`: typed design4.3 body
  `device_public_key_hex,device_key_proof,platform,display_name,mcp_client_id,scope,grant_mode`.
  Verifies the associated MCP identifier,
  `grant_mode=current_device_default`, existing canonical purpose=bootstrap
  Ed25519 proof binding exactly nonce/tenant_id/issuer/subject/mcp_client_id/
  grant_mode, top-level gateway origin/key and proof freshness. Nonce must be
  current and same owner app/Principal/sign-in; another context cannot burn it.
  A same-context attempted signature consumes its nonce. Unknown/ambiguous
  fields, bad/replayed/expired/cross-context proofs fail closed.

For `/v1/integrations/bootstrap`, a valid proof additionally requires the exact
enrolled, non-denylisted device key, full current Principal, live signed WSS
admission, current pinned gateway key, admitted daemon build/current policy, and
connection counter. Unenrolled or offline keys return 403 without creating a
grant. New-device enrollment without a pairing code is `/v1/enroll/direct`
above; bootstrap does not replace local pairing or that direct primitive. The
trusted live admission, not proof-supplied metadata, selects the device.
Successful 200 returns
`device_id,grant_id,scope,mcp_client_id,grant_state,grant_kind`, no credentials.

The durable default is keyed by `(Principal,mcp_client_id,device_id)`. Its scope is
the intersection of requested names, the live declared safe builtins
(`surface_info,fs_list,fs_read,fs_write,fs_delete`) and any existing durable ceiling
and grant scope; approved-write capability is required for `fs_write`. Reuse cannot
widen it. Narrowing atomically revokes existing grant OAuth families and cancels
pending approvals. Revoking a default atomically persists its disabled tombstone;
automatic bootstrap returns409 `default_grant_disabled`, including after restart.
Explicit grants remain separate. A revoked historical default cannot disable its
replacement.

POST `/v1/grants/default/reenable` requires a fresh owner browser cookie, exact
Origin, `X-CSRF-Token`, and JSON
`{"grant_id":"<old-default-id>","confirm":"reenable_default","proof":<bootstrap-body>}`.
The proof requires a fresh challenge, same current owner/app context and current
live device admission. Owner-app bearer alone is not re-enable authority. The
transaction creates a new default ID, preserves the narrowed ceiling and never
unrevokes the old grant. Storage errors fail closed and roll back coupled changes.
No trusted owner-app re-enable UI is implemented yet; grant-bound broker issuance
is described below.

Secret-free `owner_bootstrap_proof`/`verified` and `default_grant_attempt` audit
records are admission/attempt evidence, not claims of committed grants. Private
SQLite `default_grant_events` is the transactional committed-effect oracle. Neither
is production daemon IPC's `keyproof_signed` event. The server uses the existing
pending-approval cancellation helper; actual default pending-tool cancellation remains separately unverified.
No bootstrap operation itself executes tools.

Owner-app state is bounded64 pending authorizations/codes/access records/nonces
each and process-local. Restart never reconstructs it. This is separate from
durable MCP grants, tool execution replay fences and terminal-data recovery.
The fixture-only `owner-bootstrap-proof` example remains for hostile wire-only
signatures; positive default journeys use the normal daemon IPC below.


### Paired daemon local Bootstrap proof IPC (Unix owner mode)

`fintetherd connect` creates `proof.sock` inside its already private device data
directory while holding the existing exclusive operation flock. The endpoint is
0600, kernel peer UID must equal daemon effective UID, and the service is live only
after a pinned full-context signed WSS Welcome. Disconnect/retry/end drops that
live guard. Every request reloads existing private key/pins and requires unchanged
full Principal, device/public key, gateway origin/public pin. No new enrollment,
backend selection, arbitrary bytes, caller-selected timestamp, key/token export,
TCP listener or HTTP signing route is exposed.

The trusted owner app obtains its nonce/expiry over the existing authenticated TLS
owner API. It connects to the private Unix socket, sends one UTF-8 JSON request,
then half-closes its write side. Exact fields:

```json
{"purpose":"bootstrap","audience":"https://gateway.example/v1","gateway_origin":"https://gateway.example","gateway_public_key":"<existing public pin hex>","device_id":"<existing key-derived device id>","owner":{"tenant_id":"...","issuer":"https://issuer.example","subject":"..."},"mcp_client_id":"https://app.example/mcp.json","nonce":"<owner API nonce>","expires_at":1234567890000}
```

The daemon constructs the existing fixed-domain Bootstrap proof itself, with
current daemon time, pinned owner/device/origin and exact nonce/MCP-client/default
mode binding. Success returns only `device_public_key_hex,device_key_proof`; any
refusal returns `{"error":"proof_refused"}` without echoing input. Requests are
limited to4096 bytes/2s; replies2s; at most64 unexpired nonce attempts are retained
for at most120s. Nonce signing is one-attempt per daemon process, including audit
failure. Gateway nonce state/owner-app allowlist/current authority/original expiry
remain authoritative: caller-supplied local expiry never extends gateway expiry.
The daemon authenticates OS-user access, not application identity independently
of the gateway's owner-app-bound nonce. No expired nonce recovery is introduced.

A successful signing attempt first durably records `keyproof_signed` in the
existing private chained daemon audit. Existing secret/raw-hex redaction is
unchanged. `context_digest` uses domain
`fintether-bootstrap-ipc-context-v1\0` plus sorted JSON of audience, device ID,
device public key, gateway origin/public pin, issuer, subject, tenant ID and MCP
client ID. `nonce_digest` is a SHA256 reference, not the nonce/proof. This supports
independent context correlation without exposing keys/tokens/raw nonce.

Graceful exit removes only the service's exact socket inode. Crash-left recovery
under the existing exclusive flock requires same-owner single-link0600 socket
type, no-follow anchored parent/endpoint metadata, exact unchanged inode and a
nonblocking kernel ECONNREFUSED probe. Active/in-progress/uncertain endpoints,
symlinks, non-socket files, wrong owner/mode and changed parents are preserved and
fail closed. No blind unlink or global permissions/trust changes.

The prior IPC-only checkpoint used the normal daemon, real pairing/WSS, IPC-signed
default bootstrap and actual SIGKILL/restart without tool effects. Two synthetic
OAuth-family rows/owned SQL trigger remain storage probes only. The measured
4.3.1 reference broker/default MCP execution extension is documented below;
unbound bootstrap remains unimplemented.
Foreign-OS-user process and broader IPC audit/storage/capacity/race faults remain
separate unmeasured gates; no global account changes were made.


### First-party grant-bound MCP authorization (existing design4.3.1)

After successful enrolled-device bootstrap/re-enable, the trusted app's fresh
parent owner browser session may GET `/oauth/authorize` with the existing MCP
S256/code/state/resource fields and exact `grant_id`. Only an already-associated
allowlisted owner app can establish this shortcut: bootstrap installs a single-use
receipt bound to the exact parent session/full Principal, owner-app/MCP client,
default grant, device and proven public key. Receipt state is bounded64 including
in-flight reservations, lasts at most the existing300s owner-app window, and is
process-local. Restart/logout/parent rotation never recreates a receipt; obtain
fresh owner authority and a fresh actual device proof/bootstrap.

The shortcut requires a fresh current owner browser sign-in, matching receipt,
registered loopback redirect, live default singleton grant/not tombstoned, exact
current enrolled/non-denylisted key and signed admission/current signer/policy/
build/counter. It never selects another device, creates a grant or widens scope.
It skips only the repeated device/tool picker; third-party/CIMD/explicit grants
retain the ordinary consent path. Owner-app `/v1` requests reject `grant_id`;
owner/MCP bearer roles remain separate. Unknown/duplicate/extra form fields stay
strictly rejected; exactly the original eight fields or those eight+grant_id are
accepted. A matching attempted shortcut consumes its receipt.

The existing durable code endpoint issues a60s one-use code, issuer and state to
the exact loopback redirect, with S256/client/resource binding. Normal cookie-free
`/oauth/token` exchange/refresh issues actual opaque MCP-scoped access/refresh
credentials, not owner/device tokens. Default claims bind the key, gateway signer
and exact grant/device/client/full Principal/scope. Code exchange, refresh and MCP
ingress recheck current signed admission/policy. Durable live checks require the
current enabled default row, same key/scope and no revoked family/enrollment.
Narrow/disable atomically revoke old families; re-enable creates a new default ID
and old credentials never revive. Replay/expiry behavior uses existing durable
OAuth fences. `oauth_events/default_broker_code_issued` is the committed issuance
oracle; owner audit `default_broker_attempt` is only attempted admission evidence.

`scripts/standard_default_broker.py` is a trusted native reference broker with a
real ephemeral127.0.0.1 callback listener, random state/PKCE, strict callback
issuer/state checks and real token exchange/rotation. Credentials stay in that
private reference process memory, never argv/env/log/chat. It is NOT actual
FinDesk integration, durable OS secure-store support, or a browser UI test.
The normal gateway+daemon journey now exercises production Bootstrap IPC, this
reference broker's real issued credentials, one real read and owner-approved
write, unchanged duplicate-effect sentinel/private ledger, actual code expiry,
wrong client/grant/device/PKCE/audience/replay and narrow/disable/re-enable refusal.
Two synthetic family rows used for storage-fault tests are separate from actual
gateway-issued broker families. Unbound enrollment, actual default pending-work
cancellation, trusted UI/secure-store integration and remaining original gates
are not inferred complete.

### Unbound daemon Bootstrap-proof prerequisite (not enrollment/pin adoption)

On Unix, `fintetherd bootstrap-proof --data-dir PATH` provides a transient signing
endpoint for a fresh unpaired private device directory. It requires a trusted local
TTY and shows an explicit first-link notice. Enter public context JSON containing
`gateway_origin`, `gateway_public_key`, full `owner` Principal and `mcp_client_id`,
then explicitly confirm the displayed exact values. Obtain them from the trusted
signed-in owner app/authenticated gateway context, never model/chat instructions.
The command does not fetch/validate TLS or discover a gateway signing pin itself;
it does not silently trust/adopt a supplied pin. No credential belongs in this
JSON, argv or environment. Declining creates no device key or signing endpoint.

The120s process-local context permits only the same Bootstrap IPC request schema
as above, exact confirmed origin/public pin/Principal/MCP client, derived device
identity, and live bounded owner-app nonce. The daemon constructs the fixed proof
itself; no arbitrary bytes/key export/HTTP sign service. Existing private-directory,
exclusive flock, no-follow stale-socket, kernel same-UID, nonce cap/audit guards
remain. Any pairing record appearing, private key replacement, expired context or
wrong request context refuses signing. Original gateway nonce expiry is unchanged:
the context limits WHEN signing is allowed, not a replacement/extended nonce TTL.
The service exits on120s/catchable signal and removes only its own socket inode.

`keyproof_signed` includes `unbound:true` for this mode. This is NOT authority to
enroll: the real owner-app bearer/allowlist/nonce binding remains gateway-enforced,
and current gateway Bootstrap still refuses an unbound device after verifying
its proof because atomic unbound enrollment/admission is not implemented. No
owner pin/token is persisted, no default/broker authority follows from the local
console, and no takeover of a globally already-bound or denylisted key is claimed.
The real native prerequisite fixture exercises normal unbound IPC with an actual
owner-app challenge and gateway signature-verification audit, not a fixture signer.
Run the existing native harness with `--default-grant-journey --default-unbound-proof`.
Next required vertical: atomic direct enrollment/session response and authenticated
pin adoption, then connection/default/broker execution. Trusted FinDesk UI and OS
secure store remain separate unfinished integration.


### Trusted gateway default re-enable review

`POST /v1/grants/default/reenable/request` accepts the existing allowlisted
owner-app bearer (`aud=<origin>/v1`, owner.enroll+owner.grants), JSON
`{ "grant_id": "<disabled default ID>", "proof": <existing BootstrapInput> }`.
It verifies/consumes the fresh device proof and validates the current singleton
disabled default, but does NOT re-enable it or issue MCP credentials. Response:
`{ "approval_url": "<origin>/owner/grants/default/reenable/<opaque request ID>" }`.
No owner/MCP/device token or raw proof appears in that URL or HTML.

The URL is a protected, no-store, frame-denied GET review. Only the SAME original
fresh owner browser session/full Principal may view or decide; a separate login
for the same Principal does not adopt its proof. `/owner/grants` links to matching
pending reviews. Opening either page never consents. The form POST requires
Origin+CSRF and explicit `decision=reenable_default` or `cancel`; both consume the
review once. Cancel leaves the tombstone. Confirm rechecks live device/key/signer/
version/current authority then uses the existing atomic new-ID re-enable, never
unrevoking the old ID or widening its ceiling. Success303 goes to `/owner/grants`.
Wrong auth/CSRF/Origin, expired/cancelled/replayed review and changed authority fail
closed. Reviews are capped64, volatile across restart, bounded by the ORIGINAL
nonce and signed-proof window; the same window is rechecked at worker admission.
No re-execution/automatic retry after an uncertain response.

The existing cookie+CSRF+fresh proof JSON `/v1/grants/default/reenable` API remains
compatible. This is the gateway Standard owner surface, not FinDesk, a production
credential broker/OS secure store, or evidence that an actual browser was tested.


### Standard current application signing-key discovery (partial §2.7)

`GET /.well-known/fintether-gateway-keys` on the configured public TLS origin, after
owner provisioning, returns `{"keys":[{"signing_key_id":"<persisted ULID>",
"public_key":"<Ed25519 public hex>","tenant_id":"<tenant>","algorithm":"ed25519",
"not_before":<persisted ULID creation Unix milliseconds>,"not_after":null,
"status":"active"}]}` with `Cache-Control: no-store`. No owner cookie is required.
Existing exact Host/Origin, bearer-header rejection and no-query guards apply;
the HTTP setup listener does not expose this route. Other methods cannot mutate it.

Only the CURRENT loaded local file signer is advertised. Null expiry reflects its
existing lack of configured expiration; it does not extend an overlap or permit
stale/revoked keys. Discovery alone never changes daemon trust/pins and is not a
trust-reset credential.

A daemon advertising `gateway_current_roster_v1` additionally receives the same
current-key metadata in its authenticated, pinned-key-signed `Welcome`. Legacy
clients receive the original omitted field. After the complete owner/device/nonce/
counter/version checks, the daemon atomically persists a private bounded
`trusted-gateway-roster.json` before declaring itself online or enabling paired
proof signing. It authenticates the cached metadata against the original anchor
and full pairing context on reconnect; the original `pairing.json` anchor is never
silently replaced. Cache signature verification is historical metadata validation,
not permission to replay a session or execution. Current key identity, activation,
expiry, time high-water and non-extension guards apply to subsequent frames.
Malformed/tampered/unsafe storage, changed pairing authority, unknown/extra keys,
cross-tenant keys or unsupported lifecycle transitions fail closed. Authenticated
revoked/expired narrowing is durable before refusal, not an authorization for
recovery. Signed unpair/revoke clears the matching roster alongside existing pins.

This is a **current-anchor-only subset**, NOT full rotation. Full current/previous
overlap, operator manual rotation, stale-key recovery UI and independent
owner-mediated emergency trust reset remain OPEN. No key is learned from the
public discovery response alone; this API does not authorize trust reset.


### Gateway successor preparation (partial manual-rotation boundary)

`POST /v1/gateway-keys/prepare` requires the existing exact-origin owner cookie,
fresh owner authentication, CSRF, and explicit `confirm=prepare`. Form bodies use
`csrf` and `confirm`; strict JSON uses `confirm` and `x-csrf-token`. Owner identity
is never caller-supplied. The response contains only public `keys`,
`state: prepared`, and `activated: false`. Reconfirmation is idempotent.
The private 0600 successor file is owner/current-anchor bound, atomically
published without replacement, and never exposed by the API. Invalid storage is
refused rather than regenerated. Admission/result are recorded in owner audit.

Public discovery includes the prepared overlapping successor, but cannot install
trust. Devices advertising `gateway_successor_prepare_v1` learn and atomically
persist that metadata only through a Welcome signed by their original current
anchor. Current-only and legacy clients retain their existing Welcome behavior.
The device authenticates cached proof across restart, refuses removal/replacement
of a learned successor, and still accepts signatures only from its original
current key. Preparation does **not** activate a key, retire the old key, establish
an overlap deadline, or implement emergency recovery. Those remain subsequent
original design gates; no hosted seven-day minimum is shortened here.


### Explicit successor activation (one prepared successor)

`POST /v1/gateway-keys/activate` takes exactly form fields `csrf`,
`confirm=activate`, and `successor_id`. It requires the existing exact-origin
owner cookie, CSRF, and fresh owner authentication revalidated under store/work
admission. Unknown or mismatched successors are refused. Admission/result audit
is recorded. Reconfirmation returns the original activation/deadline; it never
extends the old key lifetime.

The private 0600 single-link activation record binds the complete owner,
original anchor, successor, activation time and finite retirement deadline with
an original-anchor signature. Publication is atomic/no-clobber and fsynced.
The response says `state: restart_required`: the existing loaded old signer
immediately refuses further signing, and an explicit owned-process restart
loads the successor as current. Old private material is not exported or silently
replaced. Discovery and capability-specific Welcome expose the new active key
and previous retired key. The previous key verifies only before the immutable
`not_after`, exactly activation + seven days; it can never sign through this
provider after activation. No shorter self-host risk waiver is introduced.

A previously paired daemon requires its already durably authenticated successor
learning proof; public discovery cannot authorize this transition. It preserves
that original signed proof alongside the new signed Welcome atomically, so
restart still validates the chain from the original immutable pairing anchor.
Unknown, stale, cross-owner, premature, tampered or changed-deadline transitions
are refused. Historical proof verification at issuance does not permit fresh
post-deadline signatures. Bootstrap IPC uses only the currently authenticated
active authority while preserving the original private pairing context.

This implementation supports the first prepared successor transition, not
subsequent rotations or emergency trust reset. Native verification covers actual
new-key signing/reconnect and finite retired metadata; elapsed seven-day expiry
is tested deterministically, not claimed as an elapsed native observation.


### Repeated manual rotation / authenticated history

The same prepare/activate routes now repeat under the currently loaded active
key. Each successor is freshly owner-confirmed; each immutable private activation
record is signed by the immediately preceding current key. New v2 records bind
the successor public key as well as owner/IDs/times; existing v1 first-activation
records remain readable without rewriting. Per-current private successor and
activation files are no-clobber, 0600, single-link, fsynced and validated on load.
A committed activation still requires explicit owned-process restart, and the
old loaded signer fails closed meanwhile. Reconfirmation never changes a deadline;
a retired historical key/ID cannot become a new successor.

Every unexpired retired key remains in the live roster with its original finite
seven-day deadline even when another rotation occurs inside that window. Only
expired retired metadata may leave the live roster. Historical signed learning
and activation Welcome proofs remain durably anchored in the original pairing
pins, so restart cannot resurrect removed historical identities or widen prior
overlap. Existing first-cycle caches migrate on authenticated refresh. Reconnects
with unchanged metadata do not append redundant proofs.

There is no normative cycle-count cap in §2.7 and none is introduced here.
Existing wire/frame and 32-KiB private cache byte limits remain fail-closed; no
unbounded-storage/compaction claim is made. Devices must have authenticated each
successor before its activation; a missed/unknown successor is refused rather
than bootstrapped from TLS discovery. Native proof covers two activation cycles
and restarts; three cycles, legacy migration, chain tamper and deterministic
expiry/removal/resurrection checks are unit-tested, not seven elapsed days.
Emergency owner-mediated trust reset remains a separate original gate.


### Emergency current-key revocation: bounded operator seam, NOT trust reset

`fintether-gateway --gateway-key-revoke --data-dir <owned-state> --owner-origin <origin>`
is an offline Standard operator operation. It requires the protected gateway to
be stopped, the existing private OS-owner lifecycle lock, a fresh hidden check of
the current owner's password, and literal `REVOKE` confirmation. It never accepts
passwords/codes on argv or an application signature as recovery authority.

The current application key receives a private, single-link, atomically published
per-key revocation tombstone bound to its exact public key and full owner. The
existing chained owner audit records confirmation attempt/result. Repeating the
operation preserves the original receipt/time; corruption/unsafe permissions
fail closed. On restart the key remains revoked, cannot sign, prepare or activate
a successor, and public TLS metadata reports `revoked`. Enrollment mint/redeem/
confirmation fail closed while the current signing authority is revoked.
Original key bytes, device pins and authenticated history are not replaced.

This is ONLY the initial revocation fence required by §2.7:356, not completed
emergency recovery. It deliberately does NOT mint a new anchor, clear device
pins, rotate device keys, unpair devices, cancel delegated tokens/pending calls
or reset defaults. Those must be completed through the original independent
fresh owner UI unpair → explicit local re-enrollment/key-rotation boundary; a
compromised old-key signature cannot authorize that boundary. No new trust is
accepted here, and existing password recovery is not relabelled trust reset.
Native proof is confined to disposable isolated identities/state; no actual user
trust/account reset, browser proof, full emergency-flow or FullStandard claim.


### Emergency fresh-owner unpair: durable authority teardown (bounded seam)

The existing fresh-owner UI unpair/revoke transaction now explicitly revokes all
OAuth families for the removed device's grants and retains disabled default-grant
tombstones, together with grant revocation, canonical approval cancellation and
the enrollment terminal record. A storage failure rolls back the entire existing
transaction. Other devices' families remain untouched. Existing owner/CSRF/freshness
checks, permanent device-key denylist and benign unpair distinction are unchanged.

Native proof uses actual issued reference-broker credentials, a real approved
write and NONEMPTY execution ledger, then a second actual paused write. After the
owned daemon stops and the compromised gateway application key is independently
revoked, a fresh owner UI session unpairs over TLS without old-key approval. Old
access/refresh, late approval/replayed unpair and the old daemon context are refused
across restart; the old pending write has no effect and the existing ledger/file
sentinel/pins/key/history remain unchanged. One pre-emergency approved effect is
distinct from zero post-emergency effects. No synthetic issued families are used
in native proof; unit storage fault fixtures are separately labelled.

Default access already fails closed without a live daemon admission after restart
(oauth.rs check_default_binding). That API refusal alone is NOT durable revocation
proof: the fixture independently checks initially live family/default database
flags, then their actual committed revoked/disabled transition and exact one
cancellation event. Existing grant/enrollment checks were already fail-closed;
this change does not claim previously accepted compromised credentials.

This is NOT completed emergency trust reset. Independent fresh gateway authority
provisioning and explicit local re-enrollment/device-key rotation, followed by
fresh authorization/read/approved write, remain original required work. No new
anchor is installed and no old trust/ledger is deleted or reused as reset proof.
The reference broker is memory-only, not FinDesk/FinHub secure credential storage.
Actual browser proof remains parent-owned; native HTTP/HTML is not browser proof.


### Independent emergency authority and explicit local re-enrollment (§2.7:356(i))

This completes the next implementation boundary after the bounded teardown above,
not browser/stage5/FullStandard acceptance. A compromised application signature is
NEVER recovery authority. Use the existing independently fresh owner TLS UI to
explicitly unpair every prior enrollment, then stop the owned gateway. In the
existing local Standard OS-operator trust context, run:

```text
fintether-gateway --gateway-key-recover --data-dir <existing-private-gateway-state> --owner-origin <same-https-origin>
```

The console requires the existing lifecycle lock, independently verified current
owner password (hidden), literal REKEY, an already durably revoked current key,
and zero remaining enrollments. It keeps the same full Principal/password and
all old private roots, rotation/revocation receipts, grant/default/enrollment
tombstones, audit and execution history. Outstanding enrollment/OAuth intents and
delegation families/defaults/approvals are ended transactionally before publishing
a new authority. A publication failure leaves the old authority revoked.

The independent new private root is selected only by an immutable OS-private
recovery receipt bound to full owner/old revoked authority/new key/generation/time.
The receipt is NOT an old-key-signed successor certificate, public discovery, or
a remote trust-reset API. Missing/corrupt/unsafe selected material fails closed;
it is not silently regenerated. Original files are not deleted. This is Standard
OS-operator/file-provider security, not protection from the OS owner rolling back
or replacing all private state.

Restart the gateway, authenticate freshly in its existing owner UI, mint a new
one-time code and run ordinary interactive `fintetherd pair --data-dir <NEW-private-dir>`.
Explicit local confirmation alone publishes the new owner/application anchor and
new device identity. An existing confirmed directory cannot be overwritten; keep
its pins/key/ledger/history for audit. Public key discovery never installs trust.
On Darwin keep the complete private `<device-dir>/proof.sock` path below104bytes
(maximum103pathname bytes), including its unique private parent; do not change
UID checks,0700private directories or0600same-UID proof endpoints to bypass it.

Current native proof uses normal binaries and disposable owned identities only:
real issued default credential + approved baseline/nonempty ledger + real pause →
independent revocation/fresh owner UI unpair-all/REKEY → explicit new-context pair
and signed WSS → production IPC/default reference broker/read/new approved write →
gateway+daemon restart/read/exact cached result and duplicate-call data. Controlled
old/new file sentinels and nonempty ledger bytes stay unchanged on replay; old
key context/access/refresh/default/pending/late approvals cannot regain authority.
`get_task.execution_available` means a stored result EXISTS, not authorization to
execute again; replay proof must use cached data plus independent effects/ledger.
Reference broker credentials remain memory-only, not production FinDesk/FinHub
secure storage. Native owner HTTP/HTML is not browser proof. FullStandard, actual
browser and stage5 integrator-contract acceptance remain OPEN.


### Stage5 integrator contract-first proof (reference only, not shipping integration)

Approved implementation plan stage5 states: “Integrator contract tests first, real
FinDesk/FinHub changes require their own scoped plan. Do not claim embedding
product shipped just because a protocol fixture passes.” Normative §4.3.1:568
requires a broker in the owner app's trusted shell, “same OS user, same process or
IPC trust boundary as owner sign-in and bootstrap”, outside model transcript and
model-invokable MCP tools. §571 requires OS secure storage keyed by
`(gateway_origin,mcp_client_id,grant_id)`; §572 permits a narrow bearer API OR proxy.
These are integrator requirements, not permission to repurpose the daemon, invent
a new product host, implement FinDesk/FinHub here, or access existing credentials.

The test-only `scripts/standard_owner_shell_contract.py` reference chooses MCP
proxying, never model-visible bearer retrieval. Its opaque in-process identities
stand in for host-authenticated owner/runtime callers ONLY in the test. They are
NOT a production process/IPC authenticator. The memory dictionary is explicitly
TEST_ONLY_MEMORY, NOT an OS secure store or secure-erasure implementation. It is
not a server, service, daemon extension or standalone production broker boundary.

Contract and current coverage:

| Existing requirement | Reproduced contract | Proof limit |
|---|---|---|
| §568 owner/runtime outside model tools | Distinct trusted fixture identities; model-provided role/identity strings/dicts refused before OAuth/HTTP; runtime cannot perform owner connect | Actual OS caller authentication still integrator-owned, NOT attested |
| §571 exact credential tuple | Immutable origin/client/grant plus device/full Principal binding; no cross-context substitution | Reference memory only; OS store integration remains OPEN |
| §572 narrow purpose-bound API/proxy | Only list_devices/call_device_tool/get_task; owner/bootstrap/approval/arbitrary-signing/credential tools refused; refresh MCP-only | No new product API/host shipped |
| §576–580 off-model OAuth/MCP isolation | Actual normal pair/WSS/PRODUCTION Bootstrap IPC, existing PKCE loopback broker, real MCP refresh/read; owner API/device token/bootstrap fields at MCP refused | Native HTTPS/loopback, NOT browser or actual cloud-model run |
| §568/572 credential nonexposure | Model-visible proxy result/view/repr excludes actual fixture credentials; exact live-token echo refused in unit conformance case | Does not sandbox malicious code in the trusted host process |
| §582 default lifecycle | Actual narrowing invalidates old family, proxy denial clears active tuple/reconnect; actual disable invalidates refresh; tombstone prevents silent recreation; fresh owner CSRF+proof reenables a NEW grant tuple; old tuple stays dead | Fixture diagnostic redaction registry may retain oracle strings until process exit; no secure-memory erasure claim |

Reproduce against current normal binaries with:

```text
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -p test_standard_owner_shell_contract.py
PYTHONDONTWRITEBYTECODE=1 python3 scripts/test-standard-pair-local.py --gateway <isolated-normal-gateway> --daemon <isolated-normal-daemon> --default-grant-journey --owner-shell-contract --default-evidence <owned-evidence-json>
```

This is reusable contract/reference proof, not a claim that a concrete embedding
host meets it. A real integrator must authenticate actual runtime callers outside
model context, bind trusted bootstrap/OAuth state, implement OS secure storage and
run equivalent conformance/lifecycle tests against its own scoped adapter. No
Keychain/home credential/global trust change is made here. Native read-only proof
checks original pin/key/authenticated-roster bytes, actual API/default/family state
and unchanged rooted file/empty write directory; it has ZERO mutations and does
not invent a nonempty execution ledger. Prior approved-write/recovery proof is
historical, not rerun or added. Actual browser, shipping integration/secure store
and other remaining catalogue gates stay OPEN; FullStandard is not accepted.
