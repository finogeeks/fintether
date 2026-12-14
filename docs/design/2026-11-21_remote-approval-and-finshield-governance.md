# Trusted-gateway v1: identity, remote approval, pairing, and onboarding

**Status:** design for the Standard trusted-gateway profile. Sections describe intended behavior; the user guides describe what ships.
**Revision:** rev 6 (personal-first onboarding and deployment types), 21 Nov 2026. Every change is tagged **[Rn]** and explained in Appendix A. Protocol/product verification: §9. Standard edition scope: §13.1–13.2.
**Code baseline cited for contrast only:** Design merged on `main` at `045c523`. **Implementation facts** in Appendix B are pinned to application code at `cf48f04` unless a footnote says otherwise. Rev 1 cited `a46dcb7` plus PR #20 as unmerged; that is out of date **[R19]**.  
**Direction:** trusted-gateway mode only, with the gateway-compromise residual stated explicitly and hardened grants deferred; pairing and cloud-agent authorization flows; a same-device default (FinDesk as example) in which the current device is granted to the in-app cloud agent.  
**Prior direction:** no local TTY requirement on remote devices for *tool approval*; pluggable identity and policy, independent of FinHub; one security core across all deployment types.  
**Security review folded in:** an independent security review of the gateway trust model, plus the rev 2 design review in Appendix A. **Editions:** Standard personal self-host is defined here.
**Onboarding sources:** [MCP Authorization (2026-07-28)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) and the RFCs it cites, used here for discovery and client-registration *semantics*. This is not a claim that any particular MCP client or the current `fintether-server` (`protocol` `2024-11-05`) already implements them. Rev 3 pins the normative claims this document relies on in §3 **[R24][R31]**.

This is one **common wire protocol** and **one daemon/agent security floor** (§13.1) for every deployment, with the **Standard** edition specified here, and two **authorization profiles**:

| Concept | Meaning |
|---------|---------|
| **Standard edition** | Individuals/developers conveniently bridge their cloud agents to their own devices, usually self-hosted. One personal installation, built-in owner sign-in and local durable store (§1.3, §8E). Trusted-gateway profile (§0). |
| **Trusted-gateway profile** | v1 default authorization model; gateway TCB residual (§0). |
| **Hardened profile** | Deferred; independent signer; not automatic for any edition. |

**v1 implements trusted-gateway only** (hardened fields reserved). Edition choice changes **gateway operator features and acceptance gates**, not daemon-side enforcement minimums. Cloudflare is optional hosting. FinHub and FinDesk are examples, not protocol exceptions. **Pre-registration does not prevent** third parties from implementing their own IdP or MCP clients against the public protocol.

## 0. Scope, residual risk, and what v1 claims

### In v1 (standard / trusted-gateway profile)

v1 includes:

- owner sign-in;
- two device-pairing paths: a manual one-time code with **on-device owner confirmation** **[R1]**, and first-party same-device bootstrap;
- scoped, revocable agent grants;
- external MCP onboarding via OAuth 2.1 authorization code + PKCE;
- a first-party integrated default grant of *the current device only*;
- remote owner approval on a channel distinct from the calling agent;
- device-enforced request binding, expiry, replay, and policy-drift checks **[R7]**;
- local policy and full-access rules;
- benign unpair distinct from compromise revoke **[R5]**;
- audit;
- a `GovernanceSource` contract **[R18]**.

FinShield governance is **not** a shipped v1 plugin; see §6.4 and §6.5.

### Trust residual (standard profile)

The gateway is in the authorization TCB: whoever operates it. **A compromised gateway (or an operator, or a signing key the gateway can freely invoke) can mint approve or deny for any call the daemon would have executed after a valid owner approval. It can also observe, drop, or alter traffic that transits the gateway** (arguments, results, pending-approval metadata, and the device-generated approval summary). That means unauthorized execution *within* the device's independently enforced tool, root, sandbox, and (if present) governance limits. It also means loss of confidentiality and availability for gateway-visible data.

Device-side binding, expiry, and replay checks protect the per-request integrity of a continue message. **They do not authenticate independent human consent, and they do not solve gateway compromise.** They also do not provide end-to-end confidentiality of payloads against the gateway. Agent/owner credential separation prevents self-approval through an *honest* gateway. It cannot preserve human consent once the trusted gateway itself is compromised.

**Additional standard-profile residuals made explicit in rev 2:**

- **Pairing-code social engineering [R1].** Whoever mints a code becomes the owner of the device that redeems it. On-device owner confirmation (§2.4) reduces, but does not eliminate, a user being tricked into pairing their machine to an attacker's account.
- **Approval fatigue.** Caps (§5.7) bound volume. They do not stop a user from approving a well-disguised request.
- **Prompt injection.** It is not stopped by grants or approvals. Approvals bound its effect to owner-consented, device-limited calls.

### Hardened profile (deferred, out of v1 implementation scope)

The device verifies a grant or approval signed by a signer **not controlled by the gateway**. A gateway-held key, or any key service the gateway can freely invoke, does **not** meet this bar. The owner approval UI channel must also be independently provisioned. If this profile is enabled, there is **no silent fallback** to a gateway-only decision. Generic OIDC ID or access tokens are **not** device-verifiable tool-call grants. Hardened mode addresses authorization of execution, not E2E confidentiality of brokered data.

A device that has run `fintetherd enroll-owner-grant-key` now refuses a write whose approval signature is missing, wrong, or expired. The Standard owner page signs that approval in the browser; the gateway does not hold the private key. The page is still served by the gateway, so the independent approval channel in this paragraph is not met. Hardware-backed device keys and encrypted tool payloads are specified and are not available. Tool arguments stay plaintext on the gateway. See §5.9.

### What current code already does (not this design)

Verified against `cf48f04`; see Appendix B.

- **Approval.** Approval is a device-side TTY `[y/N]`, capped at 30 seconds. Headless is an immediate deny. The gateway's tool-call wait is also a hard 30 seconds. `needs_approval` exists as an unused error code.
- **Enrollment.** Enrollment is an **admin-token** developer flow: `fintether-cli mint-code --user-id …`, then `enroll`, binding an internal `user_id`. **Every** HTTP route sits behind one admin-token gate, including `/v1/enroll`. Enroll does not prove possession of the private key.
- **Device tokens.** Device tokens live for 1 hour. The WSS hello accepts an *expired* token if the key proof is valid, and extends it.
- **Revoke.** Device revoke is **permanent** and **denylists the public key**.
- **Tool calls and identity.** MCP static tokens map to that `user_id`. HTTP `/v1/tools/call` under the admin token takes a caller-asserted `user_id` in the body; it is not per-user authenticated. The gateway sends the device **owner's** `user_id` as `caller_user_id`, so the device-side cross-tenant check compares the owner with itself and never fires.
- **Full-access.** Full-access (PR #20, merged) replaces the approval host with an unconditional approver. That also overrides local `deny` tiers, not just `prompt`.
- **MCP protocol version.** The MCP server advertises protocol `2024-11-05`.
- **FinShield naming.** Shipped docs already use "FinShield" for the `finsafe` *execution* guard. `docs/developer-guide.md` currently also lists FinShield as an "Optional `PolicySource`", which conflicts with §6.4 **[R17]**.

**None** of the following exists in the tree: the v1 owner UI, `fintetherd pair`, OAuth discovery or grants, first-party bootstrap, or the owner approve API. Do not treat today's CLI as the user path in this document.

---

## 1. Identity

### 1.1 Canonical principal

```text
Principal = { tenant_id, issuer, subject }
```

| Field | Meaning (v1 design choice) |
|-------|----------------------------|
| `tenant_id` | Internal isolation namespace, not an organization-management product. Personal self-host and a dedicated on-premises installation may use `"default"`. |
| `issuer` | Configured trusted identity authority: exact OIDC issuer for an external IdP, or the stable local authority identifier in §1.3. Never accept an agent-supplied issuer. |
| `subject` | External IdP **`sub`**, or the gateway-generated immutable local-owner UUID (§1.3). **Not email, username, display name, or an arbitrary `user_id` alias.** Local identity is not advertised as OIDC. |

Email, name, and local `user_id` strings may be stored for display or recovery. They are **never** used to match ownership, grants, or approvals. Two accounts with the same email at different issuers do not match, and neither does a recycled email at the same issuer. Ownership is equality of `(tenant_id, issuer, subject)`.

`ApproverIdentity::verify(assertion)` **must return** `{ issuer, subject, auth_time }`. It must not return only `user_id` or email. A display `user_id` may be added later as a non-binding convenience field; matching uses `issuer` + `subject` only.

**Migration (rev 2).** Existing enrollments bound to a bare `user_id` are not silently upgraded to a Principal. In self-host, an operator migration maps each `user_id` to an explicit Principal (or to the dev static mapping). Unmapped devices stay usable only in dev mode.

### 1.2 Owner sign-in, token audiences, and owner scopes

Standard defaults to the built-in single-owner sign-in in §1.3; no external IdP deployment is required. External OIDC authorization code + PKCE is an optional advanced Standard integration. A first-party owner app may use the configured external issuer. The result is an **owner session** and/or an **owner API access token**.

Owner credentials may call owner APIs only. An owner session or owner API token is **not** an agent credential and is rejected as an MCP bearer.

**Audiences are distinct** (Resource Indicators, RFC 8707):

| Credential | Audience (`aud` / resource) | Held by | Can do | Cannot do |
|------------|-----------------------------|---------|--------|-----------|
| Owner session / owner API access token | `https://<gateway>/v1` | Browser owner UI, or a pre-registered first-party / integrator owner app (for example FinDesk) | Owner APIs, subject to owner scopes below | Call MCP tools |
| MCP / agent access token | `https://<gateway>/mcp` | MCP client, outside the model conversation | MCP tools only: `list_devices`, `call_device_tool`, `delegate_task`, `get_task`, `cancel_task` (own calls) | Any `/v1` owner API, including approve, mint, enroll, bootstrap, grant admin. **Agents never call `/v1` endpoints [R11].** |

**Owner scopes [R10]:**

| Scope | Allows |
|-------|--------|
| `owner.devices` | List, rename, unpair, and revoke devices |
| `owner.enroll` | Mint pairing codes, direct enroll, bootstrap |
| `owner.grants` | Create, list, and revoke grants |
| `owner.approve` | Read a pending approval's detail; submit a decision |

The gateway-hosted owner session holds all four scopes. An integrator owner app requests only what it needs. **A long-lived token used for bootstrap must not carry `owner.approve`.** Approve uses either the gateway session or a separately obtained, short-lived token that meets the freshness rule below.

An ID token proves *authentication* only. **It is never accepted as an MCP access token, never accepted as a grant, and never accepted as a tool-call approval on its own.** Consent to a specific write remains a distinct owner API call bound to `request_id` and `args_digest` (§5). An ID token may *accompany* a decision only as evidence of authentication freshness (§5.5).

**Authentication freshness at decision time.** The decision is rejected if the owner's last interactive authentication is older than **15 minutes**; the owner must re-authenticate and submit again. `auth_time` is derived as follows **[R10]**:

- **Gateway-hosted owner UI.** With built-in owner auth (§1.3), `auth_time` is the server-recorded last successful password verification, never a client timestamp or refresh time. With OIDC, the gateway is the relying party and records IdP `auth_time`; it forces reauthentication with `max_age`/`prompt=login`. No `assertion` field is sent in either session path.
- **Integrator owner app.** The decision carries `assertion`, an ID token. The gateway validates:
  - the signature, `iss` (a configured issuer), and `exp`;
  - `aud`/`azp` equals the owner app's allowlisted `client_id`, and equals the `client_id` of the owner API token presented on the same request;
  - `sub` equals the owner API token's subject;
  - `auth_time` is present and ≤ 15 minutes old.

The authenticated local-owner path (§1.3) is a **supported Standard default**, not the old dev static mapping. Unsigned or operator-asserted identity mappings remain **dev-only**, never an internet owner-authentication path. Device-side TTY `[y/N]` remains **local development only** for tool approval. It is not an `ApproverIdentity` provider and not a production remote path.

v1 allows **exactly one** owner Principal per device key.

### 1.3 Built-in personal owner authentication (proposed Standard default) [R34]

This is **local account authentication for one gateway owner**, not a general identity provider or a new OIDC implementation. The proposed gateway package supplies the owner UI and MCP OAuth authorization server; this default replaces only the need to configure an external owner IdP. It does not replace MCP authorization code + PKCE or merge owner and agent credentials.

- **First-run provisioning:** the uninitialized gateway exposes setup only on an explicit **loopback listener**. A remote server owner reaches it through an SSH local-port forward; setup is never anonymously reachable on the public interface or enabled via proxy-forwarded loopback headers. Setup validates configured Host/Origin, uses CSRF protection, and atomically permits exactly one owner creation. The public MCP/owner service remains closed until provisioning completes. There is no public registration, invitation, or multi-user administration in this default.
- **Owner credential:** the owner enters a password twice into the protected setup page, minimum **15 characters** (allow at least 64; no composition gimmicks). Store only a unique-salt **Argon2id** hash (minimum 64 MiB, 3 iterations, parallelism 1); hash/DB/key files are per-user restricted (`0600` or owner-only Windows ACL). Never print passwords, setup secrets, tokens, hashes or recovery material to argv, logs, chat, or a URL. The setup link itself contains no bearer secret. No default password is shipped.
- **Login:** password verification establishes only a server-side owner session with §7 cookie/CSRF/framing rules. Internet use requires valid HTTPS. Apply bounded per-source and per-account login throttling (default 5 failures per 15 minutes with increasing backoff; no permanent lockout), generic failures, and session rotation at login. Reauthentication for approval after 15 minutes verifies the password again; an existing session or MCP token cannot manufacture fresh `auth_time`.
- **Stable identity:** set `tenant_id="default"`, `issuer="<configured HTTPS gateway origin>/identity/local"`, and `subject` to a cryptographically random UUID generated once at provisioning. This URL is an **identity namespace, not an OIDC discovery claim**. Persist it; never derive it from email/password or silently rewrite it on account rename, credential reset, or origin change. Origin/authority migration requires explicit rebind/re-pair, not automatic ownership conversion. Internal sessions and grants use the same Principal comparisons as external identities. The local path supplies the server-verified identity/freshness result; it does not accept user-supplied ID tokens/assertions.
- **Recovery:** no email/SMS recovery service is required. Document a local-console reset with OS-user/operator authorization, explicit confirmation and hidden new-password entry. Preserve the owner UUID; invalidate all owner sessions, delegated grant/token families and pending approvals, and require fresh sign-in/client authorization. Do not silently unpair/reassign device ownership or relax device policy. Operator control of this reset is part of the declared Standard gateway TCB, not hardened protection from the operator.
- **External IdP:** optional guided OIDC configuration may replace this default after explicit identity rebind. Standard does not prohibit IdP MFA. No fallback from a required identity/assurance policy to local password auth.

The browser/client software handles owner sessions and OAuth code/token/refresh machinery. The individual never administers refresh tokens, copies an owner credential into an agent, runs a separate IdP, or implements an OAuth server to use the Standard happy path. The static MCP configuration remains an advanced compatibility escape hatch (§3.3), not a second default onboarding system or a substitute for owner approval.

---

## 2. Manual device pairing (standalone daemon)

This path is for a user who runs `fintetherd` themselves, including over SSH. First-party same-device bootstrap without a visible code is §4 and does not replace this path.

### 2.1 Owner UI: create a pairing code

**Proposed UI, not shipped; labels are illustrative.** After sign-in, the gateway account area offers an add-device action. That action calls the mint endpoint below and displays the code plus its remaining lifetime. The code is a temporary secret: whoever redeems it can bind a device key to this account. The page states this plainly. It also says: *only enter this code into a `fintetherd` you started yourself.*

When the device confirms (§2.4), the page updates to "Paired: `<display_name>`, `<platform>`, `<time>`". The gateway also sends a new-device notification to the owner (email or in-app) **[R1]**.

### 2.2 `POST /v1/enroll/mint`

**Authentication:** owner session or owner API access token (`aud` = `https://<gateway>/v1`, scope `owner.enroll`). Agent MCP tokens are rejected.

**Request body** (all fields optional):

```json
{ "display_hint": "Office Mac", "platform_hint": "desktop" }
```

**Response `200`:**

```json
{
  "code_id": "01J...",
  "one_time_code": "A1B2-C3D4-E5F6-G7H8",
  "expires_at": 1732170000000
}
```

The mint is bound to the caller's Principal. It does not yet bind a device key. `one_time_code` is **single-use** and expires in **15 minutes**.

### 2.3 Code format, entropy, display, and brute-force controls

| Rule | v1 default |
|------|------------|
| Format | 16 Crockford Base32 characters, displayed as four groups of four (`XXXX-XXXX-XXXX-XXXX`). Hyphens are optional on input; comparison is case-insensitive after Crockford normalization. |
| Entropy | 80 bits of cryptographic randomness. |
| Lifetime | 15 minutes, then deleted. |
| Use | A single successful `/v1/enroll` consumes it. Reuse fails. |
| Outstanding unused codes | At most **5** per Principal. Minting above that fails until one expires or is used. |
| Mint rate | Max **10** per hour per Principal; max **30** per hour per source IP. HTTP `429` on excess. |
| Redeem rate | Max **5** failed `/v1/enroll` attempts per 15 minutes per source IP. Constant-time compare (or lookup by `SHA-256(normalized code)`). Plus a **global** failed-redeem budget that raises an operator alert, because per-IP limits alone do not bound a distributed guesser. |
| Storage | The gateway stores `SHA-256(normalized code)`, not the code. |
| Transport | HTTPS, or loopback with the existing explicit insecure-plaintext escape hatch for local dev only. |
| Logging / display | The owner UI shows the code only on that page, with remaining TTL. Do not write the code, device token, or owner tokens to audit logs, process argv, or support transcripts. After use or expiry the live code is not shown again. |

Eighty bits plus rate limits makes online guessing impractical; rate limits also contain stuffing and noise.

### 2.4 Device redeem and confirm: `POST /v1/enroll` → `POST /v1/enroll/confirm`

The redeem is **two-phase** so the person at the device sees whose account they are pairing to before the binding becomes active **[R1]**. Every phase proves possession of the device private key **[R15]**.

**Key-proof format (shared by all purposes) [R2]:**

```text
proof = Ed25519.sign(device_sk, "fintether-keyproof-v1" || 0x00 || JCS({
  "purpose": "enroll" | "enroll-confirm" | "bootstrap",
  "gateway_origin": "https://<gateway>",      // scheme://host[:port] the device is talking to
  "public_key_hex": "<hex>",
  "binding": { ... purpose-specific, below ... },
  "iat": <unix ms>
}))
```

The gateway rejects a proof under any of these conditions:

- its `gateway_origin` is not the gateway's own configured public origin;
- `iat` is outside ±60 s;
- the binding does not match the request.

The origin check stops a malicious or look-alike gateway from relaying a proof to the real gateway. The domain-separation prefix stops a proof being confused with the existing WSS hello proof.

**Phase 1: `POST /v1/enroll`**

**Authentication:** the one-time code itself, plus the key proof. No owner session on the device. The body carries no `user_id`, email, or issuer; the owner Principal is taken from the mint binding.

```json
{
  "one_time_code": "A1B2-C3D4-E5F6-G7H8",
  "public_key_hex": "<32-byte Ed25519 public key, hex>",
  "platform": "desktop",
  "display_name": "Office Mac",
  "device_key_proof": "<proof, purpose=enroll, binding={\"code_hash\": sha256(normalized code)}>"
}
```

`platform` is required (`desktop`, `server`, or `app`). `display_name` is optional (1–64 printable ASCII). If omitted, the gateway may default a hostname-style label as today, without using it as identity.

**Response `200`** (the code is consumed; the binding is **pending**, not active):

```json
{
  "enrollment_id": "01J...",
  "owner_display": { "issuer_display": "Acme SSO", "account_hint": "a•••@acme.com" },
  "confirm_by": 1732169220000
}
```

`owner_display` is display-only, partially masked, and never used for matching. The pending binding expires after **2 minutes**. An expired pending binding is discarded, and the owner must mint a new code.

**Phase 2: `POST /v1/enroll/confirm`**, sent only after the local user explicitly confirms on the device (§2.5):

```json
{
  "enrollment_id": "01J...",
  "device_key_proof": "<proof, purpose=enroll-confirm, binding={\"enrollment_id\": \"01J...\"}>"
}
```

**Response `200`:**

```json
{
  "device_id": "...",
  "device_token": "...",
  "gateway_public_key": "...",
  "owner": { "tenant_id": "...", "issuer": "...", "subject": "..." },
  "enrolled_at": 1732169100000
}
```

`POST /v1/enroll/cancel` (same proof shape, purpose `enroll-confirm`) discards a pending binding immediately when the user declines.

The gateway stores `{ device_id, device_public_key, owner Principal, enrolled_at, connection_count }`. Confirm **is** the atomic bind of that device key to that Principal. The key-state rules are:

- A key already bound to a different Principal is rejected until the previous owner unpairs it (§2.6).
- A key that has been **revoked** (denylisted) is rejected permanently; the daemon must rotate its key (§2.5, §2.6).

Invalid, expired, or reused codes return `400`. Denylisted keys return `403`. The durable device credential is the **device key**. `device_token` is a lookup handle for the WSS hello.

**The daemon pins two things on disk (mode `0600`) [R21]:**

- **`gateway_public_key`.** Today's daemon refuses to start without a pin unless `FINTETHER_ALLOW_INSECURE_PLAINTEXT=1` or `FINTETHER_ALLOW_UNPINNED_GATEWAY=1` is set. Pinning becomes automatic instead of a manual `FINTETHER_GATEWAY_PUBKEY_HEX`, and the unpinned escape hatch is not part of the user pairing path.
- **The owner Principal.** Every WSS `Welcome` carries the owner Principal. A daemon that sees a Welcome naming a different Principal than its pin refuses the session and audits `owner_mismatch`. This catches an ownership rewrite by an honest-but-buggy gateway. It does not defend against a compromised gateway (§0).

**Session refresh [R20].** v1 does **not** add `/v1/devices/session`. The existing WSS hello plus signed challenge is the refresh path: it already accepts an expired `device_token` together with a valid key proof, and extends it. Revocation, unpair, or the existing `key_copied` / `connection_count` path requires re-pairing.

**Challenge nonces.** `POST /v1/devices/challenge` is used only by §4.3 bootstrap. It requires an owner API token with `owner.enroll`, and the nonce it returns is bound server-side to that Principal and owner-app `client_id`. TTL is **2 minutes**, and each nonce is single-use.

The daemon then connects outbound over WSS and proves the device key with the existing signed hello.

### 2.5 Proposed `fintetherd pair` (not implemented, not current syntax)

Do **not** pass the pairing code or device token on the command line (shell history, process lists). Do not put the pairing code in an environment variable.

Illustrative interaction, **proposed only — do not run, it does not exist today:**

```text
fintetherd pair
Gateway address: https://<your-gateway>
Pairing code: ********
This device will be controlled by: Acme SSO account a•••@acme.com
Only continue if this is YOUR account and you minted this code yourself.
Pair this device? [y/N]: y
Paired. This device is connected.
```

Requirements for this command:

- **TTY required.** Pairing code input is hidden (no echo).
- **No non-TTY input.** If stdin is not a TTY, the command fails closed and tells the operator to use an interactive terminal (including an SSH session). v1 does not accept `--code`, a code file flag, or `FINTETHER_PAIRING_CODE`.
- **Explicit confirmation [R1].** After phase 1, the command shows `owner_display` and requires a typed `y`/`yes`. Default is **No**. Declining calls `/v1/enroll/cancel` and exits non-zero.
- **Key handling.** The process generates or loads the device key from the data directory. It calls `POST /v1/enroll`, then confirm. It writes `device_token`, the gateway key pin, and the owner pin into the data directory with mode `0600`, and starts (or is ready to start) the outbound connection.
- **Denylisted key [R5].** If the gateway answers "key denylisted", the command explains that this device was revoked. It offers to **rotate** to a new key, with separate confirmation. The old key file is moved aside (`device.key.revoked-<ts>`), not silently deleted, and pairing is retried with the new key.
- **Per-user data directory.** The default data directory remains a local directory such as `./fintetherd-data` or a per-user config dir — **per OS user**, not a world-readable shared path (§4.5).
- **Token escape hatch.** `FINTETHER_DEVICE_TOKEN` / `FINTETHER_DEVICE_TOKEN_FILE` may remain as a **test or already-provisioned token** escape hatch. They are not a pairing-code input and not the documented user pairing path.

**SSH / remote install.** The owner mints the code in their browser, opens a secure SSH session to the machine, runs the interactive `pair` command there, and types or pastes the code at the hidden prompt. The code, password, and tokens are never pasted into a cloud-agent chat. A cloud agent must never be the party that tells a user to run `pair` with a code the agent supplied. That is exactly the reverse-pairing attack in §0.

**Restart.** After a successful pair, a reboot or process restart reuses the local key and stored token, refreshing via the WSS hello. No new code.

**Unattended headless bake** (pre-placing a token file on disk) is an operator provisioning concern, not a user pairing flow, and is out of the v1 user doc. It still must not place secrets in argv.

### 2.6 Unpair, revocation, and transfer [R5]

Current code has one "revoke", and it permanently denylists the key. v1 splits benign removal from compromise response, because the account-switch and transfer flows (§4.5, walkthrough D) need a key that can be bound again.

| Action | Who | Effect (v1) |
|--------|-----|-------------|
| **Revoke grant** | Owner (`owner.grants`) | Gateway refuses new MCP calls for that grant immediately. Refresh tokens for that grant are revoked. **Paused (pre-execution) calls are cancelled**, guaranteed. Calls **already executing** get a best-effort device cancel, and their results are discarded rather than returned; side effects that already happened are not undone **[R16]**. The device enrollment remains. |
| **Unpair device** (benign) | Owner (`owner.devices`) | Enrollment ends; grants drop that `device_id`; pending approvals are cancelled. The session is closed with a new distinct close code `WS_CLOSE_DEVICE_UNPAIRED`. The daemon clears its owner pin and token and stops. **The key is not denylisted**: the same key may later pair or bootstrap, to the same or a different Principal, with confirmation. |
| **Revoke device** (compromise) | Owner (`owner.devices`) or operator | Everything unpair does, plus the public key is **denylisted permanently** (current behaviour, `WS_CLOSE_DEVICE_REVOKED`). That key can never re-enroll; the daemon must rotate its key (§2.5). The owner UI requires explicit confirmation and explains the difference from unpair. |
| **Unsupported daemon security version** | Gateway policy (§2.8) | WSS close `WS_CLOSE_DAEMON_VERSION_UNSUPPORTED` or HTTP `upgrade_required`. **Safe rejection:** daemon process may continue locally; only gateway session refused until upgrade. |
| **Revoke owner sessions** | Owner | Owner APIs require a new login. Does not by itself unpair devices or drop grants. |
| **Transfer ownership** | — | **Not** an in-place rewrite of `subject` or email. The current owner unpairs (or, in the self-host TCB, a break-glass operator unpairs). The new owner then pairs or bootstraps the same key (with on-device confirmation) or a new key. Old grants do not carry over. |

### 2.7 Gateway application signing keys and rotation (protocol) [R32]

**Trust distinction (do not conflate).**

| Anchor | What it protects | What it does not prove |
|--------|------------------|-------------------------|
| **TLS / WSS server certificate** (and optional HTTPS SPKI pin) | Network path to the expected gateway host; confidentiality/integrity on the wire to that host | That signed *application* frames are bound to the correct tenant or approval policy |
| **Application signing key** (`gateway_public_key` pin, §2.4) | Integrity and origin of WSS envelopes (`Welcome`, `approval_decision`, gateway-originated control frames) | E2E confidentiality of tool arguments/results; independent human consent (hardened profile, §0) |

Devices pin the **application** public key separately from TLS. A stolen TLS cert does not forge application signatures without the application private key. A stolen application key does not impersonate TLS without a valid cert (devices should still validate TLS).

**Key identity.** Each application signing key has `gateway_signing_key_id` (stable id: ULID or cloud KMS key alias), `algorithm` (`ed25519` or P-256 ECDSA in v1), and `tenant_id`. `Welcome` and every signed gateway frame include `signing_key_id`. Devices reject signatures whose `tenant_id` does not match the enrolled owner's tenant.

**Rotation with overlap.**

1. **States:** `overlapping` (verify+sign), `active` (sign only), `retired` (verify only until `not_after`), `revoked` (verify forbidden immediately).
2. **Overlap window:** while rotating, gateway exposes **current** (signs new frames) and **previous** (verify only) keys. Recommended minimum overlap **7 days**; a self-host operator may shorten it with accepted risk.
3. **Distribution (anchored in existing trust):** roster `{signing_key_id, public_key, tenant_id, algorithm, not_before, not_after, status}` reaches devices via (a) `Welcome` after successful hello, and (b) `GET /.well-known/fintether-gateway-keys` on the gateway origin, integrity-protected by TLS and first-use consistency with the pinned roster. Devices update pins atomically; never accept a roster that drops the only trusted key without an owner-mediated trust reset (below).
4. **Disconnected devices:** on reconnect, device refreshes roster. Frames signed with `revoked` or post-`not_after` keys → reject session (`gateway_key_stale`), audit, surface UI to fetch new keys or re-enroll. No silent trust in stale keys.
5. **Rollback / replay:** retired keys verify only inside overlap; `signing_key_id` + `iat` on frames reject pre-activation backdating. Replayed frames still hit device nonce/replay rules (§5.7).
6. **Emergency — compromised current key:** operator marks key `revoked` (no overlap extension). **Signatures from the compromised key cannot authorize recovery.** Recovery requires owner reauthentication on a channel independent of the agent — Standard uses isolated owner UI + fresh authenticated owner session (§1.2–§1.3) at minimum — then either: (i) owner unpairs + re-pair with key rotation, or (ii) owner confirms a one-time **gateway trust reset** in owner UI that atomically replaces `gateway_public_key` pins and invalidates all owner sessions. Fail closed without owner proof.

**Edition note:** **Standard** edition may use a local key file or operator-managed secret store with **manual** rotation per §2.7 steps (owner-mediated trust reset on emergency). A gateway process that can sign can still forge approvals in the trusted-gateway profile — **not** the hardened profile (§0). No deployment may claim "even we cannot forge approvals" without independent signer provisioning.

### 2.8 Daemon security version and capability negotiation (protocol) [R32]

**Purpose.** Hosted operators need a supported floor for device-side enforcement (digest, replay, drift, caps). Version strings are **build-declared capability**, not hardware attestation.

**Fields.**

- Gateway: `min_daemon_security_version`, `supported_daemon_security_versions[]`, optional `required_capabilities[]` (for example `approval_stale`, `paused_caps`, `gateway_key_rotation`).
- Device hello: `daemon_security_version` (semver), `daemon_build_id` (opaque reproducible build id from release artifacts), `capabilities[]`.

**Admission (fail closed).**

| Event | Rule |
|-------|------|
| Enroll / confirm / bootstrap | Reject if `daemon_security_version < min_daemon_security_version` |
| WSS hello / session refresh | Same; return `upgrade_required` or close `WS_CLOSE_DAEMON_VERSION_UNSUPPORTED` |
| Tool call / continue after approval | Re-check version; downgrade since enroll → reject `daemon_version_stale` |

**User-visible behaviour.** Unsupported version → **safe session rejection**: gateway refuses the session; the daemon **keeps running** locally (files, unrelated processes untouched). Only explicit unpair/revoke or local operator action stops the daemon. UI must show an upgrade link tied to `daemon_build_id` / release channel.

**Provenance limitation (honest).** `daemon_security_version` proves only what the binary claims. Supply-chain attestation, TPM, or app-store signing are out of v1 scope.

---

## 3. External MCP client authorization (OAuth)

This is the path when the user adds the gateway to an **arbitrary OAuth-capable MCP client** (a third-party or unknown client). First-party same-device FinDesk onboarding is §4: bootstrap plus §4.3.1 broker-mediated authorization code + PKCE. It does **not** require the full §3.3 device-and-tool consent page for the in-app agent after bootstrap (first-party `grant_id` consolidation only). Tokens are never pasted into chat. The model never sees them.

v1's **only supported external onboarding flow** is OAuth 2.1 **authorization code + PKCE (`S256`)** with a browser or loopback redirect, as required of HTTP MCP clients by the MCP Authorization specification (2026-07-28).

**OAuth 2.0 Device Authorization Grant (RFC 8628) is out of v1 scope.** An earlier draft of this note mentioned it for headless clients; that is withdrawn. A CLI that can open a browser or a loopback redirect still uses authorization code + PKCE. A client that cannot do that flow is not a supported v1 onboarding path. This document does not claim that every MCP product supports the flow.

**Implementation prerequisite [R24][R31]:** the current MCP server (`rmcp`) advertises wire-protocol `2024-11-05` (see Appendix B). v1 HTTP MCP **authorization** behaviour in this document follows [MCP Authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) (OAuth 2.1, RFC 9728 discovery, PKCE `S256`, RFC 8707 `resource`, RFC 9207 `iss`). That is independent of the negotiated MCP wire revision until upstream aligns them. The v1 server must serve the HTTP-level `401` + Protected Resource Metadata behaviour below on `/mcp` regardless of negotiated wire revision. **Interoperability with third-party MCP clients is not proven by this design note**; gating interop evidence is AC-14 (nightly, non-gating).

### 3.1 Roles and discovery

The gateway is both:

- the **protected MCP resource** at canonical URI `https://<gateway>/mcp` (no trailing slash), and
- the **authorization server** at issuer `https://<gateway>` (or a configured issuer URL with no query or fragment), which may be the same host.

Discovery follows MCP 2026-07-28 and the RFCs it requires:

1. An unauthenticated call to `/mcp` returns `401` with `WWW-Authenticate` including `resource_metadata` (RFC 9728 §5.1).
2. Protected Resource Metadata is also served at `https://<gateway>/.well-known/oauth-protected-resource/mcp` and at `https://<gateway>/.well-known/oauth-protected-resource`. The document **must** include `resource` (the canonical MCP URI) and `authorization_servers` (the gateway authorization-server issuer).
3. Authorization Server Metadata (RFC 8414) is served at `https://<gateway>/.well-known/oauth-authorization-server`. OpenID Connect Discovery is additionally accepted by MCP clients; if the issuer has a path, clients probe in the MCP-specified order. The `issuer` in the document must equal the issuer used to build the URL.
4. AS metadata advertises at least:
   - `authorization_endpoint` and `token_endpoint`;
   - `response_types_supported` including `code`;
   - `grant_types_supported` including `authorization_code` and `refresh_token`;
   - `code_challenge_methods_supported` including `S256`;
   - `resource_indicators_supported` (RFC 8707);
   - `client_id_metadata_document_supported: true`;
   - `authorization_response_iss_parameter_supported: true` (RFC 9207).

   It does **not** advertise `urn:ietf:params:oauth:grant-type:device_code` in v1. It does **not** need a DCR `registration_endpoint` in v1.

### 3.2 Client registration (explicit v1 choice)

[MCP Client Registration (2026-07-28)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration) defines three mechanisms. Clients supporting all options **SHOULD** prefer, in order: (1) pre-registration, (2) Client ID Metadata Documents (CIMD; [draft-ietf-oauth-client-id-metadata-document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/)), (3) Dynamic Client Registration (RFC 7591). DCR is **deprecated for new implementations** and retained for backwards compatibility with authorization servers that do not support CIMD; v1 **does not implement DCR** (§3.2) **[R24][R31]**.

**The v1 authorization server supports:**

1. **Pre-registration** — first-party and known integrator clients (FinDesk, a FinHub-hosted connector, operator-registered apps), including loopback and HTTPS redirect URIs on file.
2. **Client ID Metadata Documents** — for clients with no prior relationship. The client's `client_id` is an HTTPS URL with a path, pointing at a JSON document. The document includes at least `client_id` (exactly equal to the URL), `client_name`, and `redirect_uris`. The gateway fetches that document over HTTPS, validates it, and **must** accept a redirect URI only if it matches the rules below.

**CIMD fetch limits [R25]:**

- HTTPS only, with no redirects to a different host.
- Deny private, loopback, link-local, CGNAT, and metadata-service addresses. Check **after DNS resolution**, and connect to the vetted IP, to prevent DNS rebinding.
- 5-second timeout; 64 KiB maximum document.
- Cache according to HTTP cache headers, capped at 24 hours.

**Consent display for CIMD clients [R25]:** `client_name` and logos are self-asserted. The consent page shows the `client_id` **host** prominently, marks the client "unverified", and never renders a CIMD client as first-party. First-party status comes only from exact `client_id` allowlisting.

**RFC 7591 Dynamic Client Registration is not implemented in v1.** Clients that can only register via DCR will not onboard automatically. That is a documented interoperability limit, not a user workaround.

**Redirect URIs, strict validation [R13]:**

- **`https` redirect URIs:** exact string match against the CIMD document or the pre-registration record.
- **Native loopback redirect URIs** `http://127.0.0.1:<port>/…` and `http://[::1]:<port>/…`: scheme, IP literal, and path must match a registered entry exactly. **The port may differ** (RFC 8252 §7.3), because native clients bind an ephemeral port.
- **`localhost`** as a hostname is not accepted unless it already appears verbatim in the registered list (prefer the loopback IP).
- No wildcard redirects, no open redirect, and no `http` on a non-loopback host.

**Client authentication and PKCE.** Public clients use `token_endpoint_auth_method: none` and **must** use PKCE S256. The gateway refuses an authorization request that lacks `code_challenge` / `code_challenge_method=S256`. Confidential pre-registered clients still use PKCE.

**Resource and audience.** Clients send the RFC 8707 `resource` parameter on authorization and token requests, set to `https://<gateway>/mcp`. Access tokens are issued with that audience. The MCP resource **rejects** tokens with a different audience, and **rejects ID tokens**. Token passthrough to upstream APIs is forbidden.

**Scope.** OAuth `scope` advertised in metadata is the coarse value `fintether.device` (MCP access under a grant). The **fine** selection — which `device_ids` and which tools — is chosen on the consent page and stored on the grant. The access token carries `grant_id`, `tenant_id`, owner `{issuer, subject}`, `client_id`, `device_ids`, `scope` (tool list or `*`), and `exp`.

**Wildcard scope [R22].** `scope: "*"` means tools the device *currently exposes*, intersected with the device allowlist. It cannot invent tools, widen roots, or add a shell. Because `*` silently includes tools later added to `tools.toml`, v1 **does not offer `*` to CIMD clients**: they get an explicit tool list. `*` is available only to pre-registered clients, and only by explicit owner choice on the consent page.

**Live grant check [R14].** Claims in the access token are a cache, not the authority. On **every** MCP request, the resource server checks that `grant_id` is live and not revoked, and that each target `device_id` is still enrolled to the owner and still in the grant. That check is what makes revoke "immediate".

**Token lifetimes.** Access token: **1 hour**. Refresh token: **7 days**, rotated on every use, with **reuse detection**: presenting a previously used refresh token revokes the whole grant's token family (OAuth 2.1 for public clients). Refresh tokens are revoked with the grant.

### 3.3 User steps (external client)

1. In the **client's own connector settings** — not the model, not the chat — the user adds `https://<gateway>/mcp`.
2. The client, not the model, performs discovery (§3.1), then opens the system browser to the authorization endpoint (or uses a loopback redirect).
3. The user signs in as the same Principal that owns the device (same issuer and `sub`, not merely the same email).
4. The owner consent page lists the client (name, `client_id` host, verified or unverified), the devices, and the tools. The user selects a subset and confirms. This page is owner UI, isolated from agent-controlled chat, and carries the web protections in §7.
5. The gateway redirects to the registered `redirect_uri` with an authorization code and `iss` (RFC 9207). The client exchanges the code plus the PKCE verifier at the token endpoint, off-chat, and stores access and refresh tokens in its secure store.
6. Later tool calls use `Authorization: Bearer <access_token>`. The gateway allows only granted devices, and only the intersection of grant scope and the device allowlist (live-checked, §3.2).

A user-facing "mint a personal token and paste it into a token-only client" flow is **not** in v1. `FINTETHER_MCP_TOKENS_JSON` remains a self-host/dev escape hatch. It is pre-bound to a Principal, cannot approve, mint, or revoke, and is **not** a supported production path.

### 3.4 Agent identity vs client identity

A grant is keyed by `(owner Principal, client_id, device set, tool scope)` plus `grant_kind`. `client_id` is the OAuth client (a product or integrator app), **not** a conversation and **not** a logical agent persona. A `current_device_default` grant always has exactly one `device_id`; multiple machines for the same in-app client mean **multiple grants**, not one shared grant row **[R29]**.

If several logical agents or chats share one MCP client credential, v1 **cannot distinguish them**: they share the grant, including visibility of each other's pending approvals and task results under that grant. To isolate agents, each product must use its own `client_id`. This is an honest v1 limit, not a silent guarantee of per-agent isolation.

---

## 4. First-party same-device experience (FinDesk as example)

When the user stays inside a trusted owner app on the device they are using, the intended experience is this: after sign-in, **this current device** is available to the **in-app** cloud-agent connection by default, under the same safe permission and approval rules as everywhere else. FinDesk is the example, not a protocol monopoly. This is a product-shaped onboarding default, analogous in *spirit* to chatting with an assistant that can use the computer it is running on. **This document does not describe, and does not rely on, the implementation of any specific shipping assistant product.**

This default is **not** implied by an open chat, a sentence in the transcript, or a browser cookie on a GET. It is created only by a trusted owner app that has a valid owner API credential and that proves the local device key.

### 4.1 What the user should see

Illustrative, not shipped labels:

1. **Sign in.** Open FinDesk on this machine and sign in through the configured issuer (the same generic `ApproverIdentity` as the gateway). Identity is `(tenant_id, issuer, subject)`.
2. **Device state.** FinDesk shows that this machine is connected and that it is granted to the in-app agent connection. The grant covers the default permitted folders and tools — not the whole filesystem, and not full-access. A disable/revoke control is visible in the same surface and in the gateway account.
3. **First-link notice.** The first time this device is linked in this app, FinDesk shows an onboarding notice of that default. This is not a repeated third-party OAuth consent screen every session, and not hidden ambient access. The user can decline or later disable. **Once disabled, the default stays off until the user re-enables it in that trusted UI [R4].**
4. **Chatting with the in-app agent.** Reads under `read_root` may run. Writes under `sandbox_root` still require owner approval in a trusted FinDesk or gateway surface **isolated from the model transcript**. The agent cannot auto-submit approval. Chat text such as "approve this" or "I am on this Mac" does nothing by itself.
5. **External agents.** An arbitrary *external* agent the user adds still uses the full §3 consent flow. Installing FinDesk does not pre-approve third-party clients, and does not grant the in-app agent any other machine.

### 4.2 Trusted owner app vs agent

FinDesk (or any integrator that wants this path) is registered in advance as a **first-party or integrator owner app**. That is a pre-registered OAuth client allowed to request the owner-API audience `https://<gateway>/v1` with `owner.enroll` and `owner.grants`. It is a different client registration, or a distinct audience, from the app's **MCP client_id** used to *call* tools. Approve uses a separate short-lived credential (§1.2) **[R10]**.

The in-app cloud-agent connection has its own pre-registered MCP `client_id`. Bootstrap (§4.3) attaches a grant for **the current device only** to **that MCP `client_id` only**.

The model, an MCP tool, and a non-allowlisted CIMD client cannot call owner APIs.

**Who holds the device key [R2].** There are two supported shapes:

- **Embedded.** FinDesk embeds `fintether-agent` and holds the key in its own per-user store.
- **Separate daemon.** FinDesk talks to a separate local `fintetherd` that signs key proofs on request. In this case the signing interface is a per-OS-user local IPC endpoint (Unix socket mode `0600` in the per-user data dir, or a named pipe with an owner-only DACL on Windows). It signs **only** `purpose=bootstrap` payloads, never arbitrary bytes. It shows or logs each signing request (a local audit event `keyproof_signed`), and it refuses if the daemon is already paired to a different owner pin. Because the bootstrap payload binds the Principal and the MCP `client_id` (§4.3), a proof extracted through this interface cannot be redeemed by a different account.

### 4.3 Integrated bootstrap (implementation contract)

Two equivalent shapes are allowed; FinDesk may use the convenience endpoint or the pair of primitives.

**Convenience:** `POST /v1/integrations/bootstrap`

**Authentication:** `Authorization: Bearer <owner_api_access_token>` where:

- `aud` is `https://<gateway>/v1`,
- the token's OAuth `client_id` is on the first-party / integrator owner-app allowlist,
- the token was obtained by interactive owner sign-in (authorization code + PKCE) of that app,
- the token has `owner.enroll` and `owner.grants`.

**Rejected:** MCP agent tokens; ID tokens; GET or any cookie-only navigation without the owner API bearer; requests whose client is not allowlisted.

**Step 0 — nonce:** `POST /v1/devices/challenge` with the same owner API token returns a 2-minute single-use nonce. The nonce is bound server-side to that Principal and owner-app `client_id` (§2.4).

**Request body:**

```json
{
  "device_public_key_hex": "...",
  "device_key_proof": "<proof, purpose=bootstrap, binding={nonce, tenant_id, issuer, subject, mcp_client_id, grant_mode}>",
  "platform": "desktop",
  "display_name": "Office Mac",
  "mcp_client_id": "<pre-registered in-app MCP client_id>",
  "scope": ["surface_info", "fs_list", "fs_read", "fs_write", "fs_delete"],
  "grant_mode": "current_device_default"
}
```

`mcp_client_id` must be a pre-registered MCP client associated with this owner app (or explicitly allowlisted as its in-app agent connection). It cannot be an arbitrary third-party `client_id`. `grant_mode` must be `current_device_default`; there is no `all_devices` value in v1.

**Server steps (atomic, fail-closed, idempotent):**

1. **Verify the token.** Check the owner API token and the allowlist.
2. **Verify the proof.** Check `device_key_proof`: the nonce was issued to this Principal and owner-app client, is unexpired, and is unused (then mark it used). The binding fields equal the token's Principal and the requested `mcp_client_id`. `gateway_origin` is this gateway.
3. **Bind the key.** The key must not be denylisted (else **fail** with `403`). If this device key is unbound, bind it to the token's Principal (the same record as §2.4; the user's sign-in in this app stands in for the TTY confirmation of §2.5). If it is already bound to this Principal, reuse `device_id`. If it is bound to another Principal, **fail** with no silent transfer, and do not reveal the other Principal.
4. **Grant [R4][R29].** Bootstrap with `grant_mode: current_device_default` creates or reuses a **`current_device_default` grant** — never an explicit multi-device grant (§3, grant UI).

   **Lookup and tombstone key** (both must include the device): `(tenant_id, issuer, subject, mcp_client_id, device_id)` for the `device_id` bound in step 3. A tombstone at this key disables **only this machine's** default for this in-app client; it does not disable another device's default for the same owner and `mcp_client_id`.

   - **No live `current_device_default` grant at this key:** create one whose `device_ids` set is exactly `{this device_id}`, for this `mcp_client_id` only. Tool scope = the requested list ∩ the device allowlist ∩ safe defaults (the five builtins unless the operator narrowed them).
   - **A live grant exists at this key:** return that `grant_id`. Scope may stay the same or **narrow**; it is **never widened** by bootstrap. Widening requires an explicit owner action in the grant UI or §3 consent.
   - **A tombstone exists at this key** (owner disabled this machine's default): **do not recreate.** Return `409 default_grant_disabled`; FinDesk shows a re-enable control. Re-enable is an explicit owner action, not a bootstrap side effect.

   **Isolation rules:** bootstrap must **not** return a grant whose sole or primary `device_id` is a different machine, must **not** add this `device_id` to another device's default grant, and must **not** resurrect a widened scope from an unrelated grant. Explicit grants that list multiple `device_ids` (owner-chosen in consent or the grant UI) are separate records with `grant_kind: explicit`; bootstrap never creates or mutates them.

   The grant never includes full-access and never widens roots.
5. **Return.** Return `{ device_id, grant_id, scope, mcp_client_id, grant_state, grant_kind: "current_device_default" }`. Optional device session token (WSS only) is stored by the app or daemon locally and **never** used as an MCP bearer or given to the model. This response **does not** include MCP access or refresh tokens.
6. **In-app MCP credentials.** The trusted owner app must complete §4.3.1 so the cloud runtime can call `/mcp`. Bootstrap alone is insufficient for tool calls.

**Primitives** (same authorization rules):

- `POST /v1/enroll/direct`: owner API token plus a device key proof with `purpose=bootstrap`; no one-time code.
- `POST /v1/grants`: create, list, and revoke grants for a `client_id`, `device_ids`, and tool scope.

In `current_device_default` onboarding, `POST /v1/grants` from an owner app still cannot add a device the caller has not proven in this session. Other already-owned devices may be added only through an explicit later owner action in the grant UI, or through §3 consent — never automatically.

The one-time pairing code path remains available for daemons the owner app does not control.

### 4.3.1 First-party in-app MCP token acquisition (implementation contract) [R30]

Bootstrap establishes enrollment and a `current_device_default` grant. The **in-app cloud-agent connection** still needs an OAuth **MCP access token** (`aud` = `https://<gateway>/mcp`). That credential is obtained only through the flow below — not from the bootstrap response, not from the owner API token, and not from the device session token.

**Trusted component: credential broker.** FinDesk (or any first-party integrator) implements a **local credential broker** in the owner app's trusted shell: same OS user, same process or IPC trust boundary as owner sign-in and bootstrap, **outside** the model transcript and outside MCP tools the model can invoke. The broker:

- holds PKCE verifiers and exchanges authorization codes at the token endpoint;
- stores MCP access and refresh tokens in the OS secure store (for example Keychain, Windows Credential Manager, or libsecret), keyed by `(gateway_origin, mcp_client_id, grant_id)`;
- exposes a narrow local API to the in-app cloud runtime (for example "get valid MCP bearer for this gateway") that returns only an MCP-scoped token or performs proxied MCP calls. Tokens never pass through chat, clipboard, or model context.

**Steps (after bootstrap step 5):**

1. **PKCE and loopback.** The broker generates PKCE `S256` parameters and binds a loopback redirect listener (RFC 8252 §7.3 port flexibility) registered for the in-app `mcp_client_id`.
2. **Authorization request.** The broker opens the system browser or an embedded owner-trusted webview to the gateway authorization endpoint with: `client_id` = in-app `mcp_client_id`, `response_type=code`, `code_challenge` / `code_challenge_method=S256`, `redirect_uri` = loopback callback, `resource` = `https://<gateway>/mcp` (RFC 8707), `scope` = `fintether.device`, and **`grant_id`** = the grant returned from bootstrap. The owner must already hold a valid gateway owner session or owner API session from sign-in (same Principal).
3. **First-party consent consolidation (no repeated full consent).** For allowlisted first-party in-app `client_id` values only, the gateway verifies: the owner session's Principal matches the grant; `grant_kind` is `current_device_default`; `grant_id`'s `device_ids` equals `{device_id}` from bootstrap; the grant is live and not tombstoned; requested `client_id` matches the grant. It **does not** show the full device-and-tool picker again (bootstrap + sign-in already constituted consent for this machine, client, and scope). It issues an authorization `code` and `iss` (RFC 9207) to the loopback redirect. Third-party clients and external agents still use the full §3.3 consent page; this shortcut is not available to CIMD or unknown clients.
4. **Token exchange.** The broker exchanges `code` + PKCE verifier at the token endpoint off-chat. Returned tokens must have `aud` = `https://<gateway>/mcp`, `grant_id` matching bootstrap, and `device_ids` containing only the bootstrapped `device_id`. The broker stores access and refresh tokens; refresh follows §3.2 (rotation, reuse detection).
5. **Cloud runtime use.** The in-app cloud runtime calls MCP only with the broker-supplied MCP bearer (or via broker-proxied HTTP). Owner API tokens, ID tokens, device session tokens, and bootstrap JSON fields are **rejected** if presented at `/mcp` (same as §3.3 step 6).

**Failure and revocation:** if the grant is revoked, tombstoned, or narrowed so the token is invalid, the live grant check (§3.2) fails; refresh eventually fails; the broker clears stored tokens and surfaces reconnect (owner may re-enable default, then bootstrap + §4.3.1 again). **Substituting** another grant's tokens, an owner token, or a device token at `/mcp` must fail closed (catalogue B-11, B-12).

### 4.4 Default grant: what is and is not granted

| Granted by same-device default | Not granted |
|--------------------------------|-------------|
| The **current** device whose key was just proven | Any other device on the account |
| The in-app MCP `client_id` named in bootstrap | Any other client, including other agents that share no `client_id` |
| Tools in the intersected allowlist / requested scope, typically the five builtins | A shell, undeclared commands, whole-filesystem roots, `--full-access` |
| Subsequent sessions of the same owner **on this machine** in the same app, until this machine's default is disabled or revoked | Another computer's default (separate grant); a new login as a different Principal on this machine; re-creation after the owner disabled **this machine's** default |

Safe defaults remain: `read_root` and `sandbox_root` as configured, or empty auto-created dirs if unset — not `$HOME`, not `/`. Writes and destructive calls still need owner approval, unless the device has an explicit full-access opt-in **and** governance does not forbid them. Installed fresh governance still wins and may only be narrowed (§6).

### 4.5 Physical machine, multi-user, and session lifecycle

- **One device key, one owner.** A second person on the same computer with a different FinDesk or gateway login is a different Principal. They cannot inherit the first person's enrollment or grant. Data directories and token files are per OS user (`0600`).
- **Account switch.** FinDesk must not silently keep owner A's grant or device binding when owner B signs in. If the local key is bound to A, B's bootstrap fails until A **unpairs** (§2.6). The UI says "this device is linked to another account" without naming A.
- **Logout.** Logout ends the owner API session. It does **not** by itself unpair the device or revoke the in-app grant, so the next sign-in of the *same* owner can reconnect without a new pairing. The user can disable or revoke from FinDesk or the gateway account; that takes effect immediately (§2.6).
- **Switching machines.** Using FinDesk on another computer bootstraps or pairs *that* computer only and creates or reuses a **separate** `current_device_default` grant keyed to that `device_id` **[R29]**. It does not reuse device A's grant for device B, does not auto-grant the previous machine to the new session, and does not auto-grant the new machine to an external client. Disabling the default on machine A does not disable machine B's default.
- **New app install.** A different owner app is a different client; there is no inherited default grant.
- **Origin binding.** A cloud conversation cannot assert the originating device. The only origin is the trusted app's owner API token plus the device-key proof (and, for later tool calls, the daemon's signed session). The gateway ignores device claims in chat, tool arguments, or unauthenticated headers.

### 4.6 Approvals stay isolated on the same device

Even when chat and the device are in the same FinDesk window, the approval surface is trusted app chrome (or the gateway owner page), not the model transcript. The in-app agent may show an approval *link*, or deep-link into that chrome. Opening a deep link only **navigates** to the approval view; it never submits a decision. The agent must not hold the owner approval credential in the model context and must not auto-submit Approve. The 10-minute request expiry and 15-minute `auth_time` rule still apply.

---

## 5. Remote approval protocol

All new messages travel in the existing signed device-gateway envelopes. Times are Unix milliseconds. `request_id` is a ULID generated by the device; `call_id` remains the tool-call id.

### 5.1 Canonical args digest

```text
args_digest = "sha256:" + lowercase_hex(SHA-256(JCS(arguments)))
```

`JCS(arguments)` is RFC 8785 JSON Canonicalization of the tool `arguments` object. The device computes the digest over the arguments it paused with, and the device always executes **its own** paused copy of the arguments. The gateway pending record, the owner decision, and the device continue check must all use this exact digest string.

**I-JSON requirement.** For calls that require approval, the device rejects arguments that are not I-JSON, such as integers outside ±(2⁵³−1) or duplicate keys. Otherwise two different argument values could share a canonical form and the preview could misrepresent what is executed. Device and gateway audit records use `args_digest` in place of today's non-canonical `args_hash`, so they correlate **[R26]**.

### 5.2 Defaults

| Parameter | v1 default |
|-----------|------------|
| Approval / paused-call expiry | **10 minutes** from device emit (`expires_at`, device clock) |
| Enrollment / pairing code | 15 minutes, single-use, 80-bit typable (§2.3); pending confirm 2 minutes |
| Access token / refresh | 1 hour / 7 days, rotating with reuse detection |
| Owner `auth_time` freshness at approval decision | 15 minutes |
| Device pending-call storage | **In-memory only** |
| Max paused calls per device | **16** (excess → `approval_limit`, no pause, no execution) **[R9]** |
| Max pending approvals per grant | **5** (enforced by gateway → `approval_limit`) **[R9]** |
| Gateway pending-approval store | **Durable** in the gateway data dir, TTL = `expires_at`. Separate from today's in-memory `pending` call map, which is cleared on device disconnect **[R27]**. |

The current 30-second TTY cap and the gateway's 30-second tool-call wait do not apply to remote approval. The gateway returns `needs_approval` instead of waiting (§5.4).

### 5.3 Device → gateway: `needs_approval`

Emitted after the daemon has accepted the call as in-allowlist, intent-consistent, and not forbidden by policy or governance, when approval is still required, and **before** any side effect.

```json
{
  "type": "needs_approval",
  "request_id": "01J...",
  "device_id": "...",
  "call_id": "...",
  "tool": "fs_write",
  "intent": "write",
  "args_digest": "sha256:...",
  "policy_version": "<policy hash>:<tools version>",
  "summary": "write sandbox/notes/today.md (1.2 KiB)",
  "target": { "kind": "path", "value": "<canonical path relative to sandbox_root>" },
  "long_running": false,
  "expires_at": 1732170000000,
  "nonce": "<32 hex chars, 128-bit random>"
}
```

New fields in rev 2:

- **`summary` and `target` [R6].** These are **device-generated**, from the existing `ApprovalDetail` hook. `summary` is at most 1 KiB of UTF-8 with control characters stripped. `target.kind` is `path` for file tools, or `argv` for declared command tools, in which case `value` is the resolved argv the device will run. The owner UI shows `summary` and `target` **verbatim and never redacted**. A gateway-side preview of other argument fields may be redacted, and its size may be truncated. Under the standard profile the gateway can still alter these fields (§0).
- **`policy_version` [R7].** Lets the device detect drift at continue time (§5.7).
- **`long_running` [R23].** Tells the poller that an approved call will return `accepted` and then complete as a task.

### 5.4 Gateway → agent: immediate `needs_approval` result

The MCP/HTTP tool call **does not block** for the owner. The gateway stores the durable pending record and adds the calling `client_id`, `client_name`, and `grant_id` to it. The call then returns `error_code: "needs_approval"` plus:

```json
{
  "request_id": "01J...",
  "call_id": "...",
  "device_id": "...",
  "tool": "fs_write",
  "intent": "write",
  "args_digest": "sha256:...",
  "expires_at": 1732170000000,
  "approval_url": "https://<gateway>/approvals/01J..."
}
```

`approval_url` is a link the agent may show. The agent must not possess owner credentials and must not auto-submit consent. The owner opens this URL, or a first-party deep link to the equivalent isolated owner UI (for example FinDesk chrome).

**Agent polling [R11]** is via the MCP tool `get_task` with the agent token on `/mcp`, not a `/v1` endpoint. `get_task` is extended to return approval states: `pending_approval` / `approved` / `denied` / `expired` / `cancelled`, then the normal task states, plus the final tool result when available. A poll succeeds only for the **same `grant_id`** that created the call. Another client of the same owner gets `not_found`. The current `ensure_task_caller` fallback, which lets any authenticated caller read a known task once its caller record is evicted, must not survive into v1.

The owner reads the pending detail with `GET /v1/approvals/{request_id}` (owner credential, `owner.approve`). The response contains tool, intent, device display name, client name and `client_id` host, `summary`, `target`, redacted argument preview, the first 12 hex characters of `args_digest`, and `expires_at`.

### 5.5 Owner → gateway: decision

`POST /v1/approvals/{request_id}/decision`  
**Owner session or owner API token with `owner.approve` required. Agent access tokens are rejected, even if the Principal matches.** Cookie-authenticated requests must pass the CSRF and Origin checks in §7 **[R3]**.

```json
{
  "decision": "approve",
  "request_id": "01J...",
  "args_digest": "sha256:...",
  "assertion": "<OIDC ID token — integrator owner apps only; omitted for the gateway-hosted UI (§1.2)>"
}
```

Gateway core:

1. **Freshness.** Determine `{ issuer, subject, auth_time }`, either from the gateway session or from `ApproverIdentity::verify(assertion)` with the §1.2 checks.
2. **Ownership.** `(tenant_id, issuer, subject)` must equal the device's enrolled owner.
3. **Request checks.** `auth_time` is within 15 minutes. `args_digest` and `request_id` match the pending record. The request is not expired and not already decided. **The grant that created it is still live and the device is still enrolled**; otherwise the request is marked `cancelled` and no decision is sent.
4. **Send.** Mark the request single-use, send `approval_decision` to the device, and audit the decision.

Error mapping: `401` unauthenticated or stale `auth_time` (with a re-auth hint); `403` wrong owner, missing scope, or CSRF failure; `409` already decided or digest mismatch; `410` expired or cancelled.

### 5.6 Gateway → device: `approval_decision`

```json
{
  "type": "approval_decision",
  "request_id": "01J...",
  "device_id": "...",
  "call_id": "...",
  "tool": "fs_write",
  "intent": "write",
  "args_digest": "sha256:...",
  "nonce": "<same nonce as needs_approval>",
  "decision": "approve",
  "expires_at": 1732170000000,
  "decided_at": 1732169940000
}
```

An unbound "continue" that lacks `request_id`, `args_digest`, `nonce`, or `expires_at` is **rejected by the device**.

### 5.7 Device-enforced checks (standard profile, mandatory)

Before execute or final deny, the daemon verifies, fail-closed:

- The frame is signed by the **pinned** gateway key (existing envelope check), and `device_id` is this device.
- The paused call still exists, and `call_id`, `tool`, and `intent` match.
- `args_digest` equals the digest of the paused arguments.
- `nonce` equals the nonce the daemon emitted and has **not been used** (remember nonces until `expires_at`).
- `request_id` matches, and `now <= expires_at` on the device clock.
- **Policy drift [R7].** The daemon re-runs allowlist, intent, root, and policy/governance evaluation against current state. If the outcome is now *deny*, or for declared command tools the resolved `target` differs from the one shown to the owner, the call finishes as `approval_stale` (new error code) and does not execute. A `policy_version` change that alters neither outcome nor target does not invalidate the approval.
- `decision` is `approve`; otherwise the call finishes as `approval_denied` (or `timed_out` if expired).

On any mismatch, reuse, expiry, staleness, or missing paused call: do not execute; audit; return `approval_denied`, `timed_out`, or `approval_stale`.

**Idempotency and caps [R8, R9]:**

- **Not a terminal response.** `needs_approval` is **not** stored as the terminal response in the device's `call_id` cache or the gateway's idempotency cache.
- **Re-delivery.** If the same `call_id` is re-delivered while paused, the device re-sends the **same** `needs_approval` (same `request_id` and `nonce`). It does not create a second pause.
- **Final result.** After approve-and-execute or a final deny, the terminal result is cached under `call_id` as today.
- **Pause cap.** When 16 calls are already paused, a new approval-requiring call is refused with `approval_limit` and nothing is paused.

### 5.8 Lifecycle, cancel, disconnect, restart, retry

```text
pending → approved → (executing →) succeeded | failed
pending → denied | expired | cancelled
approved → approval_stale | cancelled          (device-side refusal after decision)
```

- **Expiry.** Both gateway and device treat `now > expires_at` as deny (`timed_out`). No execution.
- **Owner deny.** `denied`.
- **Cancel.** The agent may cancel **its own** pending request (via `cancel_task`; it cannot approve). The owner may deny or cancel.
- **Device disconnect, paused call still in memory.** The gateway keeps the durable pending record until TTL. On reconnect, if a decision already exists, the gateway resends `approval_decision`, and the device applies §5.7 if the paused call is still present. If the paused call is gone, the device rejects and the gateway marks `cancelled`.
- **Paused set on reconnect [R28].** The WSS hello carries `paused_request_ids` (the device's in-memory set). The gateway immediately marks any of its pending records for this device that are absent from the set as `cancelled`, instead of waiting for TTL.
- **Daemon restart.** In-memory paused *approvals* are lost and become `cancelled`. Enrollment and the device token/key on disk are **not** lost; the daemon reconnects without re-pairing (§2.4). The agent must retry a cancelled tool call as a **new** `call_id` and `request_id`. A previous approval is not reusable.
- **Gateway restart.** Durable pending records reload, and TTL still applies.
- **Retry.** Always a new request. Approvals are single-use and digest-bound.
- **Grant revoke, device unpair, or device revoke.** Paused calls are cancelled; executing calls are handled as in §2.6 **[R16]**.
- **Long-running tools and `delegate_task` [R23].** Approval happens before acceptance. After approve, the device replies `accepted`, and progress and the result flow through the existing `TaskProgress` / `TaskResult` path. `get_task` reports `pending_approval` → `accepted` → terminal. Today's `TaskProgressPhase::AwaitingApproval` is emitted while paused.

### 5.9 API roles and reserved hardened fields

| Role | Credential | Allowed | Forbidden |
|------|------------|---------|-----------|
| Owner | Owner session or owner API token (scoped, §1.2) | Mint, direct enroll, bootstrap, list/rename/unpair/revoke devices, create/list/revoke grants, read approval detail, approve/deny | Calling tools as the agent |
| First-party owner app | Pre-registered client + owner API token | Same owner APIs within its scopes, including §4.3 bootstrap. Approve only with a fresh, `owner.approve`-scoped credential. | Acting as an arbitrary third-party `client_id`; issuing grants to non-allowlisted MCP clients via bootstrap; re-enabling a disabled default grant without explicit owner action |
| Agent | MCP access token / (self-host) static MCP token bound to a Principal | MCP `list_devices`, `call_device_tool`, `delegate_task`, `get_task` (including approval status), `cancel_task` — all limited to its own grant | Any `/v1` owner endpoint: approve/deny, mint, enroll, bootstrap, grant admin |
| Operator | Existing admin token | Self-host/dev operations; break-glass unpair/revoke | **Not** the production agent or owner-app path. `/v1/tools/call` under the admin token remains a self-host/dev operator privilege. |

**HTTP gate change.** Today one admin-token gate covers all HTTP routes. v1 replaces that with per-route authentication, because `/v1/enroll` (code + proof), the owner APIs (owner credential), and `/.well-known/*` (unauthenticated) each need different rules.

**Owner-signed approval.** `grant_signature` and `signer_id` on `approval_decision` are the Ed25519 signature and signer id over the canonical object `{args_digest, device_id, expires_at, nonce, request_id}`. A device with no enrolled owner key still accepts an unsigned decision. A device with an enrolled key refuses a missing, wrong, or expired signature. A password does not replace that signature. The gateway checks that a signed grant's `args_digest` matches the grant body and that `expires_at` is within 24 hours; it does not hold the owner private key, so it cannot tell a forged signature from a real one. The device check is the one the gateway cannot forge. `SealedToolPayload` names the later encryption (`hpke-x25519-hkdf-sha256-chacha20poly1305`) and is not accepted on a live tool call.

```mermaid
sequenceDiagram
    participant A as Cloud agent
    participant GW as Gateway core
    participant ID as ApproverIdentity
    participant UI as Owner approval UI
    participant D as fintetherd
    participant O as Device owner

    A->>GW: call_device_tool (agent access token)
    GW->>GW: Principal + live grant + scope (per request)
    alt no grant or wrong owner
        GW-->>A: denied
    else granted
        GW->>D: signed tool call
        D->>D: allowlist, intent, roots, policy/governance
        alt no approval needed or policy deny
            D-->>GW: result or deny
            GW-->>A: result
        else approval required (caps permitting)
            D->>D: pause (no side effects), record policy_version
            D->>GW: needs_approval (id, digest, nonce, expiry, summary, target)
            GW->>GW: durable pending store (+client_id, grant_id)
            GW-->>A: needs_approval + approval_url
            A-->>O: show approval_url only (no owner creds)
            O->>UI: open link, sign in / step-up (fresh auth)
            UI->>GW: GET approval detail; POST decision (CSRF-protected)
            GW->>ID: verify (session auth_time or assertion)
            ID-->>GW: issuer, subject, auth_time
            GW->>GW: owner match; digest; expiry; single-use; grant still live
            GW->>D: approval_decision (bound fields)
            D->>D: enforce digest, nonce, expiry, replay, policy drift
            alt checks fail or deny or expired or stale
                D-->>GW: approval_denied / timed_out / approval_stale
                GW-->>A: denied (via get_task)
            else approve and checks pass
                D->>D: execute still under policy
                D-->>GW: tool result
                GW-->>A: tool result (via get_task)
            end
        end
    end
```

---

## 6. Device enforcement, full-access, and policy

The gateway checks ownership and grants. **The daemon always enforces** allowlist, intent, `read_root` / `sandbox_root`, the selected execution backend, local policy, and governance. A valid or forged approval cannot invent tools, widen roots, add a shell, or escape the sandbox. First-party default grants do not change this.

### 6.1 Precedence (v1)

1. **Governance source installed and fresh:** it is authoritative. Local `policy.json`, `tools.toml`, owner approval, first-party default grants, and `--full-access` may only **narrow** what it allows, never widen it. Owner approval cannot grant a call governance forbids. If governance says `require_approval`, full-access does not skip the approval (§6.4).
2. **Governance configured but missing, stale, or unverifiable:** **fail-closed for every tool call, reads included** (clarified in rev 2). There is **no silent fallback** to a looser local policy.
3. **Governance not configured:** local policy plus owner approval (and optional full-access) apply.

### 6.2 Full-access [R12]

`--full-access` / `FINTETHER_FULL_ACCESS=1` (restated as v1 policy) changes local tiers whose rule is **`prompt` into `allow`**, for tools the device already exposes, when governance is not configured. **A local `deny` tier, or the `default: deny` fallback, stays deny.**

It still requires a live owner-matched grant and the daemon allowlist and roots. It does not widen roots, add a shell, skip replay/binding checks when an approval record is used, or override governance. It is not enabled by the FinDesk same-device default, and it is not a substitute for authentication.

**This is a behaviour change from PR #20 as merged.** There, full-access replaces the whole approval host with an unconditional approver, which also overrides `deny` tiers. v1 must change that and add a test (§9, F-3).

### 6.3 Local default (no governance)

Ships in v1: local policy from `policy.json` + `tools.toml`, plus full-access as in §6.2. The default policy remains `read=allow`, `write` / `destructive` / `human=prompt`, `default=deny`. Destructive always requires approval unless full-access is on *and* governance does not forbid it. Reads still do not prompt.

Implementation note: today the decision (allow / deny / prompt) and the prompt channel (TTY) are fused inside `ApprovalUi::request`. v1 splits them into a policy decision followed, when the decision is `prompt`, by a remote-approval pause (§5.3) or the dev-only TTY.

### 6.4 `GovernanceSource` contract (v1) [R18]

Renamed from rev 1's `PolicySource`. `fintether_agent::hosts::PolicySource` already exists with a different meaning (`policy_version`, `allowed_tools`), and reusing the name would confuse implementers and reviewers.

```text
GovernanceSource {
  source_id, version (monotonic u64), issued_at, expires_at, digest, signer_id
  is_fresh(now) -> bool
  decide(request: {
    tool, intent, args_digest, target, principal, device_id, client_id, grant_id
  }) -> allow | require_approval | deny
}
```

v1 **ships no `GovernanceSource` implementation.** Local policy stays as in §6.3 and is not a governance source.

**FinShield governance and other governance plugins are not shipped in v1** and must not be marketed as present. The contract above is the attachment point. A later plugin must supply:

- **Provenance:** `issued_at`, `expires_at`, `digest`, and a signature from a configured governance signer.
- **Freshness:** `expires_at` is required, maximum lifetime **24 hours**, refreshed before expiry.
- **Anti-rollback:** the device persists the highest accepted `version` and refuses a lower one, even if it is unexpired, because a gateway that relays governance updates could otherwise replay an older, looser bundle.

`is_fresh` is false if the bundle is expired, its signature is invalid, its digest mismatches, or it is rolled back. A non-fresh source makes the daemon fail closed per §6.1.2.

Freshness uses the device wall clock. Device clock manipulation by the device owner is out of scope, because the device owner is in the device TCB.

The decision is tri-state because governance must be able to say "allowed only with owner approval". It receives the canonical `target`, because path-level and argv-level governance is the common case.

If the operator sets a governance source identifier that is not loaded (`FINTETHER_GOVERNANCE_SOURCE` other than `none` or unset), the daemon **fails closed at startup**. Do not run as if ungoverned.

### 6.5 FinShield / `finsafe` execution vs governance [R17]

`FINTETHER_EXECUTION_BACKEND=finsafe` remains an **execution** backend. It wraps already-allowed tools with the external `finsafe` CLI and fails closed if selected and unavailable. It is **not** a governance source and does not satisfy §6.1.1.

**Naming rule.** Shipped docs (README, `docs/finsafe-backend.md`, the architecture diagram) already call that backend the "FinShield execution guard". Therefore:

- "FinShield" without qualification continues to mean the execution guard.
- Any future governance plugin is always called **"FinShield governance"** (or another distinct name). It is never described as present until shipped.
- `docs/developer-guide.md` currently lists "FinShield — Optional `PolicySource` when embedding `fintether-agent`". That line must be corrected before any v1 docs ship (acceptance criterion AC-11).

---

## 7. Integration boundaries

One protocol; configuration and tenancy change, not the rules in §§1–6.

| Deployment | What changes | What does not |
|------------|--------------|---------------|
| **Standard edition (self-host)** | Personal gateway with built-in owner auth + owner UI + SQLite; optional external IdP. `tenant_id` default. Static MCP tokens allowed as constrained dev/self-host escape hatch. Operator admin is TCB — never agent/MCP. See §13.2. | Same wire protocol, same daemon floor §13.1; trusted-gateway residual §0). |
| **FinHub (example integrator)** | FinHub IdP is one generic OIDC issuer config. FinHub may host an owner approval UI and, if pre-registered, a first-party owner app or MCP connector. | No compile-time or protocol special case; no lock-in. |
| **FinDesk (example integrator)** | Embeds `fintether-agent` (library) and/or a local daemon with the **same** allowlist, roots, governance, binding, expiry, replay, and drift checks. Uses §4 bootstrap + §4.3.1 broker for the same-device default. | Same enrollment records, grants, and wire protocol. External agents still use §3. |

**Owner UI requirement.** A distinct owner-authenticated surface: gateway-hosted pages, or integrator chrome that calls the public owner APIs. It may live in the same *product* as a cloud agent if authentication, transaction display, and submission are isolated from agent-controlled content and tools. The transaction display covers tool, intent, device, client, `summary`, `target`, digest prefix, and expiry. A login assertion obtained in the agent's context is not consent.

**Owner UI web-security requirements [R3]** (gateway-hosted pages and any integrator web chrome):

- **Cookies.** Session cookies are `Secure`, `HttpOnly`, `SameSite=Lax` or stricter, host-only (`__Host-` prefix).
- **CSRF.** Every state-changing owner request authenticated by cookie (decision, mint, grant create/revoke, unpair/revoke, consent submit) requires a per-session anti-CSRF token **and** an `Origin` header equal to the gateway origin. The `request_id` and `args_digest` are known to the agent, so they are not secrets and give no CSRF protection.
- **Framing.** `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY` on consent, approval, mint, and device pages (clickjacking).
- **Form navigation.** Owner pages use `form-action 'self'`. The OAuth consent document and the 303 after approve or deny also list the single redirect URI already validated for that pending request. Chromium enforces `form-action` on the redirect that follows the form POST; `*` is not used, and the authorization code is not placed in the policy.
- **Explicit gesture.** Decisions require an explicit click on a non-default button. Approve is never the autofocused default, and neither GET nor page load triggers a decision. The same applies to deep links into integrator chrome.
- **Rendering.** `summary`, `target`, and argument previews are rendered as text, never as HTML or Markdown, so agent-influenced strings cannot spoof UI.

---

## 8. User-facing walkthroughs (proposed, not shipped)

Credentials in parentheses are never shown to the model and never pasted into chat.

### A. Standalone daemon + external MCP client

1. After first-run provisioning (§1.3, §8E), open the gateway account page and sign in with your local owner password; optionally a configured external IdP handles sign-in instead (owner session).
2. You choose the add-device action. The page shows a one-time code and a 15-minute expiry (`POST /v1/enroll/mint`).
3. On the machine (or over SSH) you run the proposed interactive `fintetherd pair`. You enter the gateway address, then the code at the hidden prompt. The daemon shows whose account it will pair to; you check that it is yours and confirm. The daemon stores its credential and pins with mode `0600` and connects (`POST /v1/enroll`, `POST /v1/enroll/confirm`, then WSS). The browser page shows "Paired".
4. In an OAuth-capable MCP client's connector settings, you add `https://<gateway>/mcp`. The client discovers metadata and opens a browser, and you sign in as the same account (same issuer and `sub`). You check the client identity, select this device and the tools you want, and confirm. The client stores its own tokens off-chat.
5. "List files in my permitted read folder" runs without a further prompt if `fs_read` / `fs_list` were granted.
6. "Save this note in my sandbox" returns needs-approval. You open the isolated owner approval page and check the device-generated summary and target path. You re-sign-in if your login is older than 15 minutes, and approve or deny within 10 minutes. The client polls `get_task` for the result.
7. You can revoke that client in the gateway account without unpairing the device.

### B. Everything in FinDesk on this device (default grant)

1. You open FinDesk on this machine and sign in through the same issuer (an owner API token to FinDesk, not to the model).
2. FinDesk proves the local device key and calls `POST /v1/integrations/bootstrap`. The gateway binds this device to you if needed and creates or reuses a **`current_device_default` grant for this `device_id` only** (not any other machine) for the in-app MCP client, under safe defaults. You see a connected/granted state and a disable control. A one-time onboarding notice explains the default.
3. FinDesk's local credential broker completes authorization code + PKCE for the in-app MCP client (§4.3.1), using the bootstrap `grant_id` so you are **not** asked again to pick devices on the full consent page. Access and refresh tokens are stored off-chat; the cloud runtime receives only MCP-scoped credentials through the broker, never through the model.
4. You chat with the in-app agent. Reads of the permitted folder can run. Writes still pause for approval in FinDesk's trusted chrome, not in the transcript. The agent cannot approve itself.
5. Another machine, another app, or an external agent is not included. A sentence in the chat cannot claim this device.
6. If you disable the default **on this machine**, it stays disabled across restarts and re-logins until you re-enable it in FinDesk's settings; another machine you own keeps its own default unless you disable it there too.

### C. From FinDesk, add an external agent

You stay signed in, and the current device may already be granted to the *in-app* agent. Adding a third-party MCP client still uses walkthrough A steps 4–7 (full consent, pick devices and tools). Bootstrap cannot name that third-party `client_id`.

### D. Account switch on a shared computer

You (owner A) are enrolled. Owner B signs into FinDesk on the same OS account, or on another OS user, with a different Principal. B cannot use A's token file or grant. B's bootstrap fails while this device key is still bound to A, and FinDesk tells B the device is linked to another account. A must **unpair** first (not revoke, which would force a key rotation). A login with the same email at a different issuer does not count as A.

---

### E. Minimal personal self-host quickstart (proposed; acceptance journey, not current commands) [R34]

**Adoption path:** (1) convenient self-hosted bridge for individuals/developers; (2) optionally add FinShield personal device protection.

**Smallest supported deployment recipe:** one gateway process/package containing the owner UI, local-owner authentication and MCP OAuth endpoints, plus one local SQLite database/data directory; one `fintetherd` per device. Distribution/quickstart must supply this recipe, with prebuilt packages where available. No separate IdP, FinShield, FinHub, or other external infrastructure is an installation prerequisite. Do not require the user to build a test harness. Normal public hosting prerequisites remain honest: an internet-reachable HTTPS gateway URL, a valid certificate (document the supported HTTPS/reverse-proxy recipe), and outbound WSS connectivity from the device; no inbound device port is required. Local loopback-only demos are not presented as publicly reachable cloud-agent service.

1. Deploy the gateway package with its persistent data directory; the guided first run creates the local owner securely over loopback/SSH-forward (§1.3), then enables the configured HTTPS service. No secret is printed or copied into chat. Save signing key and SQLite state locally with restricted access; backup guidance is concise, not a platform deployment course.
2. Sign in to the bundled owner UI, choose Add device, and use the proposed hidden-input `fintetherd pair` on the device. Check the owner identity and confirm. Safe roots are the empty dedicated defaults unless the user explicitly chooses folders; full-access starts off. The UI shows connected/granted status and revoke controls.
3. In a **named compatible OAuth-capable client**, add the gateway MCP URL and authorize the device/tools through the browser. The client handles discovery, code exchange, secure token storage and refresh. The user copies the MCP URL and pairing code only into their respective trusted settings/prompts, **never tokens into model chat**. Unsupported DCR-only/device-code-only/token-only clients are clearly labelled, not implied to work.
4. From that client, complete a permitted read and a sandbox write approved in the isolated owner page; verify denied and expired writes do not execute. Revoke the client and verify subsequent access fails. Restart gateway/daemon and demonstrate persisted enrollment/grants plus safe pending-request recovery (§5.8), without reconfiguring identity/OAuth.
5. **Optional FinShield next step:** after the bridge works without it, the UI/quickstart offers the personal FinShield/`finsafe` execution guard with a plain-language benefit and explicit opt-in. No nag/activation gate or mandatory service/account. Once selected, missing/unavailable backend fails closed; disable is an explicit owner/local operator choice, never automatic fallback.

**US-AC-1:** a fresh personal installation completes steps 1–4 from one documented recipe with only the stated HTTPS/host prerequisites, no external IdP dependency, no hand-edited OAuth grants or refresh-token administration, and no installer-run §9 tests. Record actual steps and client/version; test client compatibility, not a promise of universal agents.

**US-AC-2:** the same journey succeeds with FinShield absent. Opt-in later shows backend readiness; selected-but-missing backend fails closed; no claim of existing managed-governance capability. Local policy/roots and separate owner approval always remain.

**US-AC-3:** local owner setup/login/recovery tests verify no public setup or identity injection, atomic first-owner creation, password hashing/throttling, session freshness/CSRF and reset revocation. OAuth/owner/device tokens remain role-separated. Switching to an external IdP never silently adopts old device ownership.

## 9. Verification mechanism and acceptance criteria (v1)

These are **maintainer implementation/release responsibilities**, not individual installation steps; none are evidence of passing today. Rev 1's 28 tests are retained (mapped in §9.4) and extended. Include US-AC-1…3 (§8E) as Standard usability/security gates.

### 9.1 Test infrastructure to build

Historical baseline: the repo contains real-binary integration tests and a Linux/macOS/Windows Actions matrix (`fintether-integration`, `scripts/test-ci-local.sh`, `.github/workflows/ci.yml`). This is not authorization to execute those hosted workflows. v1 adds the following components, all in `fintether-testkit` unless noted.

| Component | Purpose |
|-----------|---------|
| **`mock_oidc` IdP** (binary + library) | OIDC discovery, JWKS (with key rotation), authorize endpoint with scripted login, token endpoint. Multiple issuers per process. Configurable `sub`, `email`, `auth_time` offset, `aud`, `prompt=login` / `max_age` handling, and deliberately bad tokens: wrong `aud`, expired, bad signature, `alg=none`. |
| **`OwnerDriver`** | Scripted owner client. Covers §1.3 built-in setup/login/recovery and also signs in via `mock_oidc` (auth code + PKCE), keeps a cookie jar, fetches CSRF tokens, and calls mint, grants, approval detail, decision, unpair, and revoke. Also a mode that uses an integrator owner-app bearer token + `assertion`. |
| **`McpOAuthClient`** | Reference MCP client. Does discovery (401 → Protected Resource Metadata → AS metadata), serves its CIMD document on a loopback HTTPS server with a test CA (reuse `tls_pki.rs` helpers), runs PKCE and a loopback redirect listener on an ephemeral port, and handles refresh rotation. It calls `list_devices`, `call_device_tool`, `get_task`, and `cancel_task`. |
| **`HostileGateway`** | A minimal device-protocol peer built from `fintether-protocol` types. It holds the gateway signing key (as a compromised or buggy gateway would) and drives a **real `fintetherd` binary**: hello/challenge/welcome, then arbitrary signed frames such as forged, mutated, replayed, reordered, or duplicated `tools/call` and `approval_decision`. It tests §5.7 device enforcement independently of gateway logic. |
| **`ftest_counter`** (new testkit binary) | A declared command tool that appends one line per execution to a counter file. It gives an exactly-once / zero-execution oracle independent of audit. |
| **PTY driver** | Drives `fintetherd pair` through a pseudo-terminal (`expectrl` or `portable-pty`; ConPTY on Windows): hidden input, owner confirmation, decline, and the non-TTY refusal. |
| **Browser suite** (new CI job, Linux) | Headless Chromium via Playwright or a Rust CDP/WebDriver client. Covers consent, approval, mint, and device pages: rendering of `summary`/`target`, CSRF, framing headers, re-auth after 15 minutes, and deep link without auto-submit. |
| **Fault proxy** | A TCP proxy in testkit that can delay, drop, duplicate, or sever the device ↔ gateway WSS stream at chosen frames. |
| **`test-hooks` cargo feature** (fintetherd, fintether-server) | Enables shortened TTLs (approval, code, pending-confirm, `auth_time`), a fake-clock offset, CIMD loopback allowance for an **explicit host list only**, and a test trust anchor. **Compile-time only**: release builds cannot enable it, and CI asserts that release artifacts were built without it (for example the `--version` output lists features). Environment variables alone must not shorten or extend security TTLs. |
| **`Clock` abstraction** (fintether-agent, fintether-server) | Approval, nonce, and pairing TTL logic reads time through an injectable clock. Today the code calls `now_ms()` directly. This is what makes L1 model tests deterministic. |

### 9.2 Test layers

| Layer | Scope | Runs |
|-------|-------|------|
| **L0 unit / property** | JCS digest against RFC 8785 vectors and I-JSON rejection; pairing-code normalization; the redirect-URI validation table (including loopback-port rule); the token-audience × endpoint matrix; key-proof canonical bytes and domain separation; the full-access tier mapping; governance tri-state precedence. | Local macOS + Linux per implementation change; other target evidence tracked separately |
| **L1 in-process model** | Gateway + `fintether-agent` with a remote-approval host and a fake clock. A **model-based state-machine test** (for example `proptest-state-machine`) runs random sequences of {call, approve, deny, advance clock, disconnect, reconnect, restart daemon, restart gateway, revoke grant, unpair, duplicate delivery, replay decision, policy reload}. It checks them against a reference model of §5.8. | Local macOS + Linux per implementation change; other target evidence tracked separately |
| **L2 process E2E** | Real `fintether-gateway` + `fintetherd` + `mock_oidc` + `OwnerDriver` + `McpOAuthClient` / `HostileGateway`, extending today's `process_e2e` / `full_access_e2e` / `security_regression_e2e` patterns. | Local macOS + Linux per implementation change; other target evidence tracked separately (`--test-threads=1` as today) |
| **L3 browser** | Owner UI pages (§9.1 browser suite). | Local Linux per implementation change |
| **L4 interop smoke** | One or two real third-party MCP clients against a staging gateway, using CIMD onboarding plus one approval round-trip. Results are recorded in an interop matrix. | Nightly / pre-release, **non-gating** |
| **L5 chaos / soak** | Fault-proxy scenarios, SIGKILL of daemon or gateway at random points, and a 1-hour soak with mixed traffic. | Nightly, gating for release |

### 9.3 Oracles

Every gate test asserts on **at least two independent oracles**:

1. **Side effect:** filesystem state in `sandbox_root` (file present/absent and contents) and the `ftest_counter` count.
2. **API result:** HTTP status / MCP `error_code` / `get_task` state.
3. **Audit:** the expected device and gateway audit events exist with matching `request_id` / `call_id` / `args_digest`, and `fintether-cli audit-verify` passes on both logs at the end of each L2 suite.
4. **Secret hygiene:** after each L2/L3 suite, scan every log, audit file, stdout/stderr capture, and (on Linux) `/proc/<pid>/cmdline` and `/proc/<pid>/environ` snapshot of the daemon and gateway. The scan looks for every pairing code, device token, access/refresh token, ID token, and key proof the run generated. Expected: zero matches.

A "no execution" assertion means: counter unchanged, **and** sandbox unchanged, **and** no device `tool_call` audit record for that `call_id`.

### 9.4 Test catalogue

IDs are stable for traceability. "Rev 1 #" maps to the rev 1 list. Layer: L0–L3 as in §9.2. **All tests are release-gating** unless marked *(nightly)*.

**Pairing and enrollment (P)**

| ID | Rev 1 # | Layer | Test | Expected |
|----|---------|-------|------|----------|
| P-1 | 1 | L2 | Mint → `pair` via PTY → confirm → agent `fs_read` under `read_root` | Success, no approval prompt; Welcome owner equals pinned owner |
| P-2 | 23 | L2 | Redeem a reused code, an expired code, or a body carrying `user_id` | `400`; extra `user_id` ignored or rejected; no binding |
| P-3 | 23 | L2 | Failed redeems above the per-IP limit | `429`; global-budget alert event emitted |
| P-4 | 28 | L2 | `pair` with stdin not a TTY; `--code` / `FINTETHER_PAIRING_CODE` present | Fails closed, non-zero; code never read from argv/env |
| P-5 | new | L2 | `pair` shows `owner_display`; user answers `n` | `/v1/enroll/cancel` called; no active device; owner UI shows nothing paired |
| P-6 | new | L2 | Phase 1 succeeds but confirm arrives after 2 minutes (test-hooks clock) | Pending discarded; confirm `410`; code not reusable |
| P-7 | new | L0/L2 | `/v1/enroll` without proof, with a proof for a different key, a proof whose `gateway_origin` is another host, or a stale `iat` | Rejected; no squatting of that public key |
| P-8 | 8 | L2 | Restart the daemon after pairing, with the token expired (test-hooks TTL) | Reconnects via hello + key proof; no new code |
| P-9 | new | L2 | `HostileGateway` sends a Welcome naming a different owner than the pin | Daemon refuses the session; `owner_mismatch` audited |
| P-10 | new | L2 | Pair with a denylisted (revoked) key | `403`; `pair` offers rotation; after confirm, the new key pairs and the old key file is moved aside |

**OAuth / external MCP (O)**

| ID | Rev 1 # | Layer | Test | Expected |
|----|---------|-------|------|----------|
| O-1 | 10 | L2 | Unauthenticated `/mcp` | `401` + `resource_metadata`; PRM at both well-known paths; AS metadata fields per §3.1, with no `device_code` and no `registration_endpoint` |
| O-2 | 10 | L2 | `McpOAuthClient` full flow with a CIMD `client_id` and loopback redirect on an **ephemeral port** | Token `aud` = `/mcp`; `iss` present on the redirect; tool call works |
| O-3 | 10 | L2 | Present a wrong-audience token, an owner `/v1` token, or an ID token at `/mcp` | `401` each |
| O-4 | 27 | L0/L2 | Authorization request without PKCE S256; `redirect_uri` with a different path or host; `localhost` not registered | Rejected |
| O-5 | new | L2 | CIMD URL resolving to a private IP, to `169.254.169.254`, or redirecting cross-host; a document over 64 KiB; `client_id` not matching the URL | Rejected; audited |
| O-6 | new | L3 | Consent page for a CIMD client claiming `client_name: "FinDesk"` | Shows the host and "unverified"; no first-party badge; `*` scope not offered |
| O-7 | new | L2 | Use a refresh token, then replay the old one | Second use revokes the token family; subsequent access fails |
| O-8 | 16 | L2 | Revoke the grant, then call with a still-unexpired access token | Denied on the next request (live check) |
| O-9 | 7 | L2 | Grant covers device X only; client lists and calls device Y of the same owner | Y absent from `list_devices`; call denied |
| O-10 | 11 | L2 | Owner B's client calls A's device, including B with the same email at another issuer, and B with the same issuer but a different `sub` | Denied |
| O-11 | 12 | L2 | Agent token (OAuth or static) against every `/v1` owner endpoint (`decision`, `mint`, `enroll/direct`, `grants`, `bootstrap`, `devices/*`, `approvals/*`) | `401`/`403` each, even with a matching Principal |

**Bootstrap / first-party (B)**

| ID | Rev 1 # | Layer | Test | Expected |
|----|---------|-------|------|----------|
| B-1 | 9 | L2 | Valid owner-app token + nonce + proof; broker completes §4.3.1 | Device enrolled; `current_device_default` grant for this `device_id` and in-app `client_id` only; in-app `fs_read` succeeds with MCP bearer, not owner token |
| B-2 | 24 | L2/L3 | Bootstrap via GET; cookie-only POST; missing bearer | No enroll, no grant |
| B-3 | 25 | L2 | Bootstrap naming a third-party `client_id`, adding a second device, or using a key bound to another Principal | Rejected; the other Principal not disclosed |
| B-4 | new | L2 | Proof obtained under owner A's nonce, submitted with owner B's token | Rejected (binding mismatch) |
| B-5 | new | L2 | Owner disables this machine's default grant; FinDesk relaunches and re-bootstraps on the same machine | `409 default_grant_disabled`; no grant recreated for that `(Principal, mcp_client_id, device_id)` key |
| B-6 | new | L2 | Owner narrows the default grant to `fs_read`; bootstrap re-requests all five tools | Grant stays `fs_read` only |
| B-7 | new | L2 | Separate-daemon signing IPC: a different OS user, or a request for a non-bootstrap payload | Refused; `keyproof_signed` audited only for valid requests |
| B-8 | 26 | L2 | Chat text or tool arguments asserting a device or origin | No grant, no binding change |
| B-9 | new | L2 | Same owner and in-app `client_id` on machine A and machine B; bootstrap each | Two distinct `grant_id`s; each grant's `device_ids` is a singleton; A's MCP token cannot satisfy live check for B's `device_id` and vice versa |
| B-10 | new | L2 | Disable default on A (tombstone A); B still bootstrapped and broker-issued | A: `409 default_grant_disabled` on bootstrap; B: tool calls still succeed; A's tombstone does not appear on B's key |
| B-11 | new | L2 | After bootstrap, broker completes §4.3.1; then present owner `/v1` token, device session token, and bootstrap body fields at `/mcp` | Each rejected; only broker-stored MCP bearer succeeds |
| B-12 | new | L2 | Broker attempts token exchange with `grant_id` from A's bootstrap while running on B | Rejected; no MCP tokens issued for wrong `device_id` binding |

**Approval protocol (A)**

| ID | Rev 1 # | Layer | Test | Expected |
|----|---------|-------|------|----------|
| A-1 | 2 | L2 | `fs_write` → `needs_approval` (returned to agent without waiting) → owner approves with a fresh login | Executes once; contents match; `get_task` shows `approved` → `succeeded` |
| A-2 | 3 | L2 | Same, owner denies | No execution; `approval_denied` |
| A-3 | 4 | L2 | Let the request pass `expires_at` (test-hooks clock); then attempt a decision | `timed_out`; decision `410`; no execution |
| A-4 | 13 | L2 | Decision with mismatched `args_digest` or wrong `request_id` | `409`/`404`; no execution |
| A-5 | 14, 15 | L2 | `HostileGateway`: replay a decision, reuse a nonce, send an unbound continue (each required field dropped in turn), or a decision for another device | Device rejects each; no execution; audited |
| A-6 | 19 | L2/L3 | Decision with `auth_time` 16 minutes old (gateway session and integrator assertion variants) | `401` re-auth; after step-up, succeeds |
| A-7 | new | L2 | Integrator `assertion` with wrong `aud`/`azp`, a different `sub` than the bearer, or no `auth_time` | `401`/`403` |
| A-8 | new | L1/L2 | Re-deliver the same `tools/call` while paused | Same `request_id`/`nonce`; one paused entry; one execution after approve |
| A-9 | new | L2 | Pause, change `tools.toml` so the declared tool's resolved argv changes, then approve | `approval_stale`; no execution |
| A-10 | new | L2 | Pause, change `policy.json` so `write` → `deny`, then approve | `approval_stale`; no execution |
| A-11 | new | L2 | Pause, reload `policy.json` with an unrelated change, then approve | Executes (no false stale) |
| A-12 | new | L2 | 17th concurrent paused call on one device; 6th pending approval on one grant | `approval_limit`; no pause; existing pending unaffected |
| A-13 | new | L2 | Client 2 of the same owner polls client 1's `call_id` via `get_task` | `not_found` |
| A-14 | new | L2 | Approve after the grant was revoked or the device unpaired while pending | Gateway `410`; no decision frame sent; no execution |
| A-15 | new | L2 | Long-running declared tool and `delegate_task` requiring approval | `pending_approval` → `accepted` → terminal via `get_task`; `AwaitingApproval` progress emitted |
| A-16 | new | L2 | Owner approval detail contents for `fs_write` and a declared command | Device-generated `summary` and `target` shown verbatim; `target` equals the executed path/argv |
| A-17 | new | L1 | Model-based state-machine run: ≥ 10 000 random sequences | All §9.5 AC-2/AC-3 invariants hold; zero model divergences |

**Revocation and lifecycle (R)**

| ID | Rev 1 # | Layer | Test | Expected |
|----|---------|-------|------|----------|
| R-1 | 16 | L2 | Revoke the grant with one paused and one executing call (`ftest_sleep`) | Paused → `cancelled`, no execution; executing → best-effort cancel, result not returned to agent |
| R-2 | 17 | L2 | Revoke the device | Session closed with `WS_CLOSE_DEVICE_REVOKED`; reconnect refused; key re-enroll `403` |
| R-3 | new | L2 | Unpair the device, then pair the **same key** to owner B (with confirmation) | Close code `WS_CLOSE_DEVICE_UNPAIRED`; daemon clears pins; re-pair succeeds; A's grants absent |
| R-4 | new | L2 | Walkthrough D: B bootstraps while bound to A; A unpairs; B retries | First `409`/fail with no A disclosure; then success |
| R-5 | 6 | L2 | Disconnect while paused; owner approves while offline; reconnect | Decision resent; executes exactly once |
| R-6 | 20 | L2 | SIGKILL the daemon while paused; restart; replay the old decision | Request `cancelled` on reconnect (via `paused_request_ids`); replay rejected; a new request works; enrollment survives |
| R-7 | new | L2 | SIGKILL the gateway with 5 pending; restart | All 5 still decidable before TTL; expired ones reported `expired` |

**Full-access, policy, governance (F)**

| ID | Rev 1 # | Layer | Test | Expected |
|----|---------|-------|------|----------|
| F-1 | 5 | L2 | Full-access, no governance, `fs_write` under the sandbox | Success without a prompt |
| F-2 | 18 | L2 | Full-access with an undeclared command or a write outside `sandbox_root` | Rejected |
| F-3 | new | L2 | Full-access with `policy.json` `write: deny` | **Denied** (behaviour change from PR #20) |
| F-4 | 21 | L2 | `FINTETHER_GOVERNANCE_SOURCE` set to a source that is not loaded | Daemon fails at startup |
| F-5 | 22 | L1/L2 | Mock governance fresh, forbidding `fs_write`, with full-access on and with a default grant | Denied |
| F-6 | 22 | L1/L2 | Mock governance stale, unsigned, or digest-mismatched | **All** calls fail closed, reads included |
| F-7 | new | L1 | Mock governance returns `require_approval` with full-access on | Approval still required |
| F-8 | new | L1 | Mock governance replays an older `version` that is still unexpired | Rejected (anti-rollback); fail closed |

**Owner UI web security (U)**

| ID | Layer | Test | Expected |
|----|-------|------|----------|
| U-1 | L3 | Cross-origin form POST of a decision, using the victim's session cookie, with known `request_id` + `args_digest` | `403`; no decision |
| U-2 | L3 | Approval, consent, mint, and device pages in an `<iframe>` | Blocked (CSP `frame-ancestors 'none'`, XFO `DENY`) |
| U-3 | L3 | Open an `approval_url` or deep link | No decision without an explicit click; Approve not autofocused |
| U-4 | L3 | `summary` containing HTML, Markdown, or bidi/control characters | Rendered inert as text; control characters stripped |
| U-5 | L3 | Cookie attributes | `__Host-`, `Secure`, `HttpOnly`, `SameSite` ≥ Lax |

**Audit and secret hygiene (S)**

| ID | Layer | Test | Expected |
|----|-------|------|----------|
| S-1 | L2 | Every L2 suite | `audit-verify` passes on gateway and device logs |
| S-2 | L2 | Event coverage | §10 minimum events present with `request_id`, `client_id`, `grant_id`, and `args_digest` correlation |
| S-3 | L2/L3 | Secret scan (§9.3 oracle 4) | Zero matches |

### 9.5 Acceptance criteria (release gates for v1)

| ID | Criterion | Measure |
|----|-----------|---------|
| **AC-1** | Functional completeness | Every catalogue test not marked *(nightly)* passes in the authorized local harness: L0–L2 on native macOS and Linux; L3 on Linux. Native Windows remains an explicit unverified target until an authorized local environment exists, and Windows release/support readiness cannot be claimed from this matrix. No test is skipped or ignored on a gating OS without a recorded, reviewed waiver. |
| **AC-2** | No execution without a valid decision | Mutation fuzz via `HostileGateway`: for each field of `approval_decision` (`request_id`, `device_id`, `call_id`, `tool`, `intent`, `args_digest`, `nonce`, `decision`, `expires_at`), apply drop / alter / swap-from-another-pending / replay. **≥ 10 000 frames → 0 executions**, each rejection audited. The L1 model run (A-17) also reports 0 executions without a matching valid approve. |
| **AC-3** | Exactly-once execution | 200 iterations each of R-5, A-8, and duplicate-frame delivery through the fault proxy: approved → counter delta exactly 1; all others → 0. |
| **AC-4** | Expiry is absolute | 0 executions where the device clock at execution time is greater than `expires_at` (across A-3, A-17, and fault-proxy delayed delivery). |
| **AC-5** | Isolation | O-9, O-10, O-11, A-13, B-3/B-4, B-9, B-10, and B-11 pass, with zero cross-owner or cross-grant data in any response body (asserted by scanning responses for the other party's `device_id`, `call_id`, and file contents). Per-device default grants must not be shared across machines (B-9/B-10). |
| **AC-6** | Latency (CI loopback) | `needs_approval` returned to the agent p95 ≤ 1 s after the call. Decision → result visible via `get_task` p95 ≤ 2 s with the device online. Measured over ≥ 100 runs; recorded in the CI summary. |
| **AC-7** | Durability and recovery | R-6 and R-7 pass 50/50 iterations. After a daemon SIGKILL, every affected pending request reaches `cancelled` within one reconnect; after a gateway SIGKILL, 100 % of unexpired pending requests remain decidable. |
| **AC-8** | Secret hygiene | S-3: zero occurrences across all L2/L3 runs and the L5 soak. |
| **AC-9** | Audit integrity | S-1 and S-2 pass on every gating run; no unexplained gaps in hash chains. |
| **AC-10** | Web security | U-1…U-5 pass. An automated passive scan (for example OWASP ZAP baseline) of the owner UI reports no High findings. |
| **AC-11** | Claims and docs | No shipped doc says FinShield governance exists. `docs/developer-guide.md` line "FinShield — Optional `PolicySource`" is corrected. User docs describe `fintetherd pair`, OAuth onboarding, and remote approval only as implemented. `docs/http-api.md` documents every new endpoint and error code (`approval_stale`, `approval_limit`, `default_grant_disabled`, `WS_CLOSE_DEVICE_UNPAIRED`). |
| **AC-12** | Traceability | A matrix maps every MUST/"must"/"rejected"/"fails closed" statement in §§1–8 and §10 to ≥ 1 test ID. Reviewed at release sign-off, with no unmapped normative statement. |
| **AC-13** | Release hygiene | Release artifacts are built without `test-hooks` (CI check). Protocol schemas regenerate (`export-schemas`) and include the new messages. A v1 device ignores the reserved hardened fields without error. |
| **AC-14** | Interop (reported, non-gating) | Nightly L4 matrix records ≥ 1 real third-party MCP client completing CIMD onboarding + one approval round-trip, or documents why none could. The `McpOAuthClient` reference harness passing O-1…O-11 is the gating proxy. |
| **AC-15** | Chaos/soak | The L5 1-hour soak with random SIGKILLs and fault-proxy drops shows 0 AC-2/AC-3/AC-4 violations and no unbounded memory growth on the daemon (paused-set and nonce-cache sizes return to baseline). |

### 9.6 Out of scope for v1 verification

Hardened-profile signer verification; E2E payload confidentiality; RFC 8628; RFC 7591; multi-owner devices; real FinShield governance (only test doubles of `GovernanceSource` are used, and they do not imply a shipped plugin).


---

## 10. Audit

Existing hash-chained JSONL on device and gateway, verifiable with `fintether-cli audit-verify`. Minimum events (rev 2 additions **[R26]** in italics):

- **Enrollment:** enrollment bind (`device_id`, key fingerprint, Principal, path = code redeem or direct/bootstrap); *pairing pending / confirmed / declined / expired*; *unpair* vs revoke (with key-denylist flag); *`owner_mismatch` on the device*; *`keyproof_signed` (separate-daemon IPC)*.
- **Grants and clients:** grant create/revoke (`client_id`, `device_ids`, scope, `grant_kind`); *per-`device_id` default-grant tombstone / re-enable / bootstrap refused (`default_grant_disabled`)*; *first-party MCP token issuance (`grant_id`, `mcp_client_id`, no secrets logged)*; CIMD fetch result (`client_id` URL, not the raw document if large); *refresh-token reuse detected*.
- **Approvals:** `needs_approval` issued (`request_id`, tool, intent, `args_digest`, `expires_at`, nonce id, *`policy_version`, `client_id`, `grant_id`*); `verify` result (`issuer`, `subject`, `auth_time` — not tokens or raw assertions); owner decision (approve/deny, digest match); timeout, replay, *stale*, *limit*, or unbound-continue reject.
- **Execution:** final tool decision; execution record as today, *with `args_digest`, `client_id`, `grant_id` on the gateway record and `request_id` on both*.

Do not log raw file contents, pairing codes, tokens, refresh tokens, assertions, or device-key proofs.

The `caller_user_id` the gateway sends to the device today is the device owner, so the device's cross-tenant comparison is vacuous. In v1 the device receives `grant_id` / `client_id` for audit correlation, and that field is **not** a security control **[R21]**.

---

## 11. v1 implementation boundary

**Implementation scope:** implement §§1–10 for the trusted-gateway profile, including:

- owner UI mint with new-device notification;
- two-phase `fintetherd pair` with owner confirmation and key rotation;
- key proofs bound to purpose, origin, and Principal;
- unpair vs revoke;
- per-route HTTP authentication;
- discovery metadata; CIMD + pre-registration with the loopback-port rule; refresh rotation with reuse detection; live grant checks;
- first-party bootstrap with per-`device_id` tombstoned defaults, no widening, and no cross-machine grant reuse;
- first-party in-app MCP credential broker (authorization code + PKCE after bootstrap, §4.3.1);
- local policy, with full-access mapping `prompt → allow` only (a change from PR #20);
- built-in personal owner auth (§1.3), optional generic OIDC `ApproverIdentity`, and scoped owner tokens;
- owner approval UI/API with the §7 web protections;
- device-enforced binding, expiry, replay, and policy drift;
- pause and pending caps;
- `get_task` approval states;
- audit;
- the `GovernanceSource` contract (test doubles only);
- the §9 maintainer infrastructure/catalogue and §8E usability gates, run locally.

**Out of v1 implementation scope:** FinShield governance **plugin binary** (contract only, §6.4); hardened device-verifiable grant **verifier enabled in production** (reserved fields + open verifier **placement** only); E2E payload confidentiality; RFC 8628 device-code grant; RFC 7591 Dynamic Client Registration; multi-owner / break-glass Principals on one device; a user-facing pasteable personal access token; auto-grant of all devices or of third-party clients.


**Deployment model:** Standard targets individuals/developers self-hosting (§13.2). FinTether bridges optional devices; it is not the cloud-agent hosting/runtime platform. Device-only operations report unavailable when no authorized device is connected; they never block unrelated agent work.

**Do not claim:**

- that v1 is FinShield-governed;
- that a trusted gateway cannot be abused if compromised;
- that same-owner delegation or the same-device default stops prompt injection. It does not; that is why approval is a separate owner action and why grants stay least-privilege;
- that pairing confirmation prevents all social engineering;
- that every MCP client will onboard;
- that this document describes how any named shipping assistant is implemented.

---

## 12. Design decisions (explicit, not "current code")

**Identity and owner credentials**

- Canonical identity is scoped `(tenant_id, issuer, subject)`: external OIDC `sub` or the immutable local-owner UUID (§1.3), never email. Built-in owner auth is the first-class Standard default; OIDC is optional advanced setup.
- `verify()` returns `{ issuer, subject, auth_time }`.
- Owner API tokens and MCP agent tokens have different audiences. Agents never call `/v1`. ID tokens are not grants and not MCP access tokens.
- Owner tokens are scoped (`owner.devices`, `owner.enroll`, `owner.grants`, `owner.approve`). Approve requires authentication ≤ 15 minutes old, derived from the gateway session or a fully validated integrator assertion.

**Pairing and device lifecycle**

- Manual pairing uses an 80-bit typable one-time code: 15-minute TTL, single-use, rate-limited, stored hashed.
- Redeem is two-phase with on-device owner confirmation. Every phase carries a key proof bound to purpose, gateway origin, and request. `POST /v1/enroll` does not take a client-supplied `user_id`.
- The daemon pins the gateway key and the owner Principal; an owner mismatch in Welcome is refused.
- Session refresh stays on the WSS hello; there is no new `/v1/devices/session`.
- Proposed `fintetherd pair` is interactive, with hidden input, TTY required, and explicit confirmation. There are no pairing secrets on argv, env, or chat. Storage is per-user `0600`. Restart reconnects without a new code. SSH uses the same prompt in the secure terminal. A denylisted key triggers an explicit rotation.
- Unpair (benign; key reusable) and revoke (compromise; key denylisted) are distinct. Transfer = unpair + pair.

**External onboarding (OAuth)**

- External MCP onboarding is authorization code + PKCE S256 only, with RFC 9728 / RFC 8414 discovery, RFC 8707 `resource`/`aud` = `https://<gateway>/mcp`, RFC 9207 `iss`, and CIMD + pre-registration. DCR and the device-code grant are out of v1.
- Redirect URIs are exact-match, except that the port is variable for loopback IP literals (RFC 8252 §7.3). CIMD fetches are SSRF- and rebinding-hardened. CIMD clients are shown as unverified and cannot get `*` scope.
- Access tokens are checked against live grant state on every request. Refresh tokens rotate with reuse detection.
- Grants are per `client_id`, not per conversation or logical agent; shared client credentials cannot be distinguished in v1.

**First-party bootstrap**

- First-party same-device default (FinDesk as example) bootstraps with an owner API POST plus a device-key proof bound to a Principal-scoped nonce and the in-app `client_id`. It creates or reuses a **`current_device_default` grant keyed by `(Principal, mcp_client_id, device_id)`** — one grant per machine, not one grant per client shared across machines **[R29]**. MCP tool calls require a separate broker-mediated authorization code + PKCE issuance bound to that grant (§4.3.1) **[R30]**; owner and device tokens are never MCP bearers.
- Bootstrap never widens a grant, never reuses another machine's default grant, and never recreates a default the owner disabled on **that** machine. External agents still use the full consent page.
- Chat cannot assert the originating device. Account switch does not inherit another Principal's binding. Logout does not silently unpair; unpair and revoke are explicit.

**Approval protocol**

- Owner UI (including same-device FinDesk chrome) is isolated from the calling agent and is CSRF-, clickjacking-, and injection-hardened. `approval_url` and deep links only navigate. Authentication is not consent. Approvals are never auto-submitted.
- Agent calls return `needs_approval` immediately; the agent polls `get_task` scoped to its grant; expiry is 10 minutes.
- The device generates the approval `summary` and `target`, and the owner UI shows them verbatim.
- The args digest is SHA-256 over RFC 8785 JCS, prefixed `sha256:`, and approval-requiring arguments must be I-JSON.
- The device enforces digest, nonce, expiry, replay, and policy drift (`approval_stale`) even in the standard profile; unbound continues are rejected. Re-delivery of a paused call is idempotent. Paused calls and pending approvals are capped.
- Device paused *approvals* are in memory, and the device reports them on reconnect. The gateway pending store is durable and separate from the in-memory call map. Enrollment on disk survives restart.

**Policy, governance, and residuals**

- Full-access maps `prompt → allow` only. It never overrides `deny`, auth, grants, roots, allowlist, or governance, and it is not implied by the same-device default.
- The governance contract is `GovernanceSource`: tri-state, request-aware, signed, ≤ 24 h, anti-rollback. No plugin ships. Configuring a missing source fails closed at startup, and stale governance denies all calls.
- `finsafe` is the FinShield *execution* guard, not governance. A future governance plugin is always named distinctly.
- The standard-profile residual includes forged approvals within device policy, visibility of brokered data, and social-engineered pairing.
- Hardened mode needs an independent signer and UI and must not silently downgrade; it is out of v1 scope.
- One protocol for self-host, hosted, and integrator deployments. FinHub and FinDesk are examples, not lock-in. Cloudflare is optional hosting.
- **Editions:** every deployment shares the same daemon security floor (§13.1).


---

## 13. Product editions (Standard scope in this repository)

### 13.1 Shared device security floor (all deployments)

The daemon and `fintether-agent` library **must** enforce in **every** deployment (no edition-only device checks for basics):

- Bound approval: `args_digest`, nonce, `expires_at`, replay, policy drift (`approval_stale`), caps (§5.7);
- Two-phase pairing with on-device owner confirmation; Principal / gateway application key pin; owner mismatch on `Welcome`;
- Owner UI CSRF + framing (§7); bootstrap non-widening; disabled default grant tombstones; full-access maps `prompt → allow` only (not `deny`);
- Local policy / sandbox / allowlist / roots; governance **fail-closed** when configured (§6);
- Issuer + immutable `subject` + `tenant_id` binding on enroll and grants; per-`client_id` grants (no per-chat isolation).

**Operator/admin tokens never go to the model.** Self-host may keep a break-glass omnipotent admin for the operator TCB; that role is **never** an MCP or agent credential.


### 13.2 Standard edition — scope, residuals, non-promises

**Scope:** an individual/developer bridges cloud agents to their own devices, usually self-hosting. Convenience is a requirement: built-in owner auth/UI, one gateway process and SQLite, guided pairing/client consent (§8E); no separate IdP or organization control plane. `tenant_id` defaults to `"default"`. Keep advanced integration settings out of the initial path. Security-test machinery is for maintainers, not onboarding.

**Standard residuals (advertise honestly):**

- Trusted-gateway: operator with gateway signing access can forge approvals within device policy (§0);
- No mandatory phishing-resistant step-up: local password + server-recorded freshness by default, optional IdP ACR/WebAuthn;
- No required durable owner notification channel — pending approvals **expire to deny** safely;
- No HA: gateway restart may strand in-device paused approvals; durable **gateway** pending store still required (§5.2) when implemented;
- Hash-chained JSONL audit is **not** tamper-proof against the signing operator;
- Single-operator does **not** mean all devices share an unauthenticated identity without immutable `subject` checks — each enrollment still binds a Principal.

**Standard must provide:**

- Crash-safe durable **approvals, grants, revocation, single-use** state — achievable with SQLite or careful file store + atomic rename, not only PostgreSQL;
- Atomic security transitions (consume nonce, single-use code, idempotent decision);
- Backup/restore discipline (operator responsibility);
- Manual §2.7 rotation and owner-mediated emergency trust reset / re-pair;
- Pairing/enroll **rate limits** (per-process minimum);
- §9 hostile-gateway / model / real-binary tests.


---

## Appendix A — Rev 2 review findings and dispositions

Severity reflects impact if rev 1 had been implemented as written. All findings are **accepted and folded into the sections cited**, unless the disposition says otherwise.

| ID | Sev. | Finding | Disposition |
|----|------|---------|-------------|
| R1 | High | **Reverse pairing / device capture.** Whoever mints a code owns the device that redeems it. A victim tricked (by a person, a README, or a cloud agent) into running `pair` with an attacker's code hands the attacker a device they can call **and self-approve on**. Rev 1 had no on-device indication of whose account was being joined. | Two-phase redeem with masked owner display and explicit TTY confirmation (§2.4, §2.5); new-device notification (§2.1); residual stated (§0). |
| R2 | High | **Key proofs not bound to Principal or origin.** Rev 1 proofs signed `{nonce, public_key, purpose}` with an *unauthenticated* challenge endpoint. A proof extracted from a device (for example through a local signing IPC or a malicious app) could be redeemed by any account; a look-alike gateway could relay it. | Canonical domain-separated proof with `gateway_origin`, purpose-specific binding, and a Principal-bound nonce for bootstrap; IPC restrictions (§2.4, §4.2, §4.3). |
| R3 | High | **CSRF / clickjacking on owner decisions.** `request_id` and `args_digest` are handed to the agent (which may be prompt-injected), so they are not secrets. A cookie-authenticated decision endpoint without CSRF and framing protection is forgeable from any page the owner visits. | §7 web-security requirements; §5.5 references them; tests U-1…U-5. |
| R4 | High | **Bootstrap "create or refresh" defeats disable.** An app that re-bootstraps on every launch would silently recreate a grant the owner disabled, or re-widen a narrowed scope. | Per-`device_id` tombstone + `409 default_grant_disabled`; never widen (§4.3, §4.1, §8B). Refined by R29 (tombstone key includes `device_id`). |
| R5 | High | **Revocation semantics contradict code.** Current revoke permanently denylists the key, so rev 1's "revoke then re-pair/transfer with the same key" and walkthrough D cannot work. | Split into unpair (benign; key reusable) and revoke (compromise; denylist; rotation) (§2.6, §2.5, §4.5). |
| R6 | Med | **Owner may approve what they cannot see.** A gateway-generated, redacted preview can hide the path or argv that matters; declared command tools resolve argv on the device. | Device-generated `summary` + `target`, shown verbatim, never redacted (§5.3, §5.4, §7). |
| R7 | Med | **Policy/tool drift between pause and approval.** A `tools.toml` reload can change a declared tool's resolved argv, or `policy.json` can change to deny; the digest covers only `arguments`. | `policy_version` on pause; re-evaluate at continue; `approval_stale` (§5.3, §5.7). |
| R8 | Med | **Idempotency caches.** The device caches responses by `call_id`, and the gateway caches by owner+device+call+args hash. Caching `needs_approval` as terminal, or re-pausing on re-delivery, breaks exactly-once execution. | Explicit cache rules (§5.7); tests A-8, AC-3. |
| R9 | Med | **Approval spam / memory DoS.** Unbounded paused calls and pending approvals. | Caps: 16 paused per device, 5 pending per grant; `approval_limit` (§5.2, §5.7). |
| R10 | Med | **Owner-credential scope and `auth_time` derivation unspecified.** An integrator app holding bootstrap credentials could also approve; the gateway-session path for `auth_time` was undefined; the assertion's validation rules were incomplete. | Owner scopes; bootstrap tokens exclude `owner.approve`; derivation and validation rules (§1.2, §4.2, §5.5). |
| R11 | Med | **Audience inconsistency.** Rev 1 had agents poll `GET /v1/approvals/{id}` with an MCP token, but `/v1` is the owner audience. The current `ensure_task_caller` also has a fallback that lets any caller read a known task after eviction. | Agent polling via MCP `get_task`, scoped to `grant_id`; remove the fallback (§1.2, §5.4). |
| R12 | Med | **Full-access semantics mismatch.** PR #20 replaces the approval host wholesale, overriding `deny` tiers; rev 1 described it as only auto-approving "would have prompted". | v1 = `prompt → allow` only; flagged as a code change; test F-3 (§6.2). |
| R13 | Med | **Loopback redirect port.** Exact match breaks native clients that bind an ephemeral port; RFC 8252 §7.3 requires port flexibility for loopback. | Port-variable loopback rule (§3.2); test O-2. |
| R14 | Med | **Revocation immediacy and refresh security.** A self-contained 1-hour token cannot be revoked "immediately" without a live check; refresh reuse detection was unspecified. | Per-request live grant check; rotation with reuse detection (§3.2); tests O-7, O-8. |
| R15 | Med | **Enroll without proof of possession.** Rev 1 (and current code) let anyone enroll a public key they do not hold, squatting its `device_id` and blocking the real device. | Key proof on every enroll phase (§2.4); test P-7. |
| R16 | Low | **"In-flight calls cancelled" overclaims.** Already-executing calls cannot be undone. | Precise paused vs executing semantics (§2.6, §5.8); test R-1. |
| R17 | Med | **FinShield naming collision.** Shipped docs call `finsafe` the "FinShield execution guard", and `docs/developer-guide.md` already lists FinShield as an "Optional `PolicySource`", contradicting the "not shipped" rule. | Naming rule (§6.5); doc fix as AC-11. The doc fix itself is not made in this revision. |
| R18 | Med | **Governance contract gaps.** It collides with the existing `PolicySource` trait name. Bi-state output cannot express "requires approval". There is no request or target input, no anti-rollback, and ambiguous stale-read behaviour. | Renamed `GovernanceSource`; tri-state; request-aware; monotonic version; stale denies all (§6.1, §6.4); tests F-6…F-8. |
| R19 | Low | **Stale baseline.** PR #20 is merged (`cf48f04`). | Header updated; Appendix B. |
| R20 | Low | **Redundant session endpoint.** The WSS hello already accepts an expired token with a valid key proof and extends it. | `/v1/devices/session` dropped; challenge endpoint limited to bootstrap (§2.4). |
| R21 | Low | **Device-side owner checks are vacuous.** The gateway sends the owner as `caller_user_id`. | Owner pin + Welcome owner check (defense in depth only); `grant_id`/`client_id` for audit (§2.4, §10). |
| R22 | Low | **`*` scope auto-widens** as `tools.toml` grows. | Not offered to CIMD clients; explicit choice for pre-registered clients (§3.2). |
| R23 | Low | **Long-running tools and `delegate_task`** were missing from the approval flow and role table. | §5.3, §5.8, §5.9; test A-15. |
| R24 | Low | **Spec pinning.** The current MCP server advertises `2024-11-05`; rev 1's normative claims about MCP 2026-07-28 (including "DCR deprecated") were not pinned to section anchors. | Rev 3 pins URLs and wording in §3 against [MCP Authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) and [Client Registration](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration) **[R31]**. Wire protocol vs HTTP auth split stated explicitly. |
| R29 | High | **Second-device default reused wrong grant row.** Grant lookup by `(Principal, mcp_client_id)` alone returns machine A's grant on machine B's bootstrap, breaking per-device defaults and ambiguous tombstones. | `current_device_default` keyed by `(Principal, mcp_client_id, device_id)`; tombstones at the same key; explicit multi-device grants separate (§4.3, §3.4, §4.5); tests B-9, B-10; AC-5. |
| R30 | High | **Bootstrap returns no MCP bearer.** Only §3.3 external OAuth was specified; FinDesk walkthrough implied in-app calls without a credential handoff. | §4.3.1 credential broker: auth code + PKCE after bootstrap, `grant_id`-bound first-party consent consolidation, secure store, owner/device tokens rejected at `/mcp`; tests B-11, B-12. |
| R31 | Med | **Normative MCP/CIMD citations unverified.** Rev 2 left R24 open. | Verified 21 Nov 2026 against published MCP 2026-07-28 pages (see §3, header). DCR = deprecated for new implementations, MAY for backwards compat; v1 does not implement DCR. Does not claim third-party interop until AC-14. |
| R32 | Med | **Key lifecycle gates undefined.** | Protocol §2.7–§2.8 in this document. |
| R33 | Med | **Edition scope conflated with daemon floor.** | §13.1–13.2. |
| R34 | Product | **Personal convenience and deployment types need explicit defaults.** | §1.3, §8E. |
| R25 | Low | **CIMD spoofing and rebinding.** Self-asserted `client_name`; DNS rebinding around the private-IP deny. | Display rules; post-resolution IP check (§3.2); tests O-5, O-6. |
| R26 | Low | **Audit correlation.** Audit uses a non-canonical `args_hash`; there was no `client_id`/`grant_id`/`request_id` correlation. | `args_digest` everywhere; added fields and events (§5.1, §10). |
| R27 | Low | **Durable store vs current pending map.** Today's gateway clears pending calls on device disconnect (`fail_pending_for_device`). | Durable approvals store separate from the call map (§5.2). |
| R28 | Low | **Slow cancellation after daemon restart** (waits for TTL). | `paused_request_ids` in hello (§5.8); test R-6. |

**Rev 1 elements confirmed sound and kept unchanged in substance:**

- the trust-residual framing and the no-silent-downgrade rule for hardened mode;
- `(tenant, issuer, subject)` identity, with no email matching (rev 6 adds immutable local-owner subjects, §1.3);
- the separation of agent and owner audiences;
- the 80-bit code with TTL and rate limits;
- the TTY-only, no-argv pairing input;
- CIMD + pre-registration without DCR or device-code;
- the device-originated `expires_at` and nonce, which avoid trusting the gateway clock for expiry;
- device-side digest/nonce/replay enforcement;
- governance fail-closed at startup;
- `finsafe` as execution rather than governance;
- per-`client_id` grant isolation, stated honestly.

## Appendix B — Code facts relied on (baseline `cf48f04`)

| Fact | Where |
|------|-------|
| Device approval capped at 30 s; gateway tool-call wait 30 s | `fintether-agent/src/agent.rs` (`gateway_deadline_cap`), `fintether-server/src/router.rs` (`call_tool` timeout) |
| Headless TTY approval → deny | `fintetherd/src/approval_modes.rs` (`TtyApproval`) |
| Policy decision and prompt fused in `ApprovalUi::request` | `fintetherd/src/approval_modes.rs`, `fintetherd/src/reloading_policy.rs` |
| Full-access swaps in an unconditional approver (overrides `deny`) | `fintetherd/src/main.rs` (`ProgrammableApproval::always(Approved)` when full-access) |
| Existing `PolicySource` trait = `policy_version` + `allowed_tools` | `fintether-agent/src/hosts.rs` |
| All HTTP routes behind one admin-token gate, including `/v1/enroll` | `fintether-server/src/gateway.rs` (`route_http`), `fintether-server/src/http_auth.rs` |
| Enroll takes body `user_id`, no proof of possession; code = 32 alphanumerics, 10-minute TTL | `fintether-protocol/src/enroll.rs`, `fintether-server/src/file_authority.rs` |
| Revoke is permanent and denylists the public key | `fintether-server/src/file_authority.rs` (`enroll`, `revoke_device`), `fintether-server/src/auth_flow.rs` |
| Device token TTL 1 h; hello accepts an expired token and extends it after a valid proof | `fintether-server/src/file_authority.rs` (`lookup_device_token_for_hello`, `extend_device_token`), `fintether-server/src/auth_flow.rs` |
| Gateway sends the owner `user_id` as `caller_user_id` | `fintether-server/src/router.rs` (`call_tool`) |
| Device `call_id` response cache; gateway idempotency key `owner:device:call_id:args_hash` | `fintether-agent/src/agent.rs` (`processed_calls`), `fintether-server/src/router.rs` |
| Pending calls failed on device disconnect | `fintether-server/src/router.rs` (`fail_pending_for_device`) |
| Gateway frames signed with the gateway key; device requires a pin unless insecure plaintext | `fintether-server/src/router.rs` (`send_to_device`), `fintether-agent/src/agent.rs` (`verify_gateway_envelope`), `fintetherd/src/main.rs` |
| MCP tools include `delegate_task`; server advertises protocol `2024-11-05` | `fintether-server/src/mcp_server.rs` |
| `ensure_task_caller` fallback allows reads of known tasks without a caller record | `fintether-server/src/router.rs` |
| Audit `args_hash` = SHA-256 of `serde_json` serialization (not JCS) | `fintether-agent/src/audit.rs`, `fintether-audit/src/redact.rs` |
| "FinShield" = `finsafe` execution guard in shipped docs; developer guide lists FinShield as a `PolicySource` | `README.md`, `docs/finsafe-backend.md`, `docs/developer-guide.md` |
| CI runs integration E2E with real binaries on Linux, macOS, Windows | `.github/workflows/ci.yml` |
