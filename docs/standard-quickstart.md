# FinTether Standard: self-hosted quickstart (Linux and macOS)

> **Not for first-time users or setup agents.** Operators should use [first-task.md](first-task.md) and [agent-setup.md](agent-setup.md) with release binaries (no Rust). This document is a **developer contract test**: it builds from source with `cargo`, requires a git clone, and uses three terminals. AI agents must not follow this path for installation.

You run one owner-protected gateway and one or more paired `fintetherd` device daemons. An AI agent (an OAuth MCP client) can then read files you expose. It can write only after you approve each write in the owner pages. No external identity provider, SSO or paid service is needed.

**Agent harness:** FinClaw is **not** required. Use any harness that can complete OAuth 2.1 + PKCE and call `POST /mcp`, or see [agent-harnesses.md](agent-harnesses.md) for FinClaw (reference), legacy bearer MCP, and other clients.

**Public VPS:** [getting-started.md](getting-started.md). This document uses **localhost** and a test CA only.

> Maintainer legacy token demo: [developing.md](developing.md).

## Known `v0.1.0` limits

User-facing limits (unsigned binaries, Windows device support not available yet) are in [README — Release status and platforms](../README.md#release-status-and-platforms). This scripted path also still notes: **L5 / 1-hour soak waived** for `v0.1.0`, ZAP baseline **unauthenticated-only**, and no **live external IdP** login. FinShield on owner `connect` is **optional** (`builtin` by default); see [finsafe-backend.md](finsafe-backend.md#paired-owner-standard-transport-pair--connect).

Commands are written for `bash`/`zsh`. **Run every step from the repository root** (the directory that contains `docs/` and `Cargo.toml`) after you clone—see below.

### Terminals

Use **three shells** while the trial is running (you can do §0–2 in the operator shell before starting the gateway):

| Shell | Steps | Role |
|-------|-------|------|
| **Gateway** | §3 | Runs `fintether-gateway` (backgrounded below) for the whole trial. |
| **Operator** | §0–2, §4–8, §7, §10–12 | Build/TLS once, then owner setup, pairing, OAuth/MCP, approvals, revoke. |
| **Device** | §9 | Runs `fintetherd connect` in the foreground while tools must stay callable. |

**Operator** and **device** shells do not share variables or functions. From the repo root, `source` the quickstart env and helpers instead of retyping exports:

```sh
export FT="$HOME/fintether-standard"    # set before sourcing if not using the default
source scripts/standard-quickstart-env.sh
source scripts/standard-quickstart-helpers.sh
```

After §5 owner sign-in, persist CSRF for later terminals: `printf '%s' "$OCSRF" > "$FT/owner-csrf.txt"` (the env script reloads it). After §10a registration, `standard-quickstart-env.sh` picks up `DEV` from `$FT/device/pairing.json` automatically.

## 0. Prerequisites and clone

**Get the source**

```sh
git clone https://github.com/finogeeks/fintether.git
cd fintether    # repository root for all following steps
```

**Toolchain and tools**

- **Rust stable** — install [rustup](https://rustup.rs/); this repo’s `rust-toolchain.toml` selects `stable` with `rustfmt` and `clippy` (downloaded on first `cargo` invocation).
- **macOS** — Xcode Command Line Tools (`xcode-select --install`).
- **`openssl`**, **`curl`**, **`python3`** on your `PATH` (Python only parses JSON in the examples).
- **Unix only** for this guide: **Windows `fintetherd` is unverified.**

On **macOS**, the system `openssl` is **LibreSSL**. The quickstart uses `openssl verify`, `rand`, `dgst -binary`, and `base64 -A` (including the PKCE helper in step 10)—these work on current macOS LibreSSL. If `authorize` fails with an openssl error, install OpenSSL 3 (`brew install openssl@3`) and use that `openssl` binary for those commands.

- **First build** — on a recent **Apple-silicon Mac** with rustup already installed, `cargo build --release` for the three binaries is often **~5 minutes** and writes **~1 GB** under `target/` (or under `CARGO_TARGET_DIR`). A machine that has never run rustup also downloads the pinned toolchain from `rust-toolchain.toml` and may fetch **~300 MB** of crates into `~/.cargo` on first compile; slower CPUs or constrained disks can take longer.
- An HTTPS name, certificate and key for the gateway. For a local trial, step 2 makes a private test CA. Do not install that CA system-wide.

Optional: keep build artifacts outside the checkout, e.g. `export CARGO_TARGET_DIR="$HOME/fintether-build/target"`.

**Fresh state each trial:** use an **empty** `$FT` directory for every new walkthrough. A previous run's `gateway-data` makes setup return **410**; leftover `device/` can confuse pairing. Pick a new path or run `rm -rf "$FT"` before starting again (only after stopping gateway and daemon).

```sh
export FT="$HOME/fintether-standard"     # all private state for this quickstart; must be fresh/empty
export BIN="${CARGO_TARGET_DIR:-$PWD/target}/release"
export O="https://localhost:8788"         # canonical owner origin (scheme+host+port, no path)
export CA="$FT/tls/ca.pem"                # private test CA (step 2); omit for a publicly trusted cert
mkdir -p "$FT" && chmod 700 "$FT"
# Optional: source scripts/standard-quickstart-env.sh after exports instead of retyping BIN/O/CA
```

### 0b. FinShield (optional, recommended)

[FinShield](https://finaios.ai/en/products/finshield/) limits what AI assistants can do on your computer. Install it before you pair the device daemon, then select it as the execution backend when you run **`fintetherd connect`**: set **`FINTETHER_EXECUTION_BACKEND=finsafe`** and **`FINSAFE_BIN`** to the FinShield CLI, or add **`--execution-backend finsafe`** on the connect command line (see §9). If you select it and it is missing, FinTether fails closed with `owner execution backend unavailable; no fallback`.

## 1. Build all three binaries

```sh
cargo build --release --locked -p fintether-server -p fintetherd -p fintether-cli --bins
ls "$BIN/fintether-gateway" "$BIN/fintetherd" "$BIN/fintether-cli"
```

Don't combine `--bin fintether-gateway` with the other packages in one command. Cargo applies `--bin` to every package, so `fintetherd` and `fintether-cli` would silently not be built.

## 2. TLS certificate (local trial)

```sh
bash scripts/gen-test-tls.sh "$FT/tls"
openssl verify -CAfile "$CA" "$FT/tls/server.pem"
```

This makes a test CA (`ca.pem`, CA:TRUE, pathlen 0) and a `localhost`/`127.0.0.1` server certificate (`server.pem`, `server.key`, serverAuth). Clients trust it **per process** only, through `curl --cacert` and `FINTETHER_TLS_CA_FILE` below. In production, use a real certificate for your gateway's DNS name and drop `--cacert`/`FINTETHER_TLS_CA_FILE`.

## 3. Start the gateway (gateway terminal)

Open a **dedicated terminal**, `cd` to the repo root, re-export `FT` / `BIN` / `O` (or `source scripts/standard-quickstart-env.sh`), then start the gateway in the **background** so this shell stays free for logs or `kill`:

```sh
nohup env RUST_LOG=warn,fintether_owner_web_refusal=info "$BIN/fintether-gateway" \
  --owner-origin "$O" --http-bind 127.0.0.1:8788 --owner-setup-bind 127.0.0.1:8790 \
  --data-dir "$FT/gateway-data" --tls-cert "$FT/tls/server.pem" --tls-key "$FT/tls/server.key" \
  >> "$FT/gateway.log" 2>&1 &
echo $! > "$FT/gateway.pid"
```

To stop later: `kill "$(cat "$FT/gateway.pid")"`. Log lines are **UTC** timestamps.

Alternative: run the same command **without** `nohup`/`&` in this terminal and leave it in the foreground (then use other terminals for §4 onward).

- `--http-bind` is the **HTTPS** listener; the name is historical. Use `0.0.0.0:8788` when other machines must reach it.
- `--owner-setup-bind` is a plain-HTTP, **loopback-only** first-run page. Never expose it.
- The parent of `--data-dir` must exist. The gateway creates it 0700, and refuses insecure permissions or symlinks rather than repairing them. Back up `gateway-data` and the TLS key privately.
- Owner mode doesn't start the legacy admin/device/MCP-bearer listeners.

## 4. First run: create the owner (operator terminal)

In the **operator** terminal (`cd` repo root; `source scripts/standard-quickstart-env.sh` and helpers as needed).

In a browser **on the gateway machine**, open `http://127.0.0.1:8790/setup`. You choose a password of at least 15 characters, confirm it and submit. From another machine, use `ssh -L 127.0.0.1:8790:127.0.0.1:8790 you@gateway` and open the same URL. Setup closes permanently (HTTP 410) once the owner exists. FinTether does not email or display that password later. The browser page does not write a password file.

The terminal steps below are optional. Only they create `$FT/owner-password.txt`. The password lives only in that 0600 file and is never echoed:

```sh
(umask 077; openssl rand -base64 24 | tr -d '\n' > "$FT/owner-password.txt")
curl -sS -c "$FT/setup.jar" -o "$FT/setup.html" http://127.0.0.1:8790/setup
CH=$(sed -n 's/.*name="challenge" value="\([^"]*\)".*/\1/p' "$FT/setup.html")
SC=$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$FT/setup.html")
curl -sS -o /dev/null -w 'setup: %{http_code}\n' -H 'Origin: http://127.0.0.1:8790' \
  --data-urlencode "challenge=$CH" --data-urlencode "csrf=$SC" \
  --data-urlencode "password@$FT/owner-password.txt" --data-urlencode "confirm@$FT/owner-password.txt" \
  http://127.0.0.1:8790/setup        # expect 201
```

## 5. Sign in as owner over HTTPS

Browser: open `https://localhost:8788/owner` and enter the password you chose at setup. If you used the terminal steps above, that password is `$FT/owner-password.txt`. You have about **5 minutes** from loading the sign-in page to submitting it; after that, reload the page. For the test CA, trust it only in a disposable browser profile. **Verify password again** on the signed-in page is this same password. It refreshes about 15 minutes of freshness. It does not change the password.

Terminal equivalent (an owner session in a private cookie jar):

```sh
oc() { curl -sS --cacert "$CA" -b "$FT/owner.jar" -c "$FT/owner.jar" -H "Origin: $O" "$@"; }
(umask 077; : > "$FT/owner.jar")
oc -o "$FT/login.html" "$O/owner/login"
LC=$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$FT/login.html")
oc -o /dev/null -w 'login: %{http_code}\n' --data-urlencode "csrf=$LC" \
  --data-urlencode "password@$FT/owner-password.txt" "$O/owner/login"     # expect 303
oc -o "$FT/owner.html" "$O/owner"
OCSRF=$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$FT/owner.html")
printf '%s' "$OCSRF" > "$FT/owner-csrf.txt"
```

If you use `scripts/standard-quickstart-helpers.sh`, the `oc` function matches the one-liner above; define `oc` once or source the helpers file before step 4.

## 6. Create a pairing code

Browser: on **Devices** (`/owner/devices`), choose **Create pairing code**. The code is valid for 15 minutes and is single-use.

```sh
oc -o "$FT/mint.html" --data-urlencode "csrf=$OCSRF" "$O/v1/enroll/mint"
sed -n 's/.*<strong>\([0-9A-Z-]\{19\}\)<\/strong>.*/pairing code: \1/p' "$FT/mint.html"
```

## 7. Pair the device (interactive terminal on the device)

```sh interactive
mkdir -p -m 700 "$FT/device"
FINTETHER_TLS_CA_FILE="$CA" "$BIN/fintetherd" pair --data-dir "$FT/device"
```

The command asks for:
- `Gateway address:`. Enter `https://localhost:8788`.
- `Pairing code:`. Input is hidden.
- `Pair this device? [y/N]:`. Type `yes` only if the account shown is yours.

It writes a private `device.key` and `pairing.json`. It refuses codes on the command line or in environment variables, and needs a real TTY (SSH is fine). It does not connect; that's step 9.

## 8. Choose what the device exposes

```sh
mkdir -p -m 700 "$FT/read" "$FT/write"
echo "hello from my device" > "$FT/read/hello.txt"
printf '%s\n' '{"default":"deny","tiers":{"read":"allow","write":"allow"}}' > "$FT/policy.json"
chmod 600 "$FT/policy.json"
```

`policy.json`:
- `default` applies to any tier not listed.
- `tiers` maps `read`, `write` and `destructive` to `allow`, `prompt` or `deny`. `prompt` turns that call into an owner approval.
- The file is re-read on each call. A change while a write is waiting makes that approval `approval_stale`.

Even with `write: allow`, **every write still needs your explicit approval** in the owner pages. Tools can touch only paths inside `--read-root` and `--write-root`. Absolute paths, `..` and symlink escapes are refused.

## 9. Connect the device (device terminal)

Open the **device** terminal, `cd` to the repo root, `source scripts/standard-quickstart-env.sh`, then run connect **in the foreground** (this terminal stays attached to the daemon):

```sh
FINTETHER_TLS_CA_FILE="$CA" "$BIN/fintetherd" connect --data-dir "$FT/device" \
  --read-root "$FT/read" --write-root "$FT/write" --policy-file "$FT/policy.json" \
  2>&1 | tee "$FT/daemon.log"
```

Or background it like the gateway: append `>> "$FT/daemon.log" 2>&1 &` and save `echo $! > "$FT/daemon.pid"`.

Expect `Owner-authenticated WSS connected; signed rooted file tools configured; ...`.
- `--write-root` requires `--read-root` and `--policy-file`. Without `--read-root`/`--policy-file`, the device connects with no tools.
- It reconnects automatically after network drops or gateway restarts, without a new code.
- `fintetherd connect --help` lists these flags.

**Optional — FinShield execution guard:** FinShield is not required for Standard. Without it, tools run via the `builtin` backend. To confine owner-path FS and declared command tools with the external `finsafe` CLI for this `connect` process, install FinShield ([releases](https://github.com/finogeeks/finsafe/releases)), then export (for example in `scripts/standard-quickstart-env.sh` or your shell):

```sh
export FINTETHER_EXECUTION_BACKEND=finsafe
export FINSAFE_BIN=/path/to/finsafe   # from scripts/install-finsafe.sh on Linux/macOS
```

Add `--execution-backend finsafe` on the `connect` line if you prefer flags over env. Startup prints `Execution backend: finsafe` and refuses with `owner execution backend unavailable; no fallback` when the CLI is missing or broken (no silent fallback to builtin).

## 10. Connect an agent (OAuth 2.1 + PKCE, then MCP)

Background on harness choice (FinClaw reference, legacy bearer, Standard OAuth MCP): [agent-harnesses.md](agent-harnesses.md).

An agent is an OAuth client of your gateway.
- **Public client metadata document:** a client whose `client_id` is an HTTPS URL serving client metadata (CIMD) can start at step 10b directly.
- **Local or private agent:** register it yourself first (10a). This is the "Native reference" path used by the repo's own journey test.

10a. Register the client (owner session):

```sh
CID="https://agent.example/client.json"; REDIR="http://127.0.0.1:53682/callback"
oc -H 'Content-Type: application/json' -H "X-CSRF-Token: $OCSRF" \
  -d "{\"client_id\":\"$CID\",\"client_name\":\"My agent\",\"redirect_uris\":[\"$REDIR\"]}" \
  "$O/v1/oauth/clients"; echo        # expect {"registered":true,"first_party":false}
DEV=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["device_id"])' "$FT/device/pairing.json")
```

10b. Authorize. Sign in at `/owner` first, with the owner password from setup (or `$FT/owner-password.txt` if you used the terminal generator). The agent sends you to `/oauth/authorize`. If that page says **Request refused**, sign in at `/owner` and start the agent's sign-in again. In the browser you see **Authorize this client?**; pick one device, type the tool names (`fs_read`, or `fs_write` for a write client) and choose **Approve selected device and tools**. The gateway redirects to the agent's `redirect_uri` with `code`, `state` and `iss`. Terminal equivalent for a read-only client (`authorize` is provided by `scripts/standard-quickstart-helpers.sh`):

```sh
source scripts/standard-quickstart-helpers.sh   # if not already
authorize fs_read
```

The token endpoint needs no `Origin` header. Tokens last 1 hour and rotate on refresh. Keep `token-*.json` private.

10c. First read through MCP (`POST /mcp`, JSON-RPC, bearer token). The `mcp` helper prints the tool text on success; on errors (for example after revoke) it prints the **full JSON-RPC body** instead of failing silently:

```sh
mcp "$FT/token-fs_read.json" '{"name":"list_devices","arguments":{}}'
mcp "$FT/token-fs_read.json" "{\"name\":\"call_device_tool\",\"arguments\":{\"device_id\":\"$DEV\",\"tool\":\"fs_read\",\"args\":{\"path\":\"hello.txt\"},\"intent\":\"read\"}}"
```

`tools/list` advertises `get_task`, `list_devices` and `call_device_tool`. Paths are relative to `--read-root`.

## 11. An approval-gated write

```sh
authorize fs_write
mcp "$FT/token-fs_write.json" "{\"name\":\"call_device_tool\",\"arguments\":{\"device_id\":\"$DEV\",\"tool\":\"fs_write\",\"args\":{\"path\":\"note.txt\",\"content\":\"approved by owner\"},\"intent\":\"write\"}}" | tee "$FT/need.json"
RQ=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["request_id"])' "$FT/need.json")
```

The agent gets `"error_code":"needs_approval"` right away, with a `request_id`. Nothing is written yet.

**Approve.** Open `https://localhost:8788/approvals/<request_id>` in the owner browser. Check the device-generated summary and target, then choose **Approve** (or **Deny**). Your owner session must be **password-fresh (≤15 minutes since login)** or the POST is rejected—on the **open-source** gateway there is **no** extra password field on Approve (Enterprise hooks add step-up). Terminal equivalent:

```sh
AD=$(oc "$O/v1/approvals/$RQ" | python3 -c 'import json,sys;print(json.load(sys.stdin)["needs"]["args_digest"])')
oc -o /dev/null -w 'decision: %{http_code}\n' --data-urlencode "csrf=$OCSRF" --data-urlencode "request_id=$RQ" \
  --data-urlencode "args_digest=$AD" --data-urlencode "decision=approve" "$O/v1/approvals/$RQ/decision"   # expect 200
sleep 2
mcp "$FT/token-fs_write.json" "{\"name\":\"get_task\",\"arguments\":{\"request_id\":\"$RQ\"}}"    # state: succeeded
cat "$FT/write/note.txt"
```

The write runs exactly once, even across a device or gateway restart. Denied, expired (10 minutes), stale or revoked requests never run.

## 12. Revoke or unpair

On **Devices**, tick the confirmation and choose **Revoke** or **Unpair**:
- **Revoke** permanently blocks that device key.
- **Unpair** removes the enrollment but keeps the key reusable for a new pairing.
- In both cases the device's live session ends and `fintetherd connect` exits with `Authenticated enrollment ended; pairing credentials cleared, device key retained.`

Agent grants can be revoked on **Grants** (`/owner/grants`).

```sh
oc -o /dev/null -w 'revoke: %{http_code}\n' --data-urlencode "csrf=$OCSRF" --data-urlencode "device_id=$DEV" \
  --data-urlencode "confirm=revoke" "$O/v1/devices/revoke"      # expect 200
```

Stop the device connect process (Ctrl-C or `kill "$(cat "$FT/daemon.pid")"` if backgrounded) and stop the gateway (`kill "$(cat "$FT/gateway.pid")"` or Ctrl-C in the gateway terminal). Runtime state lives under `$FT` — **`rm -rf "$FT"` is the reset** for another trial. To remove the build tree as well, delete your clone’s `target/` or the directory you set in `CARGO_TARGET_DIR`. Check for leftover processes with `pgrep -fl fintether` if something still holds your ports.

## Troubleshooting

- **"Request refused. Reload the page and try again."** Every owner-page refusal shows this one message on purpose, whether the cause is a wrong password, an expired form or a cross-origin post. The gateway log records detail on the `fintether_owner_web_refusal` tracing target (timestamps are **UTC**). Successful owner login is logged there too (`owner_login_accepted`), so filter refusals by `reason=`:
  ```
  grep 'fintether_owner_web_refusal.*reason=' "$FT/gateway.log" | tail -5
  ```
  Common `reason=` codes:
  - `login_cookie_missing` / `login_challenge_unknown_or_expired`: more than 5 minutes passed, or an old tab was used. Reload `/owner/login`.
  - `login_password_rejected`: wrong password.
  - `login_rate_limited`: wait and retry.
  - `post_origin_missing_or_mismatch` / `host_mismatch`: the URL you used doesn't exactly match `--owner-origin`. Use the same scheme, host and port; no proxies.
  - `login_csrf_mismatch`: resubmitted form.
  - `consent_session_stale`: password verification is older than 15 minutes. Sign in again, then start the agent's sign-in again.
  - `consent_pending_rejected`: the approval form is not the one opened by this owner session (including after a new sign-in) or it has expired. Start sign-in from the agent again. Owner, CSRF, and origin checks are unchanged.
  - `consent_csrf_mismatch`: the form token does not match this session.
  The log also records Origin, Referer origin, Host and Sec-Fetch facts, and yes/no flags for the cookie and CSRF. A long authorize URL is logged as its origin only. Passwords, cookies, tokens and authorization codes are never logged.
- **Consent page does not change after Approve**: the gateway may already have issued the code. On **v0.1.1**, Chrome blocked the redirect to the agent's callback when consent `form-action` was only `'self'`. **v0.1.2** also allows registered loopback callback origins (for example `http://127.0.0.1:53682/callback` in CSP). The callback must still be the redirect registered for that request; an unregistered one is still refused.
- **Setup returns 410**: an owner already exists. Sign in at `/owner` with the password you chose. FinTether does not display it. Use `--owner-reset` offline (see [gateway-setup.md](gateway-setup.md)) only if you lost the password. Reset revokes every agent grant. It is not a way to look the password up.
- **`fintetherd` TLS errors**: set `FINTETHER_TLS_CA_FILE` to your private CA's public certificate, or use a publicly trusted certificate. There's no insecure or skip-verify flag.
- **Device shows paired but the agent can't call it**: the device must be connected (step 9) with `--read-root`/`--policy-file`, and the agent's consent must name that device and tool.
- **`upgrade_required`**: the daemon is older than the gateway's supported version. Update `fintetherd`; pairing is preserved.

## Packaging

`bash scripts/package-release.sh <version> linux-server <dest> "$BIN/fintether-gateway" "$BIN/fintether-cli"` and `... linux-daemon <dest> "$BIN/fintetherd"` produce unsigned tarballs; `macos-daemon` and `windows-daemon` also exist. Nothing is published automatically.
