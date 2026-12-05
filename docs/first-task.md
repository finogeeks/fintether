**English**

# First successful task

This is the supported path from a published release to one read of a fixture file. It does not build FinTether from source. [standard-quickstart.md](standard-quickstart.md) is a developer contract test that uses `cargo`; do not use it for this journey.

FinTether does not run an agent and does not keep a cloud agent running. An agent that is already running in the cloud, or on another computer, connects to your gateway. The tool runs only while your device is online, paired, and authorized.

## Named path

| | Documented manual check | Controllable check in this repository |
|---|---|---|
| Device OS | **macOS, Apple silicon** | **Linux x86_64** (the only device OS with a v0.1.2 `fintetherd` archive that this script can run) |
| Gateway OS | Linux x86_64 or arm64 | Linux x86_64, current user, test CA, loopback ports |
| MCP client | **Cursor** (desktop or Cursor CLI) | Scripted OAuth client (`curl`), not Cursor or Codex |
| Release | **v0.1.2** | **v0.1.2** binaries, verified with that release's `SHA256SUMS` |

Record these when you do the manual check: macOS version (`sw_vers`), `uname -m` (must be `arm64`), `FINTETHER_VERSION` (`0.1.2`), Cursor version (Cursor CLI: `agent --version`; desktop: Cursor → About), gateway host OS, and the gateway release tag. Cursor CLI sign-in was previously tried on Linux with Cursor CLI 2026.11.22 ([connect-an-agent.md](connect-an-agent.md)). That note is not a completed first-task run. The desktop sign-in button has not been tested. This repository's pull request for this page did not run the manual check.

Windows and Intel Mac have no part in this journey. There is no macOS gateway binary. Linux arm64 has a gateway archive and no `fintetherd` archive in v0.1.2.

## Prerequisites

- A Linux gateway host and a device you can open a terminal on.
- For a real gateway: a DNS name you control (Cloudflare set to DNS only), a TLS certificate for that name, and TCP 8788 open to the gateway. [gateway-setup.md](gateway-setup.md).
- For a loopback trial, `scripts/gen-test-tls.sh` from the **v0.1.2** tag (or this tree) and `FINTETHER_TLS_CA_FILE` pointing at `ca.pem`. Do not install that CA system-wide.
- `curl`. The registration script also needs `python3` and `jq` on a machine that can reach the gateway. A full git clone is not required if you download `scripts/register-oauth-client.sh` from tag **v0.1.2**.
- No Rust, no `cargo`, and no Docker image for this path.

**Binaries, installers, and skills are on tag `v0.1.2`.** `skills/fintether-gateway-setup/SKILL.md` and `skills/fintetherd-setup/SKILL.md` are in that tag.

```sh
export FINTETHER_VERSION=0.1.2
```

Device install (on the Mac or Linux PC): download `install.sh` from `https://raw.githubusercontent.com/finogeeks/fintether/v0.1.2/install.sh`, read it, then `env FINTETHER_VERSION=0.1.2 sh install.sh`.

Gateway install (on the Linux server, as root): download `install-gateway.sh` from the same tag, read it, then `sudo FINTETHER_VERSION=0.1.2 sh install-gateway.sh`. Do not pipe `curl` into a shell.

## Order

1. **Gateway.** Install the v0.1.2 gateway. Set `FINTETHER_OWNER_ORIGIN` to the exact `https://host:port` everyone will use. Start it (systemd on a real host, or the foreground command in [getting-started.md](getting-started.md) for a trial).
2. **Owner password.** You choose it. Open `http://127.0.0.1:8790/setup` (through an SSH tunnel if the gateway is remote). Type at least 15 characters and confirm. FinTether does not generate a password, email it, or show it later. The page then closes (HTTP 410). Until an owner exists, public HTTPS answers **Request refused** (`owner_not_provisioned`). That is not a pairing failure. The browser setup page does not write a password file. `$FT/owner-password.txt` exists only if you used the optional terminal generator in [standard-quickstart.md](standard-quickstart.md).
3. **Device folders.** On the device, create a private data directory, a read directory, and a write directory. Put the fixture only in the read directory:

   ```sh
   export FINTETHER_DATA_DIR="$HOME/fintether-first-task/device"
   export FINTETHER_READ_ROOT="$HOME/fintether-first-task/read"
   mkdir -p -m 700 "$FINTETHER_DATA_DIR" "$FINTETHER_READ_ROOT" "$HOME/fintether-first-task/write"
   printf '%s\n' 'hello from my device' > "$FINTETHER_READ_ROOT/hello.txt"
   printf '%s\n' '{"default":"deny","tiers":{"read":"allow","write":"deny"}}' > "$HOME/fintether-first-task/policy.json"
   chmod 600 "$HOME/fintether-first-task/policy.json"
   ```

   `write: deny` is enough for this task. A later write is a different grant and a separate approval. Do not point `--read-root` at your home directory or at the data directory.

4. **Pair once.** On the owner Devices page, create a pairing code. In a real terminal on the device:

   ```sh
   fintetherd pair --data-dir "$FINTETHER_DATA_DIR"
   ```

   Enter the owner origin, type the code (it is hidden; do not put it on the command line or in chat), and answer `yes` only for your account. Expect `Paired.` If `pairing.json` already exists, `fintetherd pair` stops. Do not pair again to fix a later step.

5. **Connect.** Leave this running:

   ```sh
   fintetherd connect --data-dir "$FINTETHER_DATA_DIR" \
     --read-root "$FINTETHER_READ_ROOT" \
     --write-root "$HOME/fintether-first-task/write" \
     --policy-file "$HOME/fintether-first-task/policy.json"
   ```

   Expect `Owner-authenticated WSS connected`. **v0.1.2** prints `shared read directory …` and `shared write directory …` on the next lines (v0.1.1 did not print those lines). Confirm the read path matches the `--read-root` you passed.

6. **See the target, the directory, and the access before any tool call.**
<<<<<<< HEAD
   - **Device:** the consent page lists each device by name and id. **v0.1.2** shows unnamed pairings like `My device · <id> · live read <path>` while connected (v0.1.1 showed only `My device` and the id). Match the id to `device_id` in `pairing.json` (do not open the rest of that file; it holds the device token).
   - **Shared directory:** the path from step 5. While the device is connected, the OAuth consent device list can show that live read path next to the device name. `list_devices` and successful `fs_read` results also carry the live directory and `content_sha256`. An offline device stays listed by id without a live path. See [I06](https://github.com/finogeeks/fintether/issues/23).
=======
   - **Device:** the consent page lists each device by name and id. v0.1.1 names an unnamed pairing `My device`. Match the id to `device_id` in `pairing.json` (do not open the rest of that file; it holds the device token).
   - **Shared directory:** the path from step 5. While the device is connected, the OAuth consent device list can show that live read path next to the device name. Over MCP, `list_devices` and file-tool `target.workspace_roots` use stable root ids and short labels (not absolute host paths); owner sign-in and consent UIs may still show the live directory. Successful `fs_read` results include `content_sha256`. An offline device stays listed by id without live roots. See [I06](https://github.com/finogeeks/fintether/issues/23).
>>>>>>> 0317d92 (Harden MCP workspace root labels and non-Unix root ids)
   - **Access:** type `fs_read` and nothing else. The field is empty until you type. Do not type a wildcard. Do not grant `fs_write` for this task. Approving `fs_read` does not approve a write.

7. **Register and sign in the client.** [connect-an-agent.md](connect-an-agent.md). For the manual check, use the Cursor section and the callback `http://localhost:8787/callback`.

   Before Cursor opens the browser, sign in at `https://<your-gateway>/owner` with the password from step 2. MCP sign-in uses that same password. FinTether will not display it. If you created the owner with the quickstart's `openssl` steps, the password is the text in `$FT/owner-password.txt`. If the authorization page says **Request refused**, sign in at `/owner`, then start Cursor's sign-in again.

   **Verify password again** on `/owner` is this same password. It is not a second account and it does not change the password. It refreshes about 15 minutes of freshness for pairing codes and later approvals.

   Lost the password? `--owner-reset` sets a new one and revokes every agent grant. It is not a way to look the password up.

   Order: set the owner password, sign in at `/owner`, pair the device, register the agent, start MCP sign-in, approve one device and `fs_read`.

   On the consent page, select the device from step 6 and type `fs_read`. After Approve, the browser must reach your agent's registered callback (for example `http://localhost:8787/callback` for Cursor). **v0.1.2** gateway consent CSP includes `form-action 'self' http://127.0.0.1:53682/callback` as well as `'self'` (v0.1.1 allowed only `'self'`, which blocked some cross-origin redirects in Chrome). The callback must still be the redirect registered for that request. Do not disable certificate checks to get past it.
8. **One read.** Ask the agent: *Using the fintether MCP tools, list my devices, then read hello.txt on the device you were shown.* The result should contain `hello from my device`. The path is relative to `--read-root`.

Stop here. The first task is done.

### Optional write (not required)

A write is a second consent (`fs_write` as well as `fs_read`) and, even when policy says `write: allow`, an **Approve** click on the approval page for that exact call. Denying it leaves the file unwritten. Do not turn off approvals to finish onboarding. Details: [pairing-and-approvals.md](pairing-and-approvals.md). This journey does not offer generated-code execution. That path stays unpublished until [I05](https://github.com/finogeeks/fintether/issues/22) is met.

## What has to stay online

| Component | During the read |
|---|---|
| `fintether-gateway` on the gateway host | Required. You run this process. FinTether does not host it for you. |
| `fintetherd connect` on the device | Required. If it stops, or the Mac sleeps, the call fails with the device offline. There is no queue. |
| The agent process | Required where **you** already run it (Cursor on a computer, or a Cursor cloud agent Cursor itself is running). FinTether does not start or keep that process. |
| Owner browser | Required for setup, pairing codes, consent, and any later write approval. Not required while an already granted `fs_read` runs. |

## What reaches the model, and what you pay

`fs_read` returns the fixture bytes as the tool result. The agent you connected then sends that result to **its** model as part of the conversation. FinTether does not call a model and does not have a model account. Local audit logs on the gateway and the device are not the model prompt. "The file stays on the device" means the daemon reads it from disk there; the bytes in the tool result still go to the agent, and from the agent to the model provider that agent uses.

The owner password, pairing code, device key, and OAuth tokens are connection credentials. They are not model billing. Any charge for the model is between you and the agent or model provider. FinTether does not sell model access.

## When a step fails

Run the preflight again after each fix. It does not pair and it does not delete `pairing.json`.

```sh
export FINTETHER_OWNER_ORIGIN='https://gw.example.com:8788'   # exact origin
export FINTETHER_TLS_CA_FILE=/path/to/ca.pem                  # private CA only; omit for a public certificate
export FINTETHER_DATA_DIR="$HOME/fintether-first-task/device"
export FINTETHER_READ_ROOT="$HOME/fintether-first-task/read"
export FINTETHER_CONNECT_LOG="$HOME/fintether-first-task/connect.log"
export FINTETHER_POLICY_FILE="$HOME/fintether-first-task/policy.json"
bash scripts/first-task-preflight.sh
```

| Result code | What to do | Pair again? |
|---|---|---|
| `gateway_unreachable` | Start the gateway, fix DNS, remove any reverse proxy | No |
| `gateway_tls` | Set `FINTETHER_TLS_CA_FILE` to the CA that signed the certificate | No |
| `owner_not_provisioned` | Finish loopback `/setup` | No, not yet |
| `not_paired` | `fintetherd pair` in a terminal | Yes, this is the enrollment step |
| `pairing_origin_mismatch` | Use the origin stored at pair time, or pair a **new** data directory | Only for a new directory |
| `connect_not_running` | Start `fintetherd connect` again with the same data directory | No |
| `fixture_missing` | Create `hello.txt` in the read directory | No |
| `policy_not_private` | `chmod 600` the policy file and start connect again | No |
| `shared_directory_mismatch` | Restart connect with the `--read-root` you intend. v0.1.2 prints `shared read directory` so preflight can compare; v0.1.1 had no directory line in the connect log | No |

If `pairing.json` is present, the script prints `RESUME` and tells you not to run `fintetherd pair` again.

These codes cover setup for this journey. They are not the diagnostic catalog in [I02](https://github.com/finogeeks/fintether/issues/19): they do not classify an expired owner session, a revoked grant, or a policy denial, and they do not write a redacted support export. [I03](https://github.com/finogeeks/fintether/issues/20) (task state after a disconnect) and [I04](https://github.com/finogeeks/fintether/issues/21) (effective permissions) are also still open. A failed `fs_read` after consent is outside this preflight.

## Manual check (Cursor on a Mac)

Do this on an Apple silicon Mac with release **v0.1.2** `install.sh`, not a source build. The gateway is a Linux host you installed with `install-gateway.sh` from the same tag.

1. Record the versions in [Named path](#named-path).
2. Follow [Order](#order) through the read, using [Cursor in connect-an-agent.md](connect-an-agent.md#cursor-desktop-and-cursor-cli).
3. Before you approve, confirm the device id, the `--read-root` path, and that the tool field says `fs_read` only.
4. The agent reply includes `hello from my device`.
5. Record the attempt in the table below. If you stop early, record the failure point and do not fill in a time.

This manual check was **not** run for the change that added this page.

## Controllable check

On Linux x86_64, from a checkout of this tree (the scripts are not in the v0.1.2 tag; the binaries are):

```sh
bash scripts/tests/test_first_task_preflight.sh
FINTETHER_ATTEMPT_LOG=/tmp/fintether-first-task-attempt.txt bash scripts/first-task-check.sh
```

`first-task-check.sh` downloads the v0.1.2 gateway and `fintetherd` archives, checks `SHA256SUMS`, and runs them from a temporary directory. It does not run `install-gateway.sh` as root, does not install a systemd service, and does not use a public DNS name or Let's Encrypt. It creates an owner, pairs on a pty, connects, checks that a missing fixture fails preflight **without** changing `pairing.json`, adds `hello.txt`, grants only `fs_read`, and reads the fixture. The client is the scripted OAuth helper, not Cursor or Codex.

## Time to first successful task

A duration below is a measurement only when the attempt log from a real run says so. This page sets **no proposed target**. Do not treat a script duration as a goal for a person.

| Attempt | Kind | Who | Device OS | Client | Result | Time to first successful read | Assistance requests | Failure point |
|---|---|---|---|---|---|---|---|---|
| Manual Cursor on macOS (2026-12-03) | named-client setup attempt; stopped before first-task run | Warp operator | macOS 26.7.3, Apple silicon; v0.1.1 `fintetherd` installed from the release installer (SHA256 verified) | Cursor CLI 2026.08.04-aaa8809; desktop 3.33.17 | stopped before pairing or read | unmeasured; no read occurred | 0 requested during this attempt | Order 1, gateway setup: no Linux gateway address or owner account was available. `agent mcp list` had no `fintether` server configured. No pairing code, consent, or `hello.txt` read was attempted. |
| `scripts/first-task-check.sh` on `d304301725ec9d9d39969baefc4b3992b608469e` | automated script, not a person | Cursor cloud agent | Linux x86_64 | scripted OAuth | pass | **2.721 s** from process start to the matching `fs_read`, including the v0.1.1 download. **1.541 s** after the archives had been checksum-verified. This is not a target. | 0 | Scripted `fixture_missing`, then the same `pairing.json` was reused. No failure remained after the read. |

Full record: [testing/2026-12-03_i01-first-task-check.md](testing/2026-12-03_i01-first-task-check.md). Do not quote 2.721 s as a goal for a person or for a Mac.
