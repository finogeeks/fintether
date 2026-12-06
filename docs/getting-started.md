**English** · [简体中文](getting-started.zh-Hans.md)

# Getting started

This page walks you through the whole journey once, in order. Each step links to a detailed guide. New words are explained in [Concepts and glossary](concepts.md).

https://github.com/user-attachments/assets/10c760e0-1e1f-45a6-811d-98bb4be90afa

![FinTether architecture](architecture.png)

## What you will end up with

- A **gateway** on a machine the device can reach, at an address such as `https://localhost:8788` or `https://gw.example.com:8788`.
- One **device** (your Mac or Linux computer) paired to it and connected, sharing one folder for reading and one for writing.
- An **agent** (Cursor, Codex, or your own) that can read files in that folder, and that asks you before it writes.

## What you need

| | Local or private CA | Public Linux server (optional) |
|---|---|---|
| Gateway machine | Any machine the device can reach. Official binary: Linux x64 or arm64. On a Mac, run the gateway in Docker (no native macOS binary). Same-machine binary trial: Linux x64 only. | A Linux server or cloud VM (x64 or arm64) with a public IP address |
| Domain name | Optional (`localhost` is fine) | A name you control, such as `gw.example.com` |
| TLS certificate | The gateway presents its own certificate. A private or self-signed CA is fine (the repo script can make a test one). | A public certificate, for example free from Let's Encrypt ([how](gateway-setup.md#2-get-a-tls-certificate)) |
| Device | The same computer, or another machine that can reach the gateway | Any Mac (Apple silicon) or Linux computer. Windows is not supported yet. |
| Agent | Cursor, Codex, or `curl` | Same |
| Programs | `fintether-gateway`, `fintetherd`, and a copy of this repository (for two helper scripts) | Same |

**Getting the programs:** When a release is published, use the [Releases page](https://github.com/finogeeks/fintether/releases) or the install scripts at the repository root.

| Component | Install |
|---|---|
| **fintetherd** (Mac arm64 or Linux x64) | Recommended: `VER=0.1.2` and `curl -fsSL .../v${VER}/install.sh \| env FINTETHER_VERSION=${VER} sh` ([fintetherd.md](fintetherd.md)); `main` URL is a convenience only |
| **gateway + CLI** (Linux x64/arm64) | Download `install-gateway.sh`, read it, then `sudo sh install-gateway.sh` (not `curl \| sh`) — [gateway-setup.md](gateway-setup.md) |

Installers verify the archive against the single matching line in `SHA256SUMS` from the same release (detects download corruption; **not** a substitute for trusting a compromised release). A local `FINTETHER_DOWNLOAD_BASE` mirror is only as trustworthy as the `SHA256SUMS` file in that folder. Binaries are **unsigned**. Windows device installs are on hold.

For a **production Standard gateway**, prefer the musl **gateway tarballs** or `install-gateway.sh`. **Standard in Docker** is documented in [packaging/gateway/README.md](../packaging/gateway/README.md) (host loopback port maps; not the primary supported install yet). The root `docker-compose.yml` image is legacy/token test harness only. See [releasing.md](releasing.md) for hosted assets.

**Agent-guided setup (recommended):** gateway on a machine the device can reach (Linux binary, or Docker on a Mac), device on your Mac or Linux PC — [agent-setup.md](agent-setup.md) and the two skills under `skills/`. Tag **`v0.1.2`** contains those skills, the installers, and the release binaries. Pin `FINTETHER_VERSION=0.1.2`. No Rust required.

**First successful task:** [first-task.md](first-task.md). One read of `hello.txt` on a paired device, with the device, the shared directory, and `fs_read` confirmed before the call. That page is the onboarding journey. The same-machine trial below is optional and is not that journey.

## Try it on one computer first

**Default layout is two machines** (see [agent-setup.md](agent-setup.md)). This section is an **optional** same-machine trial.

At **v0.1.2**, only **Linux x86_64** can run gateway and `fintetherd` from release binaries on one host. There is no macOS gateway tarball and no Linux arm64 `fintetherd` archive, so a binary-only trial on a Mac is not supported. For a compile-based developer walkthrough on macOS, see [standard-quickstart.md](standard-quickstart.md) (Rust required — not an agent path).

This trial runs the gateway, the device and the agent on one Linux computer, with a throw-away test certificate. Run the commands from the root of your copy of this repository, or hand [agent-setup.md](agent-setup.md) to your agent with both skills only if you stay on Linux x64.

### 1. Make a test certificate

```sh
export FT="$HOME/fintether-trial"        # a fresh folder just for this trial
mkdir -p -m 700 "$FT"
bash scripts/gen-test-tls.sh "$FT/tls"
```

This creates a private test certificate authority (`ca.pem`) and a certificate for `localhost`. Only programs you tell about `ca.pem` will trust it, which is fine for a trial.

### 2. Start the gateway

```sh
fintether-gateway \
  --owner-origin https://localhost:8788 \
  --http-bind 127.0.0.1:8788 \
  --owner-setup-bind 127.0.0.1:8790 \
  --data-dir "$FT/gateway-data" \
  --tls-cert "$FT/tls/fullchain.pem" --tls-key "$FT/tls/privkey.pem"
```

Leave it running in this terminal. What the options mean:

- `--owner-origin https://localhost:8788` is the exact address everyone will use. It also switches on the secure Standard mode.
- `--http-bind 127.0.0.1:8788` is where the main HTTPS listener runs (this computer only, for the trial).
- `--owner-setup-bind 127.0.0.1:8790` is where the one-time password setup page runs.
- `--data-dir` is where the gateway keeps its state. `--tls-cert` / `--tls-key` are the certificate files from step 1.

### 3. Choose your owner password

Open **http://127.0.0.1:8790/setup** in a browser on this computer. You choose a password of at least 15 characters. FinTether does not generate one, email it, or show it again. This page works only once, then it closes (HTTP 410). This page does not write a password file.

Then open **https://localhost:8788/owner** and sign in with that same password. Your browser will warn about the test certificate; continue only for this trial (or import `$FT/tls/ca.pem` into a separate browser profile).

**Verify password again** on that page is the same password. It is not a new account and it does not change the password. It refreshes about 15 minutes of freshness for pairing and later approvals.

### 4. Pair the device

On the owner page, go to **Devices → Create pairing code**. Then, in a second terminal:

```sh
export FT="$HOME/fintether-trial"
export FINTETHER_TLS_CA_FILE="$FT/tls/ca.pem"    # trust the test certificate (trial only)
mkdir -p -m 700 "$FT/device"
fintetherd pair --data-dir "$FT/device"
```

Answer the three questions: gateway address `https://localhost:8788`, the pairing code (typing is hidden), and `yes` if the account shown is yours. You should see `Paired.`

### 5. Choose what the device shares, and connect

```sh
mkdir -p -m 700 "$FT/read" "$FT/write"
echo "hello from my device" > "$FT/read/hello.txt"
printf '%s\n' '{"default":"deny","tiers":{"read":"allow","write":"allow"}}' > "$FT/policy.json"
chmod 600 "$FT/policy.json"

fintetherd connect --data-dir "$FT/device" \
  --read-root "$FT/read" --write-root "$FT/write" --policy-file "$FT/policy.json"
```

Expect `Owner-authenticated WSS connected`. Leave it running. The **Devices** page now shows the device online.

### 6. Connect an agent

Pick one: [Cursor](connect-an-agent.md#cursor-desktop-and-cursor-cli), [Codex CLI](connect-an-agent.md#codex-cli), or [any MCP client / curl](connect-an-agent.md#any-other-mcp-client). For the trial, use `https://localhost:8788` as the gateway address and point the agent at your test CA (each section says how). When the browser asks for a password, it is the owner password from step 3. Sign in at `/owner` before the agent's consent page. Details: [The owner password](connect-an-agent.md#the-owner-password).

### 7. Ask the agent to work

Ask your agent: *"Use the fintether tools: list my devices, then read hello.txt on my device."* It calls `list_devices`, then `call_device_tool` with `fs_read`, and gets `hello from my device`.

Then ask it to write `note.txt`. The agent receives an approval link. Open it while signed in as owner and click **Approve**. The file appears in `$FT/write`.

### Clean up

Stop both programs with Ctrl-C and delete `$FT`.

## Next: two machines, or a public server

| Step | Guide |
|---|---|
| 1. Run the gateway on a machine the device can reach. A public Linux server with a domain and certificate is one option ([gateway-setup](gateway-setup.md)); a private or self-signed CA is also fine ([standard-quickstart](standard-quickstart.md)) | [Set up the gateway](gateway-setup.md) · [standard-quickstart](standard-quickstart.md) |
| 2. Create the owner account through an SSH tunnel | [gateway-setup § 5](gateway-setup.md#5-create-the-owner-account) |
| 3. Install `fintetherd` on the device, pair it, run it in the background | [fintetherd guide](fintetherd.md) |
| 4. Add FinShield on the device (recommended) | [Use FinShield](finshield.md) |
| 5. Register and connect your agent | [Connect an agent](connect-an-agent.md) |
| 6. Approve writes, revoke access, read the audit log | [Pairing and approvals](pairing-and-approvals.md) |
| Later: update | [Updating](updating.md) |

## When something goes wrong

The most common first-time problems:

| You see | Why | Fix |
|---|---|---|
| Gateway exits with `FINTETHER_ADMIN_TOKEN must be set` | You started it without `--owner-origin`, so it tried the old developer mode | Add `--owner-origin https://your-host:port` |
| `host_mismatch` or `post_origin_missing_or_mismatch` in the gateway log | The address you used is not exactly the owner origin | Use the same scheme, host and port everywhere |
| `forwarded_header_forbidden` (403) | A reverse proxy or Cloudflare's orange cloud is in front of the gateway | Connect directly; set Cloudflare DNS to "DNS only" (grey cloud) |
| Device: TLS / certificate error | Private or test certificate | Set `FINTETHER_TLS_CA_FILE` to the CA file on `pair` and `connect` |
| `fintetherd connect` refuses the policy file | `policy.json` is readable by others | `chmod 600 policy.json` |
| Agent gets `device_offline` | `fintetherd connect` is not running | Start it again |
| Approve fails | Your password check is more than about 15 minutes old | On `/owner`, use **Verify password again** and type the same owner password. That does not create an account or change the password. Then retry |

More: [gateway-setup § Troubleshooting](gateway-setup.md#troubleshooting).
