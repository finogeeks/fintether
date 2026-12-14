# Set up FinTether for the person you work with

You are a coding agent with a shell, and the person is in this chat. FinTether is a **remote control used by an AI agent**: it lets an agent running somewhere else (the cloud, a server, another laptop) reach the files, tools, and screen on the person's own computer. It is not a phone or browser "remote control" that lets a human steer a vendor coding session. This repository, `finogeeks/fintether`, is public. Ordinary setup installs **published v0.4.0 binaries** from the release and does **not** need a Rust toolchain.

FinTether has two programs, often on different machines:

- **Gateway** (`fintether-gateway`): Linux binary (x64 or arm64), or **Docker on a Mac**. There is no native macOS gateway binary. A public domain and a TLS certificate from a public CA are **not** required; a private or self-signed CA is fine.
- **Device daemon** (`fintetherd`): on the Mac or Linux computer whose files and tools the remote agent will use. **Windows is not part of Standard yet.**

This file routes you to the right setup skill for the machine you are on. Follow the steps in order, and run each **Check** before moving on. The human overview of the same path is `docs/agent-setup.md` in this repository; it is written for the person, not for you.

**This setup cannot finish unattended.** The person chooses the gateway's setup password, and on each device the person runs `fintetherd install` in a real terminal, types the code, and chooses what the remote agent may run. Plan for those stops.

**Check you have all of it.** This file has eight numbered steps, and its last line is `End of setup file.` If you see fewer steps or no such line, you were given a summary or a truncated copy. Do not start. Fetch the exact file with `curl -fsSL https://raw.githubusercontent.com/finogeeks/fintether/main/docs/agent-install.md` and read all of it.

## Rules for you

- Pin `FINTETHER_VERSION=0.4.0` and the script tag `v0.4.0`. Do not invent another version, command, or platform, and do not build from source for ordinary setup.
- Never type, paste, or pass a sign-in code or a binding code for the person. `fintetherd install` and `fintetherd approve-signin` read the code only from a real terminal and refuse it on the command line or in the environment; that is on purpose.
- Never answer the `fintetherd install` prompts for the person, including the access choice, the workspace warning, and `Bind this device to that agent? [y/N]`.
- Never choose, print, or store the gateway setup password for the person, or write it to a file they did not ask for.
- Never mint a binding code through MCP chat. Minting is an HTTP call, `POST /v1/device-binding-codes`, with the agent's access token.
- Never set any `FINTETHER_INSECURE_*` variable, and never turn off certificate checks.
- Never run `sudo`, `ufw`, `certbot`, or `xattr` silently, and do not install Docker or any other system tool without asking. Print the exact command and wait for the person.
- Never publish the gateway setup port 8790 on anything but loopback, remap it to another host port, or put a reverse proxy (nginx, Caddy, Traefik, Cloudflare orange cloud) in front of the gateway.
- Never overwrite an existing `/etc/fintether/gateway.env`, TLS files, a data folder that already has `pairing.json`, or another install's files, unless the person asked.
- Never omit `--data-dir` from a `fintetherd` command.
- Never print `pairing.json` (it holds the device token), access tokens, passwords, or private keys. Never write, copy, or delete `access.approved`.
- Do not silently edit shell profiles (`~/.bashrc`, `~/.zshrc`, `~/.profile`), LaunchAgents, systemd units, or agent/IDE config files. Ask first and show the exact change.
- On any error or failed check, stop that step and show the person the exact command output (with secret values redacted). Do not work around a failure or skip a step.
- Do not rely on `cd` persisting between shell calls; pass explicit paths or chain commands inside one shell invocation.
- FinShield is optional. Do not install it unless the person asks.

---

## 1. Ask the person, all at once

Ask these questions together before changing anything:

1. **Which machine am I on, and what should run here?** Gateway (Linux, or a Mac with Docker), device (Mac or Linux, running the device daemon `fintetherd`), or both on this same computer? If this is a Windows computer, say that Windows is not part of Standard yet and stop.
2. **Gateway origin:** the `https://<host>:<port>` address devices and agents will use (for example `https://gw.example.com:8788`, `https://192.168.1.20:8788`, or `https://localhost:8788`). For a private CA, also ask where its `ca.pem` is, or whether it still needs to be created.
3. **Is the gateway already running?** If yes, ask for its origin and `ca.pem` path and skip the gateway steps.
4. **For a device:** is this the **first** computer bound to the remote agent, or a **second or later** computer for an agent that already has a device? And should you also help them decide what the remote agent may run (`access.toml`)?
5. **Data folder:** use the default (`$HOME/.fintether` on a device), or an isolated trial folder?

If the person only wants to change what the remote agent may run on a device that is already bound, go straight to step 6.

---

## 2. Check this machine (non-mutating)

Run checks that do not change the machine:

```sh
uname -s
uname -m
command -v fintether-gateway fintetherd docker curl openssl || true
docker version --format '{{.Server.Version}}' 2>/dev/null || true
fintetherd --version 2>/dev/null || true
ls -ld /etc/fintether /var/lib/fintether "$HOME/.fintether" 2>/dev/null || true
```

**Check:**
- The OS and role agree. Gateway on Linux: install the Linux binary. Gateway on macOS: use Docker; if Docker is missing or not running, tell the person and ask before installing or starting it. Device on macOS or Linux: fine. Device on Windows: stop.
- Note any existing gateway, device daemon, config, or data folder. Do not overwrite them; ask the person whether this is a new install, a repair, or an update.

---

## 3. Load the matching skill and read all of it

Fetch the skill for this machine's role and **read all of it** before running any install command. If the repository is already checked out here, you may read the same file from the checkout instead.

| This machine's role | Fetch |
|---|---|
| Gateway | `curl -fsSL https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintether-gateway-setup/SKILL.md` |
| Device daemon | `curl -fsSL https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-setup/SKILL.md` |
| Device access (`access.toml`) | `curl -fsSL https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-access/SKILL.md` |

**Check:** The skill's last section is present (`## Next` for the gateway skill, `## Rollback` for the two device skills). If it looks cut off, fetch it again. If this file and a skill ever differ on a command, follow the skill and tell the person about the difference. The **Rules for you** above always apply.

If this computer is both gateway and device, do the gateway first (step 4), then the device daemon (step 5).

---

## 4. Gateway (Linux binary, or Docker on a Mac)

Follow `skills/fintether-gateway-setup/SKILL.md`. The order:

1. **Install.** Linux: on the [v0.4.0 release](https://github.com/finogeeks/fintether/releases/tag/v0.4.0), download `install-gateway.sh` and `SHA256SUMS`, verify the script's line in `SHA256SUMS`, and let the person read the script; then print `sudo env FINTETHER_VERSION=0.4.0 sh install-gateway.sh` and wait for the person before running it. Mac: `docker load` the release image `fintether-gateway-v0.4.0-linux-amd64.docker.tar` (or arm64 on Apple silicon). Do not use `docker compose … --build` for ordinary setup; it compiles inside Docker and needs the repository checked out.
2. **TLS.** Pick with the person: a private CA for a LAN name, an IP, or `localhost` (a private or self-signed CA is fine), or Let's Encrypt for a public domain, which the person sets up with certbot. The certificate's name must match the host in the origin.
3. **Data folder.** A private, absolute folder, for example `/var/lib/fintether/gateway-data` for a service or `$HOME/fintether-agent/gateway-data` (mode `0700`) for a trial.
4. **Start.** On Linux, start `fintether-gateway` with `--owner-origin`, `--http-bind` (`127.0.0.1:8788` when the device is this same machine, otherwise `0.0.0.0:8788`), `--owner-setup-bind 127.0.0.1:8790`, `--data-dir`, `--tls-cert`, and `--tls-key`, using the exact command in the skill. On a Mac, use the skill's `docker run` with `127.0.0.1:8790:8790`. For a service, print the systemd unit and wait for the person.
5. **Stop for the setup password.** Until setup is done, the gateway refuses every HTTPS request (`owner_not_provisioned`). The **person** opens `http://127.0.0.1:8790/setup` on the gateway machine (through `ssh -L 127.0.0.1:8790:127.0.0.1:8790 user@gateway-host` if it is remote) and chooses a password of at least 15 characters. Do not choose or type it for them.
6. **Verify.** Run `scripts/fintether-gateway-verify.sh` as the skill shows (with `FINTETHER_TLS_CA_FILE` for a private CA), or `curl` the origin's `/.well-known/oauth-protected-resource` with the CA file.

**Check:** The gateway serves: the check returns JSON with `"resource":"https://<gateway>/mcp"`. Give the person the origin and, for a private CA, the `ca.pem` location. The next step happens on the device, and the remote agent's connection to `https://<gateway>/mcp` is described in `docs/connect-an-agent.md`.

---

## 5. Device daemon (`fintetherd`, macOS or Linux)

Follow `skills/fintetherd-setup/SKILL.md`. The order:

1. **Install** the v0.4.0 release:

   ```sh
   VER=0.4.0
   curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
   ```

2. **Data folder.** Create it with mode `700` and always pass `--data-dir`:

   ```sh
   export FINTETHER_DATA_DIR="${FINTETHER_DATA_DIR:-$HOME/.fintether}"
   mkdir -p -m 700 "$FINTETHER_DATA_DIR"
   ```

   If the folder already has `pairing.json`, stop and ask the person before reusing it.
3. **Decide access first.** Load `skills/fintetherd-access/SKILL.md` and interview the person before install (step 6), so they know whether to choose workspace (`1`), named commands (`2`), or both (`3`).
4. **Get the right code ready, without handling it.**
   - **First device:** the person points the remote agent at `https://<gateway>/mcp` and starts sign-in, so the sign-in page shows a one-time **sign-in code** (valid 10 minutes). They leave the page open and should finish install within about one minute while it stays open.
   - **Second or later device:** do **not** start a new sign-in or use a sign-in code. A **binding code** is minted with HTTP `POST /v1/device-binding-codes` and the agent's access token (not MCP chat). You do not need to see the code.
5. **Stop: the person runs install.** Tell the person to run this in a real terminal on the device (SSH is fine), adding `FINTETHER_TLS_CA_FILE=/path/to/ca.pem` in front for a private CA:

   ```sh
   fintetherd install --data-dir "$FINTETHER_DATA_DIR"
   ```

   They type the gateway address and the code, choose access, and confirm the bind. Resume only after it prints `Bound. Allow-list written.`. If install says the agent already uses another device, a sign-in code was used on a second computer; it needs a binding code instead.
6. **Connect.** Keep the device daemon connected:

   ```sh
   fintetherd connect --data-dir "$FINTETHER_DATA_DIR"
   ```

   For a background service, print the systemd user unit or launchd plist from `docs/fintetherd.md` and wait for the person to install it.
7. **Verify.** `access.toml` and `pairing.json` exist in the data folder (mode `0600`); list them, do not print `pairing.json`. Then the person's remote agent calls `list_devices` and sees this device with `status: online`.

A **new OAuth session for the same agent** (not a new device) is approved by the person with `fintetherd approve-signin --data-dir "$FINTETHER_DATA_DIR"` on a computer already bound to that agent.

---

## 6. Device access (`access.toml`)

Follow `skills/fintetherd-access/SKILL.md`, before install and whenever the person wants to change what the remote agent may run.

- Interview the person in plain words: which jobs, which folders, which exact commands, and whether open-ended shell access is really needed. Recommend the narrowest option that does the job: named commands over workspace when they can name fixed commands.
- Explain honestly that `in` on a workspace entry is a starting directory, not a confinement wall. FinShield is an optional, separate product that can confine commands.
- Use only the fields the parser accepts, and keep the file mode `0600`.
- **Changing an existing file:** read it, draft the full new file or a diff, explain what widens and what narrows access, and **stop**. Write it only after the person explicitly says yes, and back up the old file first (mode `0600`). Then the **person** runs `fintetherd approve-access --data-dir <dir>` in their own terminal and answers the prompt. Until they do, calls return `access_file_changed`.
- Never widen access for yourself, and never edit `access.toml` through FinTether's own `call_device_tool`.

**Check:** After approval, an allowed tool call succeeds and a name that is not in `access.toml` returns `error_code: "not_allowed"`.

---

## 7. If something must be undone

Stop only the processes or container this setup started. Remove only folders this setup created, and only after the person confirms. Do not delete `/var/lib/fintether` or another user's data unless this install created them and the person intends a full uninstall. To undo an `access.toml` change, restore its backup (mode `0600`).

---

## 8. Final report

Report to the person:

- Which machine and role you worked on, and its OS and architecture.
- Which skill files you fetched and read in full.
- Gateway: installed from the v0.4.0 release (Linux binary, or Docker image on a Mac), the origin, the TLS choice (private CA or public CA) and the `ca.pem` location, whether the setup password step is done, and the verify result.
- Device daemon: version installed, the data folder, whether `fintetherd install` was completed by the person, whether `fintetherd connect` is running (foreground or service), and whether `list_devices` shows the device `online`.
- Device access: the access choice (workspace, named commands, or both), and whether any later edit is waiting for `fintetherd approve-access`.
- Anything still waiting on the person, and any command you printed but did not run.
- Never include codes, passwords, tokens, or the contents of `pairing.json`.

End of setup file.
