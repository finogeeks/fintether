# Local trial: gateway, device and agent on one computer

This trial runs the whole Standard setup on one Mac or Linux computer with a throw-away test certificate. The agent is played by `curl`, so you can see every request. For the same steps across machines, see [Getting started](getting-started.md). The field-by-field reference is [Standard path](standard-path.md).

On a Mac, the gateway runs in Docker (there is no native macOS gateway binary); see the [Mac note](#on-a-mac) below. Everything else is the same.

**Standard v0.2.0** is published for production installs ([getting started](getting-started.md)). This optional one-computer trial builds from a clone of `main` so you can follow every command in one tree.

You need: Rust ([rustup](https://rustup.rs/)), `git`, `openssl`, `curl` and `python3`. Use three terminals: **gateway**, **device**, and **agent**. Run everything from the root of your clone.

## 1. Build and make a test certificate

```sh
git clone https://github.com/finogeeks/fintether.git
cd fintether
cargo build --release --locked -p fintether-server -p fintetherd -p fintether-cli --bins

export BIN="$PWD/target/release"
export FT="$HOME/fintether-trial"          # fresh, empty folder for this trial
mkdir -p -m 700 "$FT"
bash scripts/gen-test-tls.sh "$FT/tls"
```

`gen-test-tls.sh` makes a private test CA (`ca.pem`) and a certificate for `localhost` and `127.0.0.1` (`fullchain.pem`, `privkey.pem`), valid 30 days. Only programs you point at `ca.pem` trust it. Do not install it system-wide.

## 2. Start the gateway (gateway terminal)

```sh
"$BIN/fintether-gateway" \
  --owner-origin https://localhost:8788 \
  --http-bind 127.0.0.1:8788 \
  --owner-setup-bind 127.0.0.1:8790 \
  --data-dir "$FT/gateway-data" \
  --tls-cert "$FT/tls/fullchain.pem" --tls-key "$FT/tls/privkey.pem"
```

- `--owner-origin` is the exact address everyone uses. It also turns on Standard mode.
- `--http-bind` is the HTTPS listener (the name is historical). Use `0.0.0.0:8788` when other machines must reach it.
- `--owner-setup-bind` is the one-time setup page. It is plain HTTP and must stay on loopback.

## 3. One-time setup password

In a browser on this computer, open **http://127.0.0.1:8790/setup** and choose a password of at least 15 characters. The page then closes for good (HTTP 410). Until this is done, the gateway refuses every request with `owner_not_provisioned`.

This password only lets the gateway process start serving. Nothing in this trial uses it again: you do not sign in with it to grant devices, agents or commands.

## 4. Register the agent and open its sign-in page (agent terminal)

This trial uses the registration fallback (`POST /oauth/register`), because the agent runs on the gateway's own machine and its callback is a loopback address. An agent that can serve a public HTTPS metadata document uses that URL as `client_id` instead ([Connect an agent](connect-an-agent.md)).

```sh
export FT="$HOME/fintether-trial"; export O=https://localhost:8788; export CA="$FT/tls/ca.pem"
REDIR=http://127.0.0.1:9/callback

curl -sS --cacert "$CA" -X POST "$O/oauth/register" -H 'Content-Type: application/json' \
  -d "{\"client_name\":\"my-agent\",\"redirect_uris\":[\"$REDIR\"]}" | tee "$FT/client.json"
CID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["client_id"])' "$FT/client.json")

# PKCE (S256)
VERIFIER=$(openssl rand -base64 48 | tr -d '\n=' | tr '+/' '-_')
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr -d '=' | tr '+/' '-_')
AUTH="$O/oauth/authorize?response_type=code&client_id=$CID&redirect_uri=http%3A%2F%2F127.0.0.1%3A9%2Fcallback&resource=https%3A%2F%2Flocalhost%3A8788%2Fmcp&scope=fintether.device&code_challenge=$CHALLENGE&code_challenge_method=S256&state=trial"

curl -sS --cacert "$CA" "$AUTH" | sed -n 's/.*<strong><code>\([0-9A-Z-]*\)<\/code>.*/sign-in code: \1/p'
```

Registration returns a `client_id` that starts with `agent_`. The authorize request does not hand out a code yet. It returns a page with a one-time **sign-in code** (`XXXX-XXXX-XXXX-XXXX`, 10 minutes, single use). A real agent opens this URL in a browser and the page waits there. Here, the last line prints the code.

## 5. Install `fintetherd` on the device (device terminal)

Make a folder for the agent to work in, then run install in a real terminal:

```sh
export FT="$HOME/fintether-trial"; export BIN="$PWD/target/release"
mkdir -p "$FT/app" && echo "hello from my device" > "$FT/app/hello.txt"
mkdir -p -m 700 "$FT/device"
FINTETHER_TLS_CA_FILE="$FT/tls/ca.pem" "$BIN/fintetherd" install --data-dir "$FT/device"
```

Answer the prompts:

| Prompt | Answer |
|---|---|
| `Gateway address:` | `https://localhost:8788` |
| `Binding or sign-in code:` | The sign-in code from step 4 (hidden) |
| `Access: 1 workspace, 2 named commands, 3 both:` | `3` |
| `Workspace name:` / `Workspace description:` | `app_workspace` / `Build and test my app` |
| `Folders, comma-separated:` | the full path of `$FT/app` |
| `Timeout (empty for 30m):` | Enter |
| `Command name:` / `Command description:` | `read_hello` / `Print hello.txt` |
| `Command argv, comma-separated:` | `cat,hello.txt` |
| `Starting directory (empty to skip):` | the full path of `$FT/app` |
| `Timeout`, `Placeholders` | Enter |
| `Add another command? [y/N]:` | `n` |

Install then prints the workspace warning once: `in` is the starting directory, not a confinement wall; a command can still reach anything this user account can reach; FinShield, a separate product, can confine commands. Answer `yes`. It shows `Agent my-agent (agent_…) is signing in` and asks `Bind this device to that agent? [y/N]:`. Answer `yes`. You should see:

```text
Bound. Allow-list written. Run fintetherd connect to stay available.
```

`$FT/device/access.toml` now holds two `[[allow]]` entries, one per tool. Open it to see the format ([fields](standard-contract.md#allow-list-file)).

## 6. Finish the agent's sign-in (agent terminal)

The sign-in page now redirects to the agent's `redirect_uri` with an authorization code. Redeem it with the PKCE verifier:

```sh
CODE=$(curl -sS --cacert "$CA" -o /dev/null -w '%{redirect_url}' "$AUTH" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
curl -sS --cacert "$CA" -X POST "$O/oauth/token" \
  --data-urlencode grant_type=authorization_code --data-urlencode "code=$CODE" \
  --data-urlencode "client_id=$CID" --data-urlencode "redirect_uri=$REDIR" \
  --data-urlencode "code_verifier=$VERIFIER" --data-urlencode "resource=$O/mcp" > "$FT/token.json"
TOKEN=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["access_token"])' "$FT/token.json")
```

Access tokens last 1 hour; the response also carries a refresh token. Keep `token.json` private.

## 7. Connect the device (device terminal)

```sh
FINTETHER_TLS_CA_FILE="$FT/tls/ca.pem" "$BIN/fintetherd" connect --data-dir "$FT/device"
```

Leave it running. It reconnects by itself if the gateway restarts.

## 8. Call the device (agent terminal)

```sh
mcp() { curl -sS --cacert "$CA" -X POST "$O/mcp" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d "$1"; echo; }

mcp '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_devices","arguments":{}}}'
DEV=<device_id from the reply>
mcp "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"call_device_tool\",\"arguments\":{\"device_id\":\"$DEV\",\"tool\":\"read_hello\",\"args\":{}}}}"
mcp "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"call_device_tool\",\"arguments\":{\"device_id\":\"$DEV\",\"tool\":\"app_workspace\",\"args\":{\"command\":\"ls -la && echo done\"}}}}"
```

- `list_devices` returns every device registered to this agent, with `status` `online` or `offline` and the tools each device advertised.
- `call_device_tool` answers as a stream: `notifications/message` events carry stdout and stderr while the process runs, and the last event carries the result with `exit_code` (or `error_code: "timed_out"`).
- Try a name that is not in `access.toml`: the device answers `not_allowed`.

## 9. Add a second device, or sign in again

**Second device:** do not start a new `/oauth/authorize` flow or type a sign-in code on the other computer. With the agent's existing `$TOKEN`, mint a binding code (HTTP only — not MCP):

```sh
curl -sS --cacert "$CA" -X POST "$O/v1/device-binding-codes" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}'
```

On the other Mac or Linux computer, run `fintetherd install`, enter `$O` and the `binding_code` from the reply, choose access for that device, confirm the agent, then keep `fintetherd connect` running. Full walkthrough: [Add another computer](pairing-and-approvals.md#add-another-computer).

**New OAuth session (same agent, not a new device):** open a new authorize URL (repeat the PKCE lines in step 4 with a new `state`) and type its **sign-in code** into `fintetherd approve-signin --data-dir "$FT/device"` on a computer already bound to this agent — not on the machine you are adding.

## Clean up

Stop `fintetherd connect` and the gateway with Ctrl-C, then `rm -rf "$FT"`.

## On a Mac

Run the gateway in Docker instead of step 2. The image builds the gateway from this repository:

```sh
cp "$FT/tls/fullchain.pem" "$FT/tls/cert.pem"; cp "$FT/tls/privkey.pem" "$FT/tls/key.pem"
export FINTETHER_TLS_DIR="$FT/tls" FINTETHER_OWNER_ORIGIN=https://localhost:8788
docker compose -f packaging/gateway/docker-compose.yml up -d --build
```

The compose file publishes `127.0.0.1:8788` and `127.0.0.1:8790` on the Mac only (do not remap host port **8790**). Then do step 3 at `http://127.0.0.1:8790/setup` and continue with step 4. More: [gateway-setup § Docker](gateway-setup.md#run-the-gateway-in-docker-mac).

## Troubleshooting

| You see | Fix |
|---|---|
| `Request refused` and `owner_not_provisioned` in the gateway log | Do step 3 |
| `/setup` returns 410 | Setup is already done. Nothing else needs that password |
| Setup returns 410 on a fresh trial | `$FT/gateway-data` is from an earlier run. Use an empty `$FT` |
| `install` refuses with `already paired` | `$FT/device` is already bound. Use a new, empty folder |
| `install` says the agent already uses another device | Use a binding code (step 9), or `approve-signin` on the bound device |
| The sign-in page says `error=access_denied` | You answered no, or the code expired after 10 minutes. Open a new authorize URL |
| TLS errors from `fintetherd` | Put `FINTETHER_TLS_CA_FILE="$FT/tls/ca.pem"` in front of the command. There is no skip-verify option |
| `offline` from `call_device_tool` | `fintetherd connect` is not running |
