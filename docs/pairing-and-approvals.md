**English** · [简体中文](pairing-and-approvals.zh-Hans.md)

# Devices, sign-ins and revocation

Access in FinTether is decided on the device. The gateway checks who the agent is and relays calls; it has no page where you grant tools or approve calls. This page lists the everyday tasks. The full reference is [Standard path](standard-path.md) and [Standard contract](standard-contract.md).

| Who | Decides |
|---|---|
| **You, at the device** | Which agent the device is bound to, and what that agent may run there (`access.toml`) |
| **The gateway** | Whether a caller holds a valid token for a registered agent, and which devices that agent is bound to |
| **The agent** | Which bound device to call, and when |

## Bind the first device

Start the agent's sign-in so the gateway can show a one-time sign-in code (`XXXX-XXXX-XXXX-XXXX`). On the Mac or Linux computer, run `fintetherd install`, enter the gateway address and that sign-in code, choose workspace folders, named commands, or both, and confirm the agent shown on the terminal. Finishing install is what completes the sign-in. Steps: [Getting started § 4](getting-started.md#4-install-fintetherd-on-the-device).

Leave the sign-in page open while you install. The code expires in **10 minutes**. While the page stays open, finish **`fintetherd install` within about one minute** — a separate, shorter window (Hermes and other OAuth clients are especially timing-sensitive).

## Add another computer

After the agent already has at least one device, **do not start a new agent sign-in** and **do not type a sign-in code on the new computer**. A sign-in code is refused there once the agent has a device. Adding a computer uses a **binding code** instead.

Minting a binding code is **not** an MCP tool. The gateway's MCP surface exposes only `list_devices` and `call_device_tool`. Do not ask the agent in chat to mint a code.

From any request authenticated with that agent's access token (from the earlier sign-in), mint the code:

```sh
curl -sS --cacert /path/to/ca.pem -X POST "https://<gateway>/v1/device-binding-codes" \
  -H "Authorization: Bearer <access_token>" -H 'Content-Type: application/json' -d '{}'
```

(Add `--cacert` only for a private or test CA.) The JSON reply includes `binding_code` in the form `XXXX-XXXX-XXXX-XXXX`. It works once and lasts **10 minutes**.

**Where the token comes from:** if you followed the [local trial](standard-quickstart.md), use `$TOKEN` from the OAuth exchange in that guide. If the agent signed in through an MCP client, that client holds the access token; minting is still this same HTTP call with `Authorization: Bearer`, not a prompt in MCP chat.

**On the new computer:**

1. Install `fintetherd` if needed ([install script](getting-started.md#1-install)).
2. Run `fintetherd install` (optionally `--data-dir` and `--name`).
3. Enter the **gateway address** and the **binding code** (not a sign-in code).
4. Choose workspace access, named commands, or both — this device gets its own `access.toml`.
5. Confirm the agent when prompted.
6. Keep `fintetherd connect` running on that computer.

Each bound device keeps its own allow-list. The same agent can call any of them with `list_devices` and `call_device_tool`.

## Approve a new sign-in

**Not for adding a device.** `fintetherd approve-signin` is only when the **same agent** needs a **new sign-in** (a new OAuth session, or after it lost its refresh token). Run it on a computer **already bound** to that agent — not on a fresh computer you are adding.

When that happens, the agent's sign-in page shows a new sign-in code. On any computer already bound to that agent:

```sh
fintetherd approve-signin --data-dir ~/.fintether
```

It shows the agent and how many devices it can reach, and asks for a yes. An approved sign-in reaches all of that agent's devices, each still limited by its own `access.toml`. A device bound to a different agent cannot approve it.

## Change what a device allows

Edit `access.toml` in the device's data folder, then run `fintetherd approve-access --data-dir <folder>` at a terminal on that device. It shows what each entry allows and asks for a yes. Until you approve, the device refuses every call with `access_file_changed`, so an edit you did not make cannot take effect by itself. Each `[[allow]]` entry is one tool; a name that is not in the file is refused on the device, even if the gateway forwards the call. Fields: [Standard contract § Allow-list file](standard-contract.md#allow-list-file).

Listed entries run when called, including while you are away. There is no approval step on the gateway.

## Stop an agent using a device

From the agent side:

```http
POST /v1/device-binds/revoke
Authorization: Bearer <access_token>
Content-Type: application/json

{"device_id":"<id>"}
```

That removes the bind from the gateway's directory. Calls to that device then return `unbound`. On the device, you can also stop `fintetherd connect`, or remove entries from `access.toml`.

Binding a different agent, or pointing the device at another gateway, means installing again with a new, empty `--data-dir`.
