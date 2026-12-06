**English** · [简体中文](pairing-and-approvals.zh-Hans.md)

# Devices, sign-ins and revocation

Access in FinTether is decided on the device. The gateway checks who the agent is and relays calls; it has no page where you grant tools or approve calls. This page lists the everyday tasks. The full reference is [Standard path](standard-path.md) and [Standard contract](standard-contract.md).

| Who | Decides |
|---|---|
| **You, at the device** | Which agent the device is bound to, and what that agent may run there (`access.toml`) |
| **The gateway** | Whether a caller holds a valid token for a registered agent, and which devices that agent is bound to |
| **The agent** | Which bound device to call, and when |

## Bind the first device

The agent opens its sign-in page, which shows a sign-in code. On the device, run `fintetherd install`, type the gateway address and the code, choose workspace access, named commands, or both, and confirm the agent shown on the terminal. That binds the device, writes `access.toml`, and approves the agent's sign-in. Steps: [Getting started § 4](getting-started.md#4-install-fintetherd-on-the-device).

## Add another computer

The signed-in agent mints a binding code:

```http
POST /v1/device-binding-codes
Authorization: Bearer <access_token>
Content-Type: application/json

{}
```

The code (`XXXX-XXXX-XXXX-XXXX`) works once and lasts 10 minutes. Type it into `fintetherd install` on the new computer. Once an agent has a device, a sign-in code is refused on a new computer; use a binding code.

## Approve a new sign-in

When the agent signs in again (a new session, or after it lost its refresh token), its sign-in page shows a new code. On any computer already bound to that agent:

```sh
fintetherd approve-signin --data-dir ~/.fintether
```

It shows the agent and how many devices it can reach, and asks for a yes. An approved sign-in reaches all of that agent's devices, each still limited by its own `access.toml`. A device bound to a different agent cannot approve it.

## Change what a device allows

Edit `access.toml` in the device's data folder. The device reads it again on the next call. Each `[[allow]]` entry is one tool; a name that is not in the file is refused on the device, even if the gateway forwards the call. Fields: [Standard contract § Allow-list file](standard-contract.md#allow-list-file).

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
