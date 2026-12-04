**English** · [简体中文](pairing-and-approvals.zh-Hans.md)

# Pairing and approvals: who is allowed to do what

FinTether has two separate "doors", and you, the owner, hold the key to both:

1. **Device door:** a device may connect to your gateway only after you pair it.
2. **Agent door:** an agent may call tools only after you sign it in and choose its tools. Writes also need your click each time.

```
 You (owner) ── pairing code ──►  Device (fintetherd)            Device door
 You (owner) ── consent page ──►  Agent (OAuth grant: tools)     Agent door
 You (owner) ── Approve click ─►  Each write                      Per action
```

## Authorizing a device (pairing)

1. Sign in at `https://<your-gateway>/owner` with the password you chose at setup → **Devices → Create pairing code**. The code is valid for **15 minutes**, works **once**, and requires that you entered that password within the last 15 minutes. If it is older, use **Verify password again** on `/owner`. That control does not change the password.
2. On the device, run `fintetherd pair --data-dir <folder>` and enter the gateway address and code ([details](fintetherd.md#3-pair-the-device-with-your-gateway)).
3. The device shows the owner account it will belong to. Type `yes` only if it is yours.

What happens behind the scenes: the device creates its own key pair, proves it holds the code, and saves your gateway's public key ("pins" it) in `pairing.json`. From then on, `fintetherd connect` signs in with its key, checks that the gateway still holds the pinned key, and keeps a secure WebSocket open. No password or code is stored on the device.

**Remove a device** on the **Devices** page:

| Action | Effect |
|---|---|
| **Unpair** | Removes the enrollment and ends the live connection. The device can be paired again later with a new code. |
| **Revoke** | Ends the connection and permanently blocks that device key. |

Either one also blocks every agent grant for that device immediately.

## Authorizing an agent (OAuth grant)

1. **Register the agent once.** Run `scripts/register-oauth-client.sh` with your gateway address, the agent's callback address and a client ID. It asks for your owner password and prints the `client_id`. ([Connect an agent](connect-an-agent.md) gives the exact values for Cursor and Codex.)
2. **Sign in as owner in your browser first** (`https://<your-gateway>/owner`). Use the password you chose at setup. FinTether does not email it or show it again. If you used the optional terminal generator, it is `$FT/owner-password.txt`. The agent's sign-in link only works while you have an owner session. If the page says **Request refused**, sign in at `/owner`, then start the agent's sign-in again. **Verify password again** is this same password. It refreshes about 15 minutes of freshness. It is not a new password.
3. **Start sign-in from the agent.** The agent opens your gateway's consent page.
4. **On the consent page**, pick the device and type the tools this agent may use, separated by spaces, for example `fs_read` or `fs_read fs_write say_hi`. Wildcards are not accepted. Approve. The browser then opens the agent's registered callback. A new owner sign-in rotates the session, so an approval form opened before that sign-in must be started again from the agent.
5. The agent receives a token for exactly that device and those tools.

Tokens last 1 hour and the agent refreshes them automatically. After **7 days** the agent must sign in again (repeat steps 2–4).

**See and revoke grants** on `/owner/grants`. Revocation takes effect on the agent's next request.

## Approving writes

When an agent asks to write (or calls anything your policy marks `prompt`), the call does not run yet. The agent gets back `needs_approval` and an `approval_url`.

1. Open the link while signed in as owner. It shows the device, the tool and the exact arguments.
2. Click **Approve** or **Deny**. If your password check is more than about 15 minutes old, open `/owner` and use **Verify password again**. Type the same owner password. That does not change it. Then return to the approval.
3. The agent checks progress with `get_task` and gets `succeeded` with the result.

Pending approvals are also listed on your owner pages. An approval becomes stale if `policy.json` changes while it waits.

Reads that your policy allows run without an approval. So do declared commands marked `intent = "read"`; mark commands carefully.

## Checking the records

Both sides keep a hash-chained audit log. Verify they have not been altered:

```sh
fintether-cli audit-verify --audit-log /var/lib/fintether/gateway-data/owner-audit.jsonl     # gateway
fintether-cli audit-verify --audit-log ~/.local/share/fintetherd/owner-wss-audit/events.jsonl  # device
```

Each prints `{"ok":true,…}` when the chain is intact. (`execution-ledger/history.jsonl` has a different format and is not checked by this command.)
