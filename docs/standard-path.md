# Standard path

Mac and Linux. The field-by-field contract is [standard-contract.md](standard-contract.md).

The device holds the allow-list. The gateway checks who the agent is and relays calls. The owner does not open a gateway page to name commands.

## 1. Gateway

Bring up `fintether-gateway` with HTTPS. Create the operator password once on the setup page. That password runs the process. It is not how you grant commands.

## 2. Agent

The agent registers, then signs in with OAuth 2.1 and PKCE (`S256`). Resource: `https://<gateway>/mcp`. Scope: `fintether.device`.

```http
POST /oauth/register
Content-Type: application/json

{"client_name":"my-agent","redirect_uris":["http://127.0.0.1:9/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"]}
```

Discover the endpoints from `GET /.well-known/oauth-authorization-server`. A request with no valid access token is refused.

With the access token, mint a binding code:

```http
POST /v1/device-binding-codes
Authorization: Bearer <access_token>
```

The code looks like `XXXX-XXXX-XXXX-XXXX`. It lasts 10 minutes and works once. Show it to the person at the device. Do not send it anywhere else.

## 3. Device

On the Mac or Linux computer:

```sh
fintetherd install --data-dir ~/.fintether
```

The prompts are the gateway origin (`https://…`), the binding code, and one of three choices:

1. Workspace — any command line, starting in folders you name.
2. Named commands — one exact argv per entry.
3. Both.

If you pick a workspace, install prints this once and waits for yes:

> `in` is the starting directory for this shell or workspace entry, not a confinement wall. A command can still reach anything this user account can reach. FinShield, a separate product, can confine commands.

That writes `access.toml` (mode `0600`) and binds the device to the agent `client_id` shown on the terminal. A second computer uses a new code from the same agent.

Keep the device connected:

```sh
fintetherd connect --data-dir ~/.fintether
```

Edit `access.toml` on the device to add or remove entries. The next call reads the file again.

## 4. Work

`list_devices` returns every device registered to this agent, including offline ones (`status` is `online` or `offline`). `call_device_tool` names one `device_id` and one allow-list `name`.

A workspace call passes `args.command` and, optionally, `args.cwd` set to one of that entry's `in` paths. A named command passes the placeholders declared in `args`.

stdout and stderr stream while the process runs. The final result includes `exit_code`, or `error_code: "timed_out"` when the entry's `timeout` (default `30m`) is reached. A name that is not in the file comes back as `not_allowed`. A device that was never bound to this agent comes back as `unbound`.

To stop using a device from the agent side:

```http
POST /v1/device-binds/revoke
Authorization: Bearer <access_token>

{"device_id":"<id>"}
```

That removes the directory row. It does not add commands. Widening the allow-list is done on the device.
