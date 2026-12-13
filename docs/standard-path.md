# Standard path

Mac and Linux. The field-by-field contract is [standard-contract.md](standard-contract.md).

The device holds the allow-list. The gateway checks who the agent is and relays calls. The owner does not open a gateway page to name commands.

## 1. Gateway

Bring up `fintether-gateway` with HTTPS. Create the operator password once on the setup page. That password runs the process. It is not how you grant commands.

## 2. Agent

Sign in with OAuth 2.1 and PKCE (`S256`). Resource: `https://<gateway>/mcp`. Scope: `fintether.device`.

**When the agent can publish a public HTTPS metadata document (preferred):** use that document URL as `client_id`. The gateway fetches it during `/oauth/authorize`. No `POST /oauth/register` is required.

**Otherwise (fallback):** register with dynamic client registration:

```http
POST /oauth/register
Content-Type: application/json

{"client_name":"my-agent","redirect_uris":["http://127.0.0.1:9/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"]}
```

Discover both `client_id_metadata_document_supported` and `registration_endpoint` from `GET /.well-known/oauth-authorization-server`. A request with no valid access token is refused.

Open the authorization URL (`/oauth/authorize` with `client_id`, `redirect_uri`, `resource`, `scope`, `code_challenge`, `code_challenge_method=S256`, `state`) in a browser. The gateway does not hand out a code yet. The page shows a sign-in code like `XXXX-XXXX-XXXX-XXXX` and waits. The device owner approves the sign-in on a device (step 3). The page then continues to your `redirect_uri` with `code`, and you redeem it at `POST /oauth/token` with your PKCE verifier. If the owner says no, or the code expires after 10 minutes, the redirect carries `error=access_denied`.

To add another computer later, mint a binding code with the access token:

```http
POST /v1/device-binding-codes
Authorization: Bearer <access_token>
Content-Type: application/json

{}
```

The code looks like `XXXX-XXXX-XXXX-XXXX`. It lasts 10 minutes and works once. Show it to the person at the device. Do not send it anywhere else.

## 3. Device

On the Mac or Linux computer:

```sh
fintetherd install --data-dir ~/.fintether
# optional: fintetherd install --data-dir ~/.fintether --name "Office Mac"
```

The prompts are the gateway origin (`https://…`), a **display name** for this computer (or pass `--name`; required without a TTY), the code (the sign-in code from the agent's page for its first device, or a binding code), and one of three choices:

1. Workspace — any command line, starting in folders you name.
2. Named commands — one exact argv per entry.
3. Both.

If you pick a workspace, install prints this once and waits for yes:

> `in` is the starting directory for this shell or workspace entry, not a confinement wall. A command can still reach anything this user account can reach. FinShield, a separate product, can confine commands.

That writes `access.toml` (mode `0600`) and binds the device to the agent shown on the terminal. With a sign-in code, the terminal says the agent is signing in; say yes only if you started that sign-in. A yes also lets the agent's page continue. A second computer uses a binding code from the same agent.

Once the agent has a device, a sign-in code is refused on a new computer. When the agent signs in again (a new session, or after its refresh token is lost), approve it on a computer that is already bound:

```sh
fintetherd approve-signin --data-dir ~/.fintether
```

It asks for the sign-in code, shows the agent and how many devices it can reach, and waits for yes. An approved sign-in reaches all of that agent's devices, each within its own `access.toml`.

Keep the device connected:

```sh
fintetherd connect --data-dir ~/.fintether
```

To confine commands with [FinShield](finshield.md), start it this way instead. It refuses to start if FinShield cannot confine a test command:

```sh
fintetherd connect --data-dir ~/.fintether --execution-backend finsafe --finsafe-bin ~/.local/finshield/finsafe
```

Edit `access.toml` on the device to add or remove entries, then approve the edit at a terminal:

```sh
fintetherd approve-access --data-dir ~/.fintether
```

It shows what each entry allows and waits for yes. Until then every call is refused with `access_file_changed`, and nothing runs. A running `connect` picks the approval up within a few seconds.

## 4. Work

`list_devices` returns every device registered to this agent, including offline ones (`status` is `online` or `offline`). `call_device_tool` names one `device_id` and one allow-list `name`, or `{entry}_{action}` for a computer-use entry.

A workspace call passes `args.command` and, optionally, `args.cwd` set to one of that entry's `in` paths. A named command passes the placeholders declared in `args`. A computer-use call passes one allowed action (`screenshot`, `click`, `type`, or `key`) and that action's fields. The agent does not choose the program and does not pass a shell command. Add that entry by editing `access.toml`; `install` does not write it. One call runs one action and then stops the program. A screenshot comes back as an image. `DISPLAY` is passed only when the entry lists it in `env`. Computer use is not run through FinShield: with the FinShield flag those calls return `confinement_failed` and start nothing. Details: [Standard contract § Computer use](standard-contract.md#computer-use). Install and call [usecomputer](https://github.com/remorses/usecomputer) or [open-computer-use](https://github.com/opensymph/open-computer-use): [Remote computer use](computer-use.md).

stdout and stderr stream while the process runs. The final result includes `exit_code`, or `error_code: "timed_out"` when the entry's `timeout` (default `30m`) is reached. When the command exits or times out, the device also stops any background processes it started. A name that is not in the file comes back as `not_allowed`. A device that was never bound to this agent comes back as `unbound`. Arguments that do not fit the entry come back as `invalid_args`, an unreadable `access.toml` as `access_file_invalid`, and one that changed since the owner approved it as `access_file_changed`.

Each tool in `list_devices` has `confined`. `true` means the device runs it through FinShield; `network` then says whether it has network access. A computer-use tool has `computer: true`, `confined: false` and `finshield: "unverified"`. A call the device cannot confine comes back as `confinement_failed`. An image larger than 8 MiB comes back as `image_limit`.

If you stop waiting for a call (close the request or the event stream), the device stops the command and everything it started.

To stop using a device from the agent side:

```http
POST /v1/device-binds/revoke
Authorization: Bearer <access_token>
Content-Type: application/json

{"device_id":"<id>"}
```

That removes the directory row. A call that is running on that device is stopped and comes back as `revoked`. It does not add commands. Widening the allow-list is done on the device.
