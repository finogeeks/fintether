**English** · [简体中文](coding-agents.zh-Hans.md)

# Use FinTether with coding agents: dsh, Codex, Hermes, OpenCode, pi

This page shows how to point five terminal coding agents at a FinTether gateway's MCP endpoint, and what each one needed in our tests. It builds on [Connect an agent](connect-an-agent.md). Read that page first for registering a client, the sign-in you approve on a device, and the two gateway tools.

Every agent here talks to the same address, `https://<your-gateway>/mcp`. It can run on the gateway machine, on the device, or on any other computer that can reach the gateway. The model provider is your choice. Any OpenAI-compatible endpoint works the same way, and the snippets use placeholders.

## What was tested

Tested on 2026-12-06 against an earlier gateway build (commit `b09f7b1`), before the device allow-list (`access.toml`) and the device-approved sign-in. The gateway, one device, and the agent ran on one Linux x86_64 machine with a private test CA and certificate checks on. The model provider was an OpenAI-compatible endpoint (TeleAI `Xing4.1-Preview`). Each agent ran one headless prompt that listed devices and called one device tool, authenticated with a 1-hour **static bearer** token (see [Authentication](#authentication)). The client settings below are what each agent needed to reach the gateway's MCP endpoint for those **static-bearer** runs. These runs have not been repeated against current `main`.

Separately, **v0.2.0 default-CIMD OAuth QA** on a Mac Docker gateway used **Hermes v0.21.0** (OAuth sign-in + `fintetherd install`); that path is not covered by the table below.

| Agent | Version tested | Install | Result |
|---|---|---|---|
| dsh (DeepSeek Harness) | `@deepseek-ai/dsh` 0.2.2-rc.5 | `npm install -g @deepseek-ai/dsh` | Pass |
| Codex CLI | `@openai/codex` 0.174.0 | `npm install -g @openai/codex` | Pass, with the settings in [Codex](#codex-cli) |
| Hermes Agent (Nous Research) | v0.23.6 | official `install.sh` | Pass, with the header in [Hermes](#hermes-agent) |
| OpenCode | `opencode-ai` 1.19.6 | `npm install -g opencode-ai` | Pass |
| pi coding agent | `@earendil-works/pi-coding-agent` 1.8.0 | `npm install -g @earendil-works/pi-coding-agent` | Pass |

`@mariozechner/pi-coding-agent` is deprecated on npm in favour of `@earendil-works/pi-coding-agent`. pi has built-in MCP support since Pi 1.0, so it needs no adapter.

## Authentication

**OAuth (preferred for daily use).** The gateway supports OAuth 2.1 authorization code with PKCE, `scope=fintether.device`, and `resource=https://<your-gateway>/mcp`. Give each agent a client ID once: a public HTTPS metadata URL where the agent supports it, otherwise register with `POST /oauth/register` ([Connect an agent, step 1](connect-an-agent.md#step-1-give-the-agent-a-client-id)). Set that client ID and the exact callback in the agent's config, or use `auth: oauth` where the harness performs DCR for you. The sign-in page shows a one-time code that you approve on a device ([Connect an agent, step 2](connect-an-agent.md#step-2-sign-in)); finish `fintetherd install` within about one minute while the page stays open. **Hermes** with default CIMD on a Mac Docker gateway was exercised end to end in QA against v0.2.0 (OAuth + device install); the other agents' OAuth blocks on this page are still **untested** here against device-approved sign-in.

**Static bearer (tested here, testing only).** Agents that cannot do OAuth, or headless test runs, can send `Authorization: Bearer <access_token>`. Get a token through the OAuth flow once (the curl steps in the [Local trial](standard-quickstart.md#6-finish-the-agents-sign-in-agent-terminal) show every request). Access tokens expire after **1 hour**, so mint a new one before each run. Keep the token in an environment variable such as `FINTETHER_MCP_TOKEN`. Never write it into a config file, and never paste it into chat. Every snippet below reads it from the environment at launch.

What the agent can run on a device is that device's `access.toml`. Keep it to what the agent needs.

## Private or test CA

Leave certificate checks on. Point each runtime at your CA instead:

| Agent | Runtime | What worked |
|---|---|---|
| dsh, OpenCode, pi | Node.js / Bun | `NODE_EXTRA_CA_CERTS=/path/to/ca.pem` (OpenCode and pi also accepted `SSL_CERT_FILE`) |
| Codex | Rust | `SSL_CERT_FILE=/path/to/bundle.pem`, a file with your system CA bundle **plus** your CA |
| Hermes | Python | `ssl_verify: /path/to/ca.pem` on the MCP server entry |

With no CA setting, the connection fails, which is what should happen.

## Quick check prompt

Use the same prompt for every agent:

```text
Use the fintether MCP tools only. First list_devices. Then call call_device_tool on my device
with tool read_hello and args {}. Reply with the exact output in quotes and stop.
```

This assumes a `read_hello` entry in the device's `access.toml` ([First task](first-task.md)). A pass shows a `list_devices` call, then a `call_device_tool` call with `read_hello`, and a reply that quotes the output exactly.

## dsh

dsh reads profile patches in YAML. Add the model provider and the MCP client to the profile you run (the headless profile for scripted runs), for example `~/.dsh/profiles/headless/cordis.patch.yml`:

```yaml
- id: llm-pi-ai
  config:
    providers:
      myprovider:
        apiKeyEnv: LLM_API_KEY            # key comes from the environment
        api: openai-completions
        baseURL: https://llm.example.com/v1
        models:
          - id: <model>
            name: <model>
- id: agent-default-model
  config:
    provider: myprovider
    model: <model>
- insert:
    - id: mcp-fintether
      name: '@deepseek-ai/dsh-mcp-client'
      config:
        serverName: fintether
        transport: streamable-http
        url: https://<your-gateway>/mcp
        headers:
          Authorization: !!js '`Bearer ${process.env.FINTETHER_MCP_TOKEN}`'
        failOnStartupError: true
```

Run: `NODE_EXTRA_CA_CERTS=/path/to/ca.pem dsh --profile headless --approval-policy never "<prompt>"`

Notes: tools appear as `mcp__fintether__list_devices` and `mcp__fintether__call_device_tool`. With a reasoning model, give it enough output tokens. If the limit is small, reasoning can use all of it and the reply comes back empty. In our test dsh needed at least 2048.

## Codex CLI

`~/.codex/config.toml`:

```toml
model = "<model>"
model_provider = "myprovider"
web_search = "disabled"          # see notes
developer_instructions = "Each MCP tool result arrives as a 'Wall time ... Output:' line followed by a separate text item. That following item is the tool result; do not treat the result as empty."

[model_providers.myprovider]
name = "My provider"
base_url = "https://llm.example.com/v1"
env_key = "LLM_API_KEY"
wire_api = "responses"

[mcp_servers.fintether]
url = "https://<your-gateway>/mcp"
bearer_token_env_var = "FINTETHER_MCP_TOKEN"
default_tools_approval_mode = "auto"
```

For OAuth instead of a static bearer, drop `bearer_token_env_var` and use the `scopes` and `[mcp_servers.fintether.oauth]` block from [connect-an-agent](connect-an-agent.md#codex-cli).

Headless test run:

```sh
SSL_CERT_FILE=/path/to/bundle.pem codex exec --skip-git-repo-check --ephemeral \
  --dangerously-bypass-approvals-and-sandbox "<prompt>"
```

Notes:

- **`wire_api = "responses"`**: Codex 0.174 no longer supports `wire_api = "chat"`. Your provider must offer `/v1/responses`.
- **`web_search = "disabled"`**: Codex adds its built-in `web_search` tool by default. Providers that do not support it reject the request.
- **Approval:** under `approval_policy = "never"` (the `codex exec` default), Codex refused every MCP call ("MCP tool call requires approval, but approval policy is never"), even with `default_tools_approval_mode = "auto"`. Only `--dangerously-bypass-approvals-and-sandbox` let the calls run. That flag also turns off Codex's command sandbox, so use it only for scripted tests in a disposable environment, not as a default. Each device's `access.toml` still applies.
- **Empty tool output:** Codex sends each MCP result as two items, `Wall time: … Output:` followed by the data. With the tested model, 4 of 6 replays of the same request read that as an empty result, and the agent kept retrying. The `developer_instructions` line above fixed it (2 of 2 runs passed). Other models may not need it.
- If the model makes up a `call_id`, use only a UUID or leave it out. A call with a non-UUID `call_id` was refused with `authorization_ended`.

## Hermes Agent

### OAuth (Standard, recommended)

`~/.hermes/config.yaml`:

```yaml
model:
  default: <model>
  provider: myprovider
providers:
  myprovider:
    api: https://llm.example.com/v1
    key_env: LLM_API_KEY
    transport: chat_completions
mcp_servers:
  fintether:
    url: https://<your-gateway>/mcp
    auth: oauth
    headers:
      MCP-Protocol-Version: "2025-06-18"    # required, see notes
    ssl_verify: /path/to/ca.pem
```

Sign in from Hermes (`hermes mcp login fintether` or your usual OAuth flow). When the gateway sign-in page shows a code, run `fintetherd install` on the device and finish within about one minute while the page stays open. Do **not** add `cimd: false` unless you have a separate compatibility reason; v0.2.0 supports Hermes's default CIMD/DCR behavior.

Check: `hermes mcp test fintether` should list the gateway's tools after login. Run: `hermes chat --oneshot -q "<prompt>"` (add `--format stream-json` to see tool calls).

### Static bearer (testing only)

For headless runs, you can keep a bearer header instead of `auth: oauth`:

```yaml
mcp_servers:
  fintether:
    url: https://<your-gateway>/mcp
    headers:
      Authorization: "Bearer ${FINTETHER_MCP_TOKEN}"
      MCP-Protocol-Version: "2025-06-18"
    ssl_verify: /path/to/ca.pem
```

Notes:

- **`MCP-Protocol-Version` header:** Hermes sends `MCP-Protocol-Version: 2025-11-25` on its first request. The gateway accepts only `2025-06-18`, `2025-03-26` and `2024-11-05`, so without the header line the connection fails with `unsupported_protocol_version`. A header you set in the config takes the place of Hermes's default.
- With OAuth, Hermes performs DCR; you do not need to register `client_id` by hand unless you choose to.
- Hermes resolves `${VAR}` in `headers` when it connects (static bearer only).
- Hermes may call `tool_search` / `tool_describe` before it calls the FinTether tools. That is normal.

## OpenCode

`~/.config/opencode/opencode.json` (1.19.x config format):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "model": "myprovider/<model>",
  "provider": {
    "myprovider": {
      "npm": "@ai-sdk/openai-compatible",
      "options": { "baseURL": "https://llm.example.com/v1", "apiKey": "{env:LLM_API_KEY}" },
      "models": { "<model>": {} }
    }
  },
  "mcp": {
    "fintether": {
      "type": "remote",
      "url": "https://<your-gateway>/mcp",
      "oauth": false,
      "headers": { "Authorization": "Bearer {env:FINTETHER_MCP_TOKEN}" }
    }
  }
}
```

Check: `opencode mcp list` shows `fintether connected`. Run: `opencode run -m myprovider/<model> "<prompt>"` (add `--format json` to see tool calls).

Notes: `"oauth": false` turns off OpenCode's automatic OAuth attempt for a header token. For OAuth instead, remove `oauth` and `headers`, set the pre-registered client ID in the server's `oauth` settings, and sign in from `/mcps` (not yet tested with FinTether). Newer OpenCode docs use `providers` and `mcp.servers`. Use whichever form your version accepts. Tools appear as `fintether_list_devices` and `fintether_call_device_tool`.

## pi coding agent

`~/.pi/agent/models.json`:

```json
{
  "providers": {
    "myprovider": {
      "baseUrl": "https://llm.example.com/v1",
      "api": "openai-completions",
      "apiKey": "$LLM_API_KEY",
      "models": [{ "id": "<model>", "maxTokens": 8192 }]
    }
  }
}
```

`~/.pi/agent/mcp.json`:

```json
{
  "mcpServers": {
    "fintether": {
      "url": "https://<your-gateway>/mcp",
      "headers": { "Authorization": "Bearer ${FINTETHER_MCP_TOKEN}" }
    }
  }
}
```

Check: `pi mcp list` shows `fintether: connected`. Run: `pi --no-session --model myprovider/<model> -p "<prompt>"` (add `--mode json` to see tool calls).

Notes: by default pi exposes MCP tools through its `codemode` tool, so the model writes a short script that calls `tools.mcp__fintether__list_devices(...)`. In our run the model first passed an argument at the top level and got a schema error, then read the schema and nested it under `args`. Keep the credentialed server in the user-level `~/.pi/agent/mcp.json`, not in a project's `.pi/mcp.json`.

## Troubleshooting

| Symptom | Agent | Fix |
|---|---|---|
| `unsupported_protocol_version` at connect | Hermes | Add the `MCP-Protocol-Version: "2025-06-18"` header |
| "MCP tool call requires approval, but approval policy is never" | Codex | For scripted tests only, `--dangerously-bypass-approvals-and-sandbox` |
| Provider rejects `web_search` | Codex | `web_search = "disabled"` |
| Agent says the tool output is empty and keeps retrying | Codex | Add the `developer_instructions` line above |
| Empty final reply | any reasoning model | Raise the output token limit |
| Connection fails with a certificate error | any | Set the CA as shown in [Private or test CA](#private-or-test-ca). Do not turn checks off |
| Calls fail about an hour after you minted the token | any, static bearer | Mint a new access token, or use OAuth |
