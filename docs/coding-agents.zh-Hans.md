[English](coding-agents.md) · **简体中文**

# 让编程智能体使用 FinTether：dsh、Codex、Hermes、OpenCode、pi

本页说明如何把五个终端编程智能体指向 FinTether 网关的 MCP 地址，以及每个智能体在我们的测试中需要的设置。本页以[接入智能体](connect-an-agent.zh-Hans.md)为基础：登记客户端、在设备上批准登录，以及两个网关工具，请先看那一页。

这里的每个智能体都连接同一个地址 `https://<你的网关>/mcp`。智能体可以运行在网关所在的机器上、设备上，或任何能访问网关的电脑上。模型提供方由你选择：任何兼容 OpenAI 的接口用法都相同，示例中使用占位符。

## 测试范围

测试日期 2026-12-06，对象为较早的网关构建（提交 `b09f7b1`），当时还没有设备允许清单（`access.toml`）和设备批准的登录。网关、一台设备和智能体运行在同一台 Linux x86_64 机器上，使用私有测试 CA，证书校验保持开启。模型提供方为一个兼容 OpenAI 的接口（天翼 AI `Xing4.1-Preview`）。每个智能体运行一次无界面提示，列出设备并调用一个设备工具，用 1 小时有效的**静态 bearer**令牌认证（见[认证](#认证)）。下面的客户端设置是每个智能体在**静态 bearer**运行中访问网关 MCP 地址所需要的。这些运行尚未在当前 `main` 上重做。

另有一次 **v0.2.0 默认 CIMD OAuth QA**（Mac Docker 网关）使用 **Hermes v0.21.0**（OAuth 登录 + `fintetherd install`）；该路径不在下表中。

| 智能体 | 测试版本 | 安装 | 结果 |
|---|---|---|---|
| dsh（DeepSeek Harness） | `@deepseek-ai/dsh` 0.2.2-rc.5 | `npm install -g @deepseek-ai/dsh` | 通过 |
| Codex CLI | `@openai/codex` 0.174.0 | `npm install -g @openai/codex` | 通过，需要 [Codex](#codex-cli) 中的设置 |
| Hermes Agent（Nous Research） | v0.23.6 | 官方 `install.sh` | 通过，需要 [Hermes](#hermes-agent) 中的请求头 |
| OpenCode | `opencode-ai` 1.19.6 | `npm install -g opencode-ai` | 通过 |
| pi coding agent | `@earendil-works/pi-coding-agent` 1.8.0 | `npm install -g @earendil-works/pi-coding-agent` | 通过 |

npm 上的 `@mariozechner/pi-coding-agent` 已弃用，由 `@earendil-works/pi-coding-agent` 取代。pi 从 Pi 1.0 起内置 MCP 支持，不需要适配器。

## 认证

**OAuth（日常使用推荐）。**网关支持 OAuth 2.1 授权码 + PKCE、`scope=fintether.device` 和 `resource=https://<你的网关>/mcp`。每个智能体需要一次 client ID：智能体支持时优先使用公网 HTTPS 元数据 URL，否则用 `POST /oauth/register` 登记（见[接入智能体第 1 步](connect-an-agent.zh-Hans.md#第-1-步获得-client-id)）；若运行框架支持，也可使用 `auth: oauth` 由框架自动 DCR。登录页面会显示一个一次性登录码，你在设备上批准它（见[接入智能体第 2 步](connect-an-agent.zh-Hans.md#第-2-步登录)）；页面保持打开时请在约一分钟内完成 `fintetherd install`。**Hermes** 在 Mac Docker 网关上使用默认 CIMD 的 OAuth + 设备安装已在 v0.2.0 QA 中跑通；本页其他智能体的 OAuth 配置仍标记为针对设备批准登录**未在此复测**。

**静态 bearer（本页测试所用，仅限测试）。**不支持 OAuth 的智能体或无界面测试，可以发送 `Authorization: Bearer <access_token>`。令牌需先通过一次 OAuth 流程获得（[本地试用](standard-quickstart.md#6-finish-the-agents-sign-in-agent-terminal)（英文）的 curl 步骤列出了每个请求）。访问令牌 **1 小时**后过期，所以每次运行前重新获取。把令牌放在环境变量里（例如 `FINTETHER_MCP_TOKEN`），不要写进配置文件，也不要粘贴到聊天中。下面每段配置都在启动时从环境变量读取它。

智能体在设备上可以运行什么，由那台设备的 `access.toml` 决定。只放智能体需要的内容。

## 私有或测试 CA

保持证书校验开启，让各运行时信任你的 CA：

| 智能体 | 运行时 | 有效的设置 |
|---|---|---|
| dsh、OpenCode、pi | Node.js / Bun | `NODE_EXTRA_CA_CERTS=/path/to/ca.pem`（OpenCode 和 pi 也接受 `SSL_CERT_FILE`） |
| Codex | Rust | `SSL_CERT_FILE=/path/to/bundle.pem`，文件包含系统 CA 证书包**加上**你的 CA |
| Hermes | Python | 在 MCP 服务器条目中设置 `ssl_verify: /path/to/ca.pem` |

不做任何 CA 设置时连接会失败，这是正确的行为。

## 快速检查提示

所有智能体使用同一个提示：

```text
Use the fintether MCP tools only. First list_devices. Then call call_device_tool on my device
with tool read_hello and args {}. Reply with the exact output in quotes and stop.
```

这假定设备的 `access.toml` 中有一条 `read_hello`（见[第一个任务](first-task.md)（英文））。通过的标准：先有一次 `list_devices` 调用，然后有一次使用 `read_hello` 的 `call_device_tool` 调用，最后的回复原样引用输出。

## dsh

dsh 读取 YAML 格式的 profile 补丁。把模型提供方和 MCP 客户端加到你运行的 profile 中（脚本运行用 headless profile），例如 `~/.dsh/profiles/headless/cordis.patch.yml`：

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

运行：`NODE_EXTRA_CA_CERTS=/path/to/ca.pem dsh --profile headless --approval-policy never "<提示>"`

说明：工具显示为 `mcp__fintether__list_devices` 和 `mcp__fintether__call_device_tool`。使用推理模型时要给足输出 token：上限太小时，推理会用完全部额度，回复为空。我们的测试中 dsh 至少需要 2048。

## Codex CLI

`~/.codex/config.toml`：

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

如需用 OAuth 代替静态 bearer：删除 `bearer_token_env_var`，改用[接入智能体](connect-an-agent.zh-Hans.md)中 Codex 小节的 `scopes` 和 `[mcp_servers.fintether.oauth]`。

无界面测试运行：

```sh
SSL_CERT_FILE=/path/to/bundle.pem codex exec --skip-git-repo-check --ephemeral \
  --dangerously-bypass-approvals-and-sandbox "<prompt>"
```

说明：

- **`wire_api = "responses"`**：Codex 0.174 已不再支持 `wire_api = "chat"`，你的提供方必须提供 `/v1/responses`。
- **`web_search = "disabled"`**：Codex 默认会附加内置的 `web_search` 工具，不支持它的提供方会拒绝请求。
- **审批：**在 `approval_policy = "never"`（`codex exec` 的默认值）下，即使设置了 `default_tools_approval_mode = "auto"`，Codex 也拒绝了每次 MCP 调用（"MCP tool call requires approval, but approval policy is never"）。只有加 `--dangerously-bypass-approvals-and-sandbox` 才能让调用执行。这个参数同时会关闭 Codex 的命令沙箱，因此只在一次性环境中的脚本测试里使用，不要设为默认。每台设备的 `access.toml` 仍然生效。
- **工具输出为空：**Codex 把每个 MCP 结果作为两项发送：先是 `Wall time: … Output:`，然后才是数据。用测试模型重放同一请求 6 次，有 4 次把它当成空结果，智能体不停重试。上面的 `developer_instructions` 一行解决了这个问题（2 次运行均通过）。其他模型可能不需要。
- 如果模型自行编造 `call_id`，只用 UUID 或干脆省略。使用非 UUID 的 `call_id` 时，调用被以 `authorization_ended` 拒绝。

## Hermes Agent

### OAuth（Standard，推荐）

`~/.hermes/config.yaml`：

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

从 Hermes 登录（`hermes mcp login fintether` 或你平常的 OAuth 流程）。网关登录页显示登录码后，在设备上运行 `fintetherd install`，并在页面保持打开的约一分钟内完成。除非另有兼容性原因，**不要**添加 `cimd: false`；v0.2.0 支持 Hermes 默认的 CIMD/DCR 行为。

检查：登录后 `hermes mcp test fintether` 应列出网关的工具。运行：`hermes chat --oneshot -q "<提示>"`（加 `--format stream-json` 可看到工具调用）。

### 静态 bearer（仅限测试）

无界面测试可继续使用 bearer 请求头，而不是 `auth: oauth`：

```yaml
mcp_servers:
  fintether:
    url: https://<your-gateway>/mcp
    headers:
      Authorization: "Bearer ${FINTETHER_MCP_TOKEN}"
      MCP-Protocol-Version: "2025-06-18"
    ssl_verify: /path/to/ca.pem
```

说明：

- **`MCP-Protocol-Version` 请求头：**Hermes 在第一个请求上发送 `MCP-Protocol-Version: 2025-11-25`。网关只接受 `2025-06-18`、`2025-03-26` 和 `2024-11-05`，所以没有这一行时连接会以 `unsupported_protocol_version` 失败。你在配置中设置的请求头会取代 Hermes 的默认值。
- 使用 OAuth 时 Hermes 会执行 DCR；除非你选择手工登记，否则不必自行注册 `client_id`。
- Hermes 在连接时解析 `headers` 中的 `${VAR}`（仅静态 bearer）。
- Hermes 可能先调用 `tool_search` / `tool_describe`，再调用 FinTether 工具，这是正常的。

## OpenCode

`~/.config/opencode/opencode.json`（1.19.x 配置格式）：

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

检查：`opencode mcp list` 显示 `fintether connected`。运行：`opencode run -m myprovider/<model> "<提示>"`（加 `--format json` 可看到工具调用）。

说明：使用请求头令牌时，`"oauth": false` 会关闭 OpenCode 自动尝试的 OAuth。如需改用 OAuth：删除 `oauth` 和 `headers`，在服务器的 `oauth` 设置中填写预先登记的 client ID，再从 `/mcps` 登录（尚未在 FinTether 上测试）。较新的 OpenCode 文档使用 `providers` 和 `mcp.servers`，请使用你的版本接受的格式。工具显示为 `fintether_list_devices` 和 `fintether_call_device_tool`。

## pi coding agent

`~/.pi/agent/models.json`：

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

`~/.pi/agent/mcp.json`：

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

检查：`pi mcp list` 显示 `fintether: connected`。运行：`pi --no-session --model myprovider/<model> -p "<提示>"`（加 `--mode json` 可看到工具调用）。

说明：pi 默认通过它的 `codemode` 工具提供 MCP 工具，模型会写一小段脚本来调用 `tools.mcp__fintether__list_devices(...)`。在我们的运行中，模型第一次把一个参数放在顶层，得到模式（schema）错误，读取模式后把它改放在 `args` 下。带凭据的服务器请放在用户级的 `~/.pi/agent/mcp.json`，不要放进项目的 `.pi/mcp.json`。

## 故障排查

| 现象 | 智能体 | 处理 |
|---|---|---|
| 连接时出现 `unsupported_protocol_version` | Hermes | 添加 `MCP-Protocol-Version: "2025-06-18"` 请求头 |
| "MCP tool call requires approval, but approval policy is never" | Codex | 仅在脚本测试中使用 `--dangerously-bypass-approvals-and-sandbox` |
| 提供方拒绝 `web_search` | Codex | `web_search = "disabled"` |
| 智能体说工具输出为空并不断重试 | Codex | 添加上面的 `developer_instructions` 一行 |
| 最终回复为空 | 任何推理模型 | 提高输出 token 上限 |
| 证书错误导致连接失败 | 任何 | 按[私有或测试 CA](#私有或测试-ca) 设置 CA，不要关闭校验 |
| 获取令牌约一小时后调用开始失败 | 任何（静态 bearer） | 重新获取访问令牌，或改用 OAuth |
