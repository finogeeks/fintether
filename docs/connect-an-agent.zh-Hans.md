[English](connect-an-agent.md) · **简体中文**

# 接入智能体

任何能通过 **HTTPS + OAuth 2.1 使用远程 MCP 服务器**的 AI 智能体，都可以通过 FinTether 工作。智能体可以在云端，也可以在任何一台电脑上；它只需要能访问你网关的地址。

你要做三件事：

1. **获得 client ID**：优先使用公网 HTTPS 元数据文档的 URL；否则在网关上用 `POST /oauth/register` 登记一次。
2. **配置**：在智能体中填入 MCP 地址 `https://<你的网关>/mcp` 和这个 `client_id`。
3. **登录**：从智能体发起登录。登录页面显示一个一次性登录码，你**在设备上**批准它：用 `fintetherd install`（第一台设备），或 `fintetherd approve-signin`（智能体已经有设备时）。

你从不在网关页面上授予工具。智能体可以运行什么，由每台设备上的 `access.toml` 决定。

## 第 1 步：获得 client ID

**首选：公网 HTTPS 元数据文档**（Client ID Metadata Document，CIMD）。如果智能体能在一个公网 `https://` 地址上提供一份小型 JSON 文档，就把这个 URL 用作 `client_id`，无需任何登记请求。该 URL 必须使用 443 端口并带有路径（不能只是 `/`），且不能发生重定向。网关会拒绝私有、回环和链路本地地址，所以文档必须放在公网主机上。文档中的 `client_id` 必须与它自己的 URL 完全一致，其中的 `redirect_uris` 必须列出智能体使用的回调：

```json
{
  "client_id": "https://agent.example.com/fintether/client.json",
  "client_name": "My agent",
  "redirect_uris": ["http://127.0.0.1:53682/callback"]
}
```

登录开始时，网关会去获取这份文档。提供文档只能证明有人控制这个 URL，因此登录页面会把该客户端标为**未经验证、自我声明的元数据**。登录仍需你在设备上批准（[第 2 步](#第-2-步登录)）。

**备选：用 `POST /oauth/register` 登记。**当智能体无法提供网关可以获取的公网 HTTPS 元数据 URL 时使用。例如：与网关在同一台服务器上的智能体、无界面（headless）的智能体，或元数据会位于私有或回环地址的智能体。支持动态登记的智能体会自己完成这一步。否则，在任何能访问网关的电脑上用 `curl` 登记一次：

```sh
curl -sS -X POST https://gw.example.com:8788/oauth/register \
  -H 'Content-Type: application/json' \
  -d '{"client_name":"My agent","redirect_uris":["http://127.0.0.1:53682/callback"]}'
# add --cacert /path/to/ca.pem for a private CA
```

回复中有一个以 `agent_` 开头的 `client_id`。`redirect_uris`（至少一个；元数据文档中的 `redirect_uris` 也适用同样的规则）：

- `https://…`，或回环地址 `http://127.0.0.1:<端口>/…`、`http://[::1]:<端口>/…`、`http://localhost:<端口>/…`。不接受 `myapp://` 这类自定义协议。
- 智能体登录时发送的 `redirect_uri` 必须与你登记的某一个完全相同，**包括端口**。请登记智能体实际使用的那个回调。

再次登记会创建一个新的 `client_id`。新的 `client_id` 就是一个新的智能体，没有任何设备。

## 第 2 步：登录

智能体把你带到网关的 `/oauth/authorize` 页面，带上 PKCE（`S256`）、`resource=https://<你的网关>/mcp` 和 `scope=fintether.device`。页面显示：

> Agent **My agent** (`agent_…`) wants to sign in. On the computer you want it to use, run `fintetherd install` and enter this code: **`XXXX-XXXX-XXXX-XXXX`**

登录码只能用一次，**10 分钟后过期**。让页面保持打开，它会自己继续。在页面保持打开期间，请在**约一分钟内**完成设备上的 **`fintetherd install`**（第一台设备）或 **`fintetherd approve-signin`**（之后的登录）——这是与 10 分钟登录码有效期不同的较短窗口。

页面还会说明网关如何识别这个客户端。元数据 URL 会被标为**未经验证、自我声明的元数据**，并显示其主机名；`agent_…` ID 会被标为**自行登记**，并显示其 ID 和 redirect URI。页面上显示的客户端名称不是信任依据。

| 智能体的情况 | 在设备上 |
|---|---|
| 还没有设备 | 运行 `fintetherd install`，输入 **登录码**，选择智能体可以运行的内容，然后确认。这样既绑定了设备，也批准了这次登录（[快速开始](getting-started.zh-Hans.md)） |
| 已有一台或多台设备，且这是 **同一智能体的一次新 OAuth 登录** | 在已经绑定该智能体的电脑上运行 `fintetherd approve-signin`，输入 **登录码**，然后确认。新会话可以访问该智能体的所有设备，各自受本机 `access.toml` 约束 |
| 要为同一智能体 **再加一台电脑** | 不要重新登录。用 `POST /v1/device-binding-codes` 和该智能体的访问令牌签发 **绑定码**，在新电脑上运行 `fintetherd install` 并输入该码。不是 MCP 工具——见[添加另一台电脑](pairing-and-approvals.zh-Hans.md#添加另一台电脑) |

确认后，页面带着 `code` 重定向到智能体的回调，智能体用 PKCE verifier 在 `/oauth/token` 兑换。拒绝，或 10 分钟过后，回调会带上 `error=access_denied`。

访问令牌有效期 1 小时。刷新令牌每次使用都会轮换。如果智能体丢了刷新令牌，它重新登录，你用 `approve-signin` 批准。

## 智能体可以调用什么

网关 MCP 服务器 **只** 暴露下列工具。没有用于签发绑定码或管理设备的 MCP 工具；添加电脑请用访问令牌调用 `POST /v1/device-binding-codes`（[逐步说明](pairing-and-approvals.zh-Hans.md#添加另一台电脑)）。

`tools/list` 公布两个工具：

| 工具 | 用途 |
|---|---|
| `list_devices` | 登记到这个智能体的每一台设备，包括离线的：`device_id`、`display_name`、`status`（`online` 或 `offline`）、`last_seen_unix_ms`，以及设备上次连接时公布的 `tools` |
| `call_device_tool` | 在一台设备上运行一条 `access.toml` 条目：`{"device_id": "…", "tool": "<条目名>", "args": {…}}` |

工作区条目接受 `args.command`（用 `/bin/sh -c` 运行），以及可选的 `args.cwd`，必须是该条目的某个文件夹。命名命令接受它在 `args` 中声明的占位符，或 `{}`。

`call_device_tool` 以流的形式回复（`text/event-stream`）：进程运行期间，stdout 和 stderr 以 `notifications/message` 送达，最后是带 `exit_code` 的结果，或一个 `error_code`。错误码：`unbound`、`offline`、`not_allowed`、`timed_out`、`invalid_args`、`output_limit`、`access_file_invalid`（[含义](standard-contract.zh-Hans.md#mcp)）。

要使用多台设备，智能体按每个 `device_id` 分别调用；没有一次发给多台设备的调用。

推荐的第一句话：*“用 fintether MCP 工具列出我的设备，然后在我的设备上调用 `read_hello`。”*（[第一个任务](first-task.md)（英文））。

## 任何 MCP 客户端的要求

- **通过 HTTPS 的远程 MCP（“Streamable HTTP”），POST。**发送 `Accept: application/json, text/event-stream`。大多数请求得到一个 JSON 响应；`call_device_tool` 得到一个事件流。
- **OAuth 2.1 授权码 + PKCE（S256）**，作为公共客户端，使用第 1 步得到的 client ID。发送 `resource=https://<你的网关>/mcp` 和 `scope=fintether.device`。
- 按上面的规则精确登记的回调，或列在元数据文档 `redirect_uris` 中的回调。
- 发现文档位于 `/.well-known/oauth-protected-resource` 和 `/.well-known/oauth-authorization-server`。

公网 HTTPS 元数据 URL 和 `agent_…` ID 都走第 2 步中同一个设备登录，单靠任何一个都拿不到令牌。

**静态 bearer，仅供测试。**不支持 OAuth 的客户端，可以发送 `Authorization: Bearer <access_token>`，令牌是你通过一次完整流程取得的（见[本地试用](standard-quickstart.md#6-finish-the-agents-sign-in-agent-terminal)（英文））。令牌 1 小时后过期。

## Cursor（桌面版与 Cursor CLI）

1. 用 Cursor 的本地回调 `http://localhost:8787/callback` 登记（第 1 步的备选方式；列出该回调的元数据 URL 也可以作为 `client_id` 使用）：

   ```sh
   curl -sS -X POST https://gw.example.com:8788/oauth/register -H 'Content-Type: application/json' \
     -d '{"client_name":"Cursor","redirect_uris":["http://localhost:8787/callback"]}'
   ```

2. 写入 `~/.cursor/mcp.json`（或项目中的 `.cursor/mcp.json`），填入第 1 步得到的 `client_id`：

   ```json
   {
     "mcpServers": {
       "fintether": {
         "url": "https://gw.example.com:8788/mcp",
         "auth": {
           "CLIENT_ID": "agent_…",
           "scopes": ["fintether.device"]
         }
       }
     }
   }
   ```

3. 登录：CLI 中运行 `agent mcp login fintether`；桌面版在 MCP 设置中使用该服务器的登录控件。浏览器显示登录码后，在设备上批准它（见上面的[第 2 步](#第-2-步登录)）。
4. 检查：`agent mcp list` 显示 `fintether: ready`。

说明：Cursor 在本机 **8787** 端口监听回调；如果登录卡住，说明有其他程序占用了该端口。**私有或测试 CA：**在 OAuth 打开的**浏览器**里信任 CA（把 `ca.pem` 导入系统或浏览器信任库，否则可能出现不受信任证书警告，登录页无法加载）。登录成功后，用 `NODE_EXTRA_CA_CERTS=/path/to/ca.pem` 启动 Cursor 或 CLI，让 MCP 调用网关时也信任该 CA。

## Cursor Cloud Agents（云端智能体）

Cloud Agents 运行在 Cursor 的服务器上，因此你的网关必须能从互联网访问，并使用 Cursor 云端信任的证书（公共证书），而且 Cursor 的云端会持有该智能体的令牌。

1. 用 Cursor 云端的回调登记一个**单独的**客户端（第 1 步的备选方式；列出该回调的单独元数据 URL 也可以）：

   ```sh
   curl -sS -X POST https://gw.example.com:8788/oauth/register -H 'Content-Type: application/json' \
     -d '{"client_name":"Cursor Cloud Agents","redirect_uris":["https://www.cursor.com/agents/mcp/oauth/callback"]}'
   ```

2. 使用相同格式的 `mcp.json` 并填入这个 `client_id`，然后在 Cursor 网页或 Cloud Agents 的 MCP 设置中登录。
3. 要让它停止使用某台设备，让它调用 `POST /v1/device-binds/revoke`，或从那台设备的 `access.toml` 中删除条目。

## Codex CLI

1. 登记一个端口固定的回环回调，例如 `http://127.0.0.1:53682/callback`（第 1 步的备选方式；列出该回调的元数据 URL 也可以作为 `client_id`）。
2. 写入 `~/.codex/config.toml`：

   ```toml
   [mcp_servers.fintether]
   url = "https://gw.example.com:8788/mcp"
   scopes = ["fintether.device"]

   [mcp_servers.fintether.oauth]
   client_id = "agent_…"
   callback_url = "http://127.0.0.1:53682/callback"
   ```

   请显式设置 `client_id`，并让 `callback_url` 与登记的回调完全一致。

3. 登录：`codex mcp login fintether`，打开打印出的链接，在设备上批准登录码。
4. 检查：`codex mcp list` 显示 `fintether … enabled  OAuth`。

私有或测试 CA：运行 Codex 时把 `SSL_CERT_FILE` 指向一个包含系统 CA 证书包和你的 CA 的文件。

*状态：上面 Cursor、Cursor Cloud Agents 和 Codex 的步骤依据各客户端文档中的 OAuth 设置编写，尚未在当前 `main` 上针对设备批准的登录做端到端测试。逐个请求的流程已在[本地试用](standard-quickstart.md)（英文）中测试。*更多智能体：[coding-agents.zh-Hans.md](coding-agents.zh-Hans.md)。

## 故障排查

| 现象 | 原因 | 解决 |
|---|---|---|
| 每个请求都显示 **Request refused** | 网关的一次性设置还没完成 | 在网关机器上完成设置（[部署网关 § 5](gateway-setup.zh-Hans.md#5-一次性设置密码)） |
| 登记时返回 `invalid_redirect_uri` | 自定义协议或非回环的 `http` | 使用 `https://` 或回环回调 |
| `/oauth/authorize` 返回 `400` | 发送的回调不是你登记的那个（包括端口） | 登记这个确切的回调，或修正客户端的回调设置 |
| 元数据 URL 的页面显示 `Authorization refused` | 文档不是 443 端口的公网 HTTPS、发生了重定向、对该客户端无效，或其 `client_id` 不是它自己的 URL | 在公网主机上提供有效文档，或改用 `POST /oauth/register` 备选方式 |
| 元数据 URL 的页面显示 `temporarily unavailable` | 网关未能及时获取该文档 | 确认网关能访问该 URL，然后重试 |
| 登录页面一直不继续 | 还没有人在设备上批准 | 把登录码输入 `fintetherd install` 或 `fintetherd approve-signin` |
| `install` 提示智能体已经在用另一台设备 | 你在第二台电脑上输入了登录码 | 用 `POST /v1/device-binding-codes` 和智能体的访问令牌签发绑定码（[添加另一台电脑](pairing-and-approvals.zh-Hans.md#添加另一台电脑)），或仅在已绑定电脑上为新的 OAuth 会话使用 `approve-signin` |
| 回调带有 `error=access_denied` | 你拒绝了，或登录码过期 | 重新发起登录 |
| `/oauth/authorize` 返回 `429` | 同一个智能体打开的登录页面超过 32 个 | 关掉旧页面，等它们过期 |
| `unbound` | 那台设备没有绑定到这个智能体 | 用绑定码绑定它 |
| `offline` | 那台设备上没有运行 `fintetherd connect` | 启动它 |
| `not_allowed` | 名字不在那台设备的 `access.toml` 里 | 在设备上添加该条目 |
