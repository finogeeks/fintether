[English](connect-an-agent.md) · **简体中文**

# 接入智能体

任何能通过 **HTTPS + OAuth 使用远程 MCP 服务器**的 AI 智能体，都可以通过 FinTether 工作。智能体可以在云端，也可以在任何一台电脑上；它只需要能访问你网关的地址。

你总是要做三件事：

1. **登记**：在网关上为智能体登记一次（一个脚本，约一分钟）。
2. **配置**：在智能体中填入网关的 MCP 地址：`https://<你的网关>/mcp`。
3. **登录**：从智能体发起登录，你在浏览器中批准，并填写它可以使用的工具。

使用 dsh、Codex、Hermes、OpenCode 或 pi？[coding-agents.zh-Hans.md](coding-agents.zh-Hans.md) 提供了已测试的配置和各自需要的参数。

为什么要多一步登记？你的网关只与你介绍给它的智能体对话。FinTether 不允许陌生程序自行注册。

## 第 1 步：登记智能体

你需要本仓库的一份副本（用其中的脚本），以及 `curl`、`python3` 和 `jq`。在任何能访问网关的电脑上运行：

```sh
bash scripts/register-oauth-client.sh \
  https://gw.example.com:8788 \
  '<智能体的回调地址>' \
  '<client ID，写成 https 网址形式>' \
  '<显示名称>'
```

它会要求输入一次所有者密码（不显示，脚本也不保存），完成登记，并打印 `client_id` 和 `redirect_uri`。这个密码就是你在设置页自己选定的那个，见下文。client ID 只是一个网址形式的唯一名字，不需要是真实网站。回调地址必须是智能体实际使用的那个；下面各小节给出了每种智能体的值。

使用私有或测试 CA 时，先 `export FINTETHER_TLS_CA_FILE=/path/to/ca.pem`。

## 所有者密码

这个密码是你自己创建的。在一次性页面 `http://127.0.0.1:8790/setup` 上设定至少 15 个字符并确认。网关在另一台机器上时，用 SSH 隧道打开该页面。FinTether 不会生成密码，不会发邮件，之后也不会再显示它。提交后该页面关闭（HTTP 410）。

登记脚本要密码时，以及浏览器在 `https://<你的网关>/owner` 要密码时，都填这同一个密码。Cursor 的 MCP 登录如果发现你还没登录，就会打开这个页面。

普通设置页不会保存密码文件。只有当你使用了 [standard-quickstart.md](standard-quickstart.md) 里可选的终端步骤时，才会有 `$FT/owner-password.txt`（权限 0600）。去读那个文件。不要把它贴进聊天。

先在浏览器打开 `https://<你的网关>/owner` 并登录，再从智能体发起登录。同意页需要这个浏览器会话。如果授权页显示 **Request refused**，先在 `/owner` 登录，然后重新从智能体发起登录。

已登录的所有者页面上，**Verify password again**（重新验证密码）要的是这同一个密码。它不是第二个账号，也不会改密码。它把“密码新鲜度”刷新大约 15 分钟。创建配对码和之后的审批需要这段新鲜度。

密码丢了？`--owner-reset` 会设一个新密码，并撤销所有智能体授权。它不能用来查回旧密码。见 [gateway-setup.zh-Hans.md](gateway-setup.zh-Hans.md)。

按这个顺序做：在设置页设定所有者密码，在 `/owner` 登录，配对设备，登记智能体，发起 MCP 登录，然后批准一台设备和你填写的工具，例如 `fs_read`。

## 智能体可以调用什么

你的网关提供以下 MCP 工具：

| 工具 | 用途 |
|---|---|
| `list_devices` | 查看该智能体可以使用哪些设备，以及它们是否在线 |
| `call_device_tool` | 在设备上运行一个工具：`{"device_id": …, "tool": "fs_read", "args": {"path": "hello.txt"}, "intent": "read"}` |
| `get_task`、`cancel_task` | 跟进正在等待你审批的调用 |
| 工作区与环境工具 | 在设备上管理工作区（进阶；见 [workspace-execution.md](workspace-execution.md)，英文） |

设备工具包括 `fs_read`（intent `read`）、`fs_write`（intent `write`），以及你添加的[声明命令](fintetherd.zh-Hans.md#4-选择设备共享的内容)。声明命令不会逐个列出，所以请把它们的名字和参数告诉智能体，例如写进它的指令里。

推荐的第一句话：*“用 fintether MCP 工具列出我的设备，然后读取我设备上的 hello.txt。”*

## Cursor 桌面版与 Cursor CLI

已在 Linux 上用 Cursor CLI（2026.11.22）测试。桌面版读取同一个 `mcp.json`；其登录按钮尚未测试。

1. 登记，使用 Cursor 固定的回调地址：

   ```sh
   bash scripts/register-oauth-client.sh https://gw.example.com:8788 \
     'http://localhost:8787/callback' 'https://cursor.local/client.json' 'Cursor'
   ```

2. 写入 `~/.cursor/mcp.json`（或项目中的 `.cursor/mcp.json`）：

   ```json
   {
     "mcpServers": {
       "fintether": {
         "url": "https://gw.example.com:8788/mcp",
         "auth": {
           "CLIENT_ID": "https://cursor.local/client.json",
           "scopes": ["fintether.device"]
         }
       }
     }
   }
   ```

3. 登录：CLI 中运行 `agent mcp login fintether`；桌面版在 MCP 设置中使用该服务器的登录控件。如果浏览器要密码，填写设置时选定的所有者密码（见[所有者密码](#所有者密码)）。你应该已经在 `https://<你的网关>/owner` 登录。打开显示的页面，选择一台设备，填写工具（例如 `fs_read`），批准。浏览器应离开同意页并打开 `http://localhost:8787/callback`，Cursor 才能完成登录。如果页面显示 **Request refused**，先在 `/owner` 登录，再重新发起这次登录。如果点击批准后页面仍停在「Authorize this client?」，说明网关已经接受决定，但浏览器拦截了回调；请使用允许该已登记回调的网关构建。不要关闭证书校验。
4. 检查：`agent mcp list` 显示 `fintether: ready`。

说明：

- Cursor 在本机 **8787** 端口监听登录回调。如果登录卡住，说明有其他程序占用了该端口。
- 私有或测试 CA：用 `NODE_EXTRA_CA_CERTS=/path/to/ca.pem` 启动 Cursor。不要关闭证书校验。

## Cursor Cloud Agents（云端智能体）

Cloud Agents 运行在 Cursor 的服务器上，因此你的网关必须能从互联网访问并使用公共证书，并且 Cursor 的云端会持有该智能体的令牌。

1. 为 Cloud Agents 登记一个**单独的**客户端（绝不要把这个回调加到桌面版客户端上）：

   ```sh
   bash scripts/register-oauth-client.sh https://gw.example.com:8788 \
     'https://www.cursor.com/agents/mcp/oauth/callback' \
     'https://cursor-cloud.local/client.json' 'Cursor Cloud Agents'
   ```

2. 使用与上面相同格式的 `mcp.json`，把 `"CLIENT_ID"` 改为 `"https://cursor-cloud.local/client.json"`，然后在 Cursor 网页 / Cloud Agents 的 MCP 设置中登录。
3. 只授予最少需要的工具，用完后在 `/owner/grants` 撤销授权。退出桌面版登录不会让 Cloud Agents 退出。

*状态：此配置依据 Cursor 文档中 Cloud Agents 的回调地址编写，尚未针对 FinTether 网关进行端到端测试。*

## Codex CLI

已在 Linux 上用 Codex CLI 0.172.0 测试登录。

1. 登记，使用 Codex 的回环回调地址：

   ```sh
   bash scripts/register-oauth-client.sh https://gw.example.com:8788 \
     'http://127.0.0.1/callback' 'https://codex.local/client.json' 'Codex'
   ```

2. 写入 `~/.codex/config.toml`：

   ```toml
   [mcp_servers.fintether]
   url = "https://gw.example.com:8788/mcp"
   scopes = ["fintether.device"]

   [mcp_servers.fintether.oauth]
   client_id = "https://codex.local/client.json"
   callback_url = "http://127.0.0.1/callback"
   ```

   请显式设置 `client_id`。不设置时，Codex 会尝试用 ChatGPT 托管的客户端文档来标识自己，而网关目前会拒绝这种登录（HTTP 400）。

3. 登录：`codex mcp login fintether`。打开打印出的链接，选择设备，填写工具，批准。看到 `Successfully logged in` 即成功。
4. 检查：`codex mcp list` 显示 `fintether … enabled  OAuth`。

私有或测试 CA：运行 Codex 时把 `SSL_CERT_FILE` 指向一个包含系统 CA 证书包和你的 CA 的文件。

*状态：登录和令牌交换已用 0.172.0 测试。工具调用（`list_devices`、`fs_read`）已用 Codex CLI 0.174.0 和静态 bearer 令牌完成端到端测试，该次运行需要 [coding-agents.zh-Hans.md](coding-agents.zh-Hans.md#codex-cli) 中的设置。*

## 其他任何 MCP 客户端

你的智能体需要支持：

- **通过 HTTPS 的远程 MCP（“Streamable HTTP”），仅 POST。**网关对每个 JSON-RPC 请求回复一个 JSON 响应。不提供服务器推送事件流（`GET /mcp` 返回 503），也不接受批量请求。
- **MCP 协议版本** `2025-06-18`、`2025-03-26` 或 `2024-11-05`。
- **OAuth 2.1 授权码 + PKCE（S256）**，作为公共客户端，使用**预先登记的 client ID**（FinTether 不支持动态客户端注册）。必须发送 `resource=https://<你的网关>/mcp` 和 `scope=fintether.device`。
- 回调地址为 `https://…`（精确匹配），或回环地址 `http://127.0.0.1:<任意端口>/…`、`http://[::1]:…`、`http://localhost:…`。不接受 `myapp://` 这类自定义协议。

发现文档位于 `/.well-known/oauth-protected-resource` 和 `/.well-known/oauth-authorization-server`。

**不支持 OAuth 的客户端**可以发送你通过其他方式取得的令牌：`Authorization: Bearer <access_token>`。访问令牌 1 小时后过期，因此仅适合测试。

**用 curl 脚本测试：**[standard-quickstart.md § 10](standard-quickstart.md)（英文）列出了每个请求（登记、授权、换取令牌、`initialize`、`list_devices`、`fs_read`、经批准的 `fs_write`）。`scripts/standard-quickstart-helpers.sh` 对它们做了封装。

*Claude Desktop、Claude Code 及其他客户端尚未测试。如果你的客户端可以用（或不能用），欢迎提交 issue。*

## 故障排查

| 现象 | 原因 | 解决 |
|---|---|---|
| 登录页面被拒绝 | 没有以所有者身份登录，或会话已过期 | 在 `/owner` 登录，然后重新从智能体发起登录 |
| 重定向 / 回调被拒绝 | 回调未登记，或使用了自定义协议 | 登记确切的回调地址；使用 https 或回环地址 |
| Codex 登录返回 HTTP 400 | `config.toml` 中没有显式的 `client_id` | 加上上面的 `[mcp_servers.fintether.oauth]` 配置块 |
| `grant_denied` | 智能体调用了你没有授予的工具 | 重新登录并加上该工具，或保持拒绝 |
| `unsupported_protocol_version` | 客户端使用了不支持的 MCP 版本，或发送了不支持的 `MCP-Protocol-Version` 请求头（Hermes 发送 `2025-11-25`） | 更新客户端，或把请求头设为 `2025-06-18`（见 [Hermes](coding-agents.zh-Hans.md#hermes-agent)） |
| `device_offline` | `fintetherd connect` 没在运行 | 在设备上启动它 |
| 一周后智能体要求重新登录 | 刷新令牌 7 天后失效 | 重新登录 |
