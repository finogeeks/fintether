# Standard 路径

Mac 和 Linux。逐项字段见 [standard-contract.zh-Hans.md](standard-contract.zh-Hans.md)。

允许清单在设备上。网关确认智能体是谁，并转发调用。主人不用打开网关页面去填写命令。

## 1. 网关

用 HTTPS 启动 `fintether-gateway`。在设置页创建一次操作密码。这个密码用来运行进程，不是用来授予命令的。

## 2. 智能体

用带 PKCE（`S256`）的 OAuth 2.1 登录。资源：`https://<网关>/mcp`。范围：`fintether.device`。

**能发布公网 HTTPS 元数据文档时（首选）：** 以该文档 URL 作为 `client_id`。网关在 `/oauth/authorize` 时拉取，无需 `POST /oauth/register`。

**否则（回退）：** 动态客户端登记：

```http
POST /oauth/register
Content-Type: application/json

{"client_name":"my-agent","redirect_uris":["http://127.0.0.1:9/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"]}
```

从 `GET /.well-known/oauth-authorization-server` 可看到 `client_id_metadata_document_supported` 与 `registration_endpoint`。没有有效访问令牌的请求会被拒绝。

在浏览器里打开授权地址（`/oauth/authorize`，带 `client_id`、`redirect_uri`、`resource`、`scope`、`code_challenge`、`code_challenge_method=S256`、`state`）。网关此时还不会给出授权码。页面显示一个形如 `XXXX-XXXX-XXXX-XXXX` 的登录码并等待。设备主人在设备上批准这次登录（第 3 步）。之后页面会继续跳转到你的 `redirect_uri` 并带上 `code`，你再用 PKCE verifier 在 `POST /oauth/token` 兑换。如果主人拒绝，或登录码在 10 分钟后过期，重定向会带上 `error=access_denied`。

以后要添加另一台电脑时，拿着访问令牌签发绑定码：

```http
POST /v1/device-binding-codes
Authorization: Bearer <access_token>
Content-Type: application/json

{}
```

绑定码形如 `XXXX-XXXX-XXXX-XXXX`。它在 10 分钟内有效，且只能用一次。把它交给在设备旁边的人。不要把它发到别处。

## 3. 设备

在 Mac 或 Linux 电脑上：

```sh
fintetherd install --data-dir ~/.fintether
# 可选：fintetherd install --data-dir ~/.fintether --name "办公室 Mac"
```

提示依次是网关来源（`https://…`）、本机的**显示名称**（或使用 `--name`；没有 TTY 时必须提供）、代码（第一台设备用智能体页面上的登录码，之后用绑定码），以及三种选择之一：

1. 工作区 — 任意命令行，从你指定的文件夹开始。
2. 命名命令 — 每个条目一条精确的 argv。
3. 两者都要。

如果选择了工作区，安装程序会把下面这句话打印一次，并等待确认：

> `in` 是这条 shell 或工作区条目的起始目录，不是隔离墙。命令仍然可以访问这个用户账户能够访问的任何内容。FinShield 是另一个产品，它可以限制命令的活动范围。

这会写入 `access.toml`（权限 `0600`），并把设备绑定到终端上显示的智能体。使用登录码时，终端会提示该智能体正在登录；只有这次登录是你发起的才确认。确认后，智能体的页面也会继续。第二台电脑使用同一智能体签发的绑定码。

智能体有了设备之后，新电脑上的登录码会被拒绝。当智能体再次登录（新会话，或刷新令牌丢失后），在已经绑定的电脑上批准：

```sh
fintetherd approve-signin --data-dir ~/.fintether
```

它会要求输入登录码，显示智能体以及它能访问多少台设备，并等待确认。获批的登录可以访问该智能体的每一台设备，各自受本机 `access.toml` 约束。

让设备保持连接：

```sh
fintetherd connect --data-dir ~/.fintether
```

要用 [FinShield](finshield.zh-Hans.md) 限制命令，改用下面的方式启动。如果 FinShield 无法限制一条测试命令，它会拒绝启动：

```sh
fintetherd connect --data-dir ~/.fintether --execution-backend finsafe --finsafe-bin ~/.local/finshield/finsafe
```

在设备上编辑 `access.toml` 来增加或删除条目，然后在终端上批准这次修改：

```sh
fintetherd approve-access --data-dir ~/.fintether
```

它会显示每个条目允许的内容，并等待确认。在此之前，每次调用都会被拒绝，返回 `access_file_changed`，什么都不会运行。正在运行的 `connect` 会在几秒内发现这次批准。

## 4. 使用

`list_devices` 返回登记到这个智能体的每一台设备，包括离线的（`status` 为 `online` 或 `offline`）。`call_device_tool` 指定一个 `device_id` 和一个允许清单里的 `name`；计算机使用条目则是 `{条目}_{动作}`。

工作区调用传入 `args.command`，可选地传入 `args.cwd`，且必须是该条目 `in` 中的一个路径。命名命令传入 `args` 里声明的占位符。计算机使用调用传入一个允许的动作（`screenshot`、`click`、`type` 或 `key`）以及该动作的字段。智能体不能选择程序，也不能传入 shell 命令。这种条目要编辑 `access.toml` 来添加，`install` 不会写它。一次调用只执行一个动作，然后停止程序。截屏以图像返回。只有条目在 `env` 里列出 `DISPLAY` 时才会传入它。计算机使用不经由 FinShield 运行：带上 FinShield 参数时，这类调用返回 `confinement_failed`，并且不会启动。细节见[Standard 契约 § 计算机使用](standard-contract.zh-Hans.md#计算机使用)。安装并调用 usecomputer 或 open-computer-use：[远程计算机使用](computer-use.md)（英文）。

进程运行期间，stdout 和 stderr 会流式返回。最终结果包含 `exit_code`；若到达条目的 `timeout`（默认 `30m`），则为 `error_code: "timed_out"`。命令退出或超时时，设备也会停止它启动的后台进程。不在文件里的名字返回 `not_allowed`。从未绑定到这个智能体的设备返回 `unbound`。参数与条目不符返回 `invalid_args`，`access.toml` 无法读取返回 `access_file_invalid`，`access.toml` 在主人批准之后被改动返回 `access_file_changed`。

`list_devices` 里的每个工具都有 `confined`。`true` 表示设备经由 FinShield 运行它；这时 `network` 说明它是否可以使用网络。计算机使用工具带有 `computer: true`、`confined: false` 和 `finshield: "unverified"`。设备无法限制的调用返回 `confinement_failed`。超过 8 MiB 的图像返回 `image_limit`。

如果你不再等待某次调用（关闭请求或事件流），设备会停止该命令以及它启动的一切。

从智能体一侧停止使用某台设备：

```http
POST /v1/device-binds/revoke
Authorization: Bearer <access_token>
Content-Type: application/json

{"device_id":"<id>"}
```

这会删除目录记录。那台设备上正在运行的调用会被停止，并返回 `revoked`。它不会增加命令。扩大允许清单要在设备上完成。
