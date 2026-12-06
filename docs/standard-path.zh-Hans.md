# Standard 路径

Mac 和 Linux。逐项字段见 [standard-contract.zh-Hans.md](standard-contract.zh-Hans.md)。

允许清单在设备上。网关确认智能体是谁，并转发调用。主人不用打开网关页面去填写命令。

## 1. 网关

用 HTTPS 启动 `fintether-gateway`。在设置页创建一次操作密码。这个密码用来运行进程，不是用来授予命令的。

## 2. 智能体

智能体先登记，再用带 PKCE（`S256`）的 OAuth 2.1 登录。资源：`https://<网关>/mcp`。范围：`fintether.device`。

```http
POST /oauth/register
Content-Type: application/json

{"client_name":"my-agent","redirect_uris":["http://127.0.0.1:9/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"]}
```

从 `GET /.well-known/oauth-authorization-server` 发现各个端点。没有有效访问令牌的请求会被拒绝。

拿着访问令牌签发绑定码：

```http
POST /v1/device-binding-codes
Authorization: Bearer <access_token>
```

绑定码形如 `XXXX-XXXX-XXXX-XXXX`。它在 10 分钟内有效，且只能用一次。把它交给在设备旁边的人。不要把它发到别处。

## 3. 设备

在 Mac 或 Linux 电脑上：

```sh
fintetherd install --data-dir ~/.fintether
```

提示依次是网关来源（`https://…`）、绑定码，以及三种选择之一：

1. 工作区 — 任意命令行，从你指定的文件夹开始。
2. 命名命令 — 每个条目一条精确的 argv。
3. 两者都要。

如果选择了工作区，安装程序会把下面这句话打印一次，并等待确认：

> `in` 是这条 shell 或工作区条目的起始目录，不是隔离墙。命令仍然可以访问这个用户账户能够访问的任何内容。FinShield 是另一个产品，它可以限制命令的活动范围。

这会写入 `access.toml`（权限 `0600`），并把设备绑定到终端上显示的智能体 `client_id`。第二台电脑使用同一智能体签发的新绑定码。

让设备保持连接：

```sh
fintetherd connect --data-dir ~/.fintether
```

在设备上编辑 `access.toml` 来增加或删除条目。下一次调用会重新读取文件。

## 4. 使用

`list_devices` 返回登记到这个智能体的每一台设备，包括离线的（`status` 为 `online` 或 `offline`）。`call_device_tool` 指定一个 `device_id` 和一个允许清单里的 `name`。

工作区调用传入 `args.command`，可选地传入 `args.cwd`，且必须是该条目 `in` 中的一个路径。命名命令传入 `args` 里声明的占位符。

进程运行期间，stdout 和 stderr 会流式返回。最终结果包含 `exit_code`；若到达条目的 `timeout`（默认 `30m`），则为 `error_code: "timed_out"`。不在文件里的名字返回 `not_allowed`。从未绑定到这个智能体的设备返回 `unbound`。

从智能体一侧停止使用某台设备：

```http
POST /v1/device-binds/revoke
Authorization: Bearer <access_token>

{"device_id":"<id>"}
```

这会删除目录记录。它不会增加命令。扩大允许清单要在设备上完成。
