# FinTether Standard 契约

这是 FinTether Standard 里设备访问的契约。只覆盖 Mac 和 Linux。Windows 上的设备守护进程不在这份契约里。

允许清单在设备上。网关负责确认智能体身份并转发调用。它不决定这台设备上有哪些命令，也不能自行增加命令。

## 智能体身份

- 智能体是网关的 OAuth 2.1 公开客户端（按 MCP 授权）。
- 智能体用 `POST /oauth/register` 登记（动态客户端登记）。网关返回一个稳定的 `client_id`，以 `agent_` 开头。
- 然后智能体使用带 PKCE `S256` 的授权码。资源是 `{网关来源}/mcp`。范围是 `fintether.device`。
- 登记时不要求设备主人打开网关页面去填写工具名。没有有效访问令牌的调用者会被拒绝（`401`，以及指向受保护资源元数据的 `WWW-Authenticate`）。
- 访问令牌有效期 **1 小时**。刷新令牌会轮换。重复使用已用过的刷新令牌会丢掉该客户端的令牌。

## 设备绑定码

- 已认证的智能体用 `POST /v1/device-binding-codes` 签发绑定码。
- 绑定码是 Crockford 字母表中的 16 个字符，显示为 `XXXX-XXXX-XXXX-XXXX`。
- 它 **只能使用一次**，从签发起 **10 分钟**（`600` 秒）内有效。
- 设备主人在那台电脑上把它输入 `fintetherd install`。设备会显示智能体的 `client_id`，并在保存绑定之前要求确认。
- 网关记下 `client_id` ↔ `device_id`，以便转发。这份目录不是允许清单。
- 第二台设备使用同一智能体签发的新绑定码。扩大智能体可以运行的内容，或改绑另一个智能体，都要再次在这台设备上操作。
- 智能体可以删除自己的目录记录（`POST /v1/device-binds/revoke`）。这会停止调用，不会增加命令。

## 允许清单文件

路径：`<数据目录>/access.toml`，权限 `0600`，属主是运行 `fintetherd` 的用户。设备在每次调用时重新读取它。

`fintetherd install` 提供三种选择：工作区、命名命令，或两者都要。文件至少有一条、至多 32 条。

每一条 `[[allow]]` 都是这台设备上的一个工具。没有内置工具目录。不在文件里的名字会在设备上被拒绝，即使网关把调用转了过来。

### 字段

| 字段 | 是否必需 | 含义 |
|---|---|---|
| `name` | 是 | 工具名。`[A-Za-z0-9_-]`，1–64 个字符，在文件内唯一。 |
| `description` | 是 | 展示给智能体。1–512 个字符。 |
| `run` | 命名命令 | 精确的 argv。1–32 个字符串。用 `{arg}` 表示由智能体填写的值。 |
| `shell` | 工作区 | `true` 表示工作区条目。不能和 `run` 同时出现。 |
| `in` | 工作区：必需。命名命令：可选 | 起始目录。一个字符串；工作区也可以是 1–16 个字符串的数组。加载文件时 `~/` 会展开为设备用户的主目录。 |
| `timeout` | 否 | 时长：`[1-9][0-9]{0,3}[smh]`，最长 `24h`。默认 **`30m`**。 |
| `args` | 出现 `{arg}` 时 | 占位符名称 → 说明。每个占位符都要有一项，每一项也都必须被用到。 |

命名命令：

```toml
[[allow]]
name = "build_app"
description = "Build my app"
run = ["make", "build"]
in = "~/code/app"
timeout = "30m"

[[allow]]
name = "search_notes"
description = "Search my notes"
run = ["rg", "{query}"]
in = "~/Notes"
args = { query = "text to search for" }
```

工作区（智能体提供命令行；主人不必逐个列出构建工具）：

```toml
[[allow]]
name = "app_workspace"
description = "Build, test and edit my app"
shell = true
in = ["~/code/app"]
timeout = "30m"
```

工作区工具的参数是固定的：

| 参数 | 是否必需 | 含义 |
|---|---|---|
| `command` | 是 | 命令行。设备用 `/bin/sh -c` 运行它。 |
| `cwd` | 否 | 起始目录。必须是该条目 `in` 中的一个路径。默认是第一个。 |

`in` 是起始目录，不是隔离墙。shell 或工作区命令仍然可以访问该用户账户能够访问的任何内容。FinShield 是另一个产品，它可以限制命令的活动范围。当文件里有工作区条目时，`fintetherd install` 会把这句提示打印一次，然后接受主人的选择。

已列出的条目在被调用时就会运行，主人不在设备旁也一样。未列出的调用不会运行。

### 时限、输出、退出码

- 每次运行在自己的 `timeout` 到达时停止。结果是 `error_code: "timed_out"`、`timed_out: true`，以及停止前已经捕获的输出。
- 进程仍在运行时，stdout 和 stderr 就会发给智能体（工具调用响应流上的 MCP `notifications/message`）。最终结果会再次带上已捕获的输出，并在进程退出时带上 `exit_code`。超时没有退出码。
- 每路输出最多 1 MiB。超过后运行停止，`error_code` 为 `output_limit`。

## MCP

智能体带着 bearer 令牌调用 `{网关来源}/mcp`。

`tools/list` 公布两个网关工具：

- `list_devices` — 登记到这个智能体的每一台设备，包括离线的。每条包含 `device_id`、`display_name`、`status`（`online` 或 `offline`）、`last_seen_unix_ms`，以及 `tools`（设备上次连接时的名称、说明和输入模式）。
- `call_device_tool` — 一台设备。参数：`device_id`、`tool`（允许清单里的 `name`）、`args`（对象）。

结果：

| 情况 | `error_code` |
|---|---|
| 这个智能体没有绑定那台设备 | `unbound` |
| 设备没有活动会话 | `offline` |
| 名字不在 `access.toml` 里 | `not_allowed` |
| 运行到达时限 | `timed_out` |
| 参数与条目不符 | `invalid_args` |

`call_device_tool` 不会一次发给多台设备。要用多台设备时，智能体按每个 `device_id` 分别调用。
