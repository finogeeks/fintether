# FinTether Standard 契约

这是 FinTether Standard 里设备访问的契约。只覆盖 Mac 和 Linux。Windows 上的设备守护进程不在这份契约里。

允许清单在设备上。网关负责确认智能体身份并转发调用。它不决定这台设备上有哪些命令，也不能自行增加命令。

## 智能体身份

- 智能体是网关的 OAuth 2.1 公开客户端（按 MCP 授权），使用 PKCE `S256`。资源是 `{网关来源}/mcp`。范围是 `fintether.device`。
- **首选：客户端 ID 元数据文档（CIMD）。** 若智能体可提供稳定的公网 HTTPS 元数据文档，则以该文档 URL 作为 `client_id`。网关在授权时拉取文档（或短期 HTTP 缓存），要求 `client_id` 与 URL 完全一致，且 `redirect_uri` 须在文档中列出。CIMD 仅证明有人能在该 URL 提供 JSON。登录页与设备提示须显示 URL（及其主机），并标注**未验证、自述元数据、非第一方**。文档中的 `client_name` 不得显得已验证；自述的 `first_party` / `verified` 字段忽略。拉取不得签发令牌。
- **回退：动态客户端登记（DCR）。** 若智能体无法提供网关可拉取的公网 HTTPS URL（无私网文档或私网/回环/同机地址），则用 `POST /oauth/register` 登记。网关返回以 `agent_` 开头的稳定 `client_id`。登记不签发令牌。登录与设备提示须标注**自行登记**，并显示 `agent_*` id 与登记的 `redirect_uri`；不得显得已验证。自行登记的 `client_name` 不是信任信号。
- 同时支持两者的客户端应优先使用 CIMD。网关同时公布 `client_id_metadata_document_supported: true` 与 `registration_endpoint`，以便无法使用 CIMD 的客户端仍可登记。
- 只知道 `client_id` 拿不到令牌。每次登录都由设备主人在设备上批准（见[登录批准](#登录批准)）。
- 无有效访问令牌的调用者会被拒绝（`401`，以及指向受保护资源元数据的 `WWW-Authenticate`）。
- 访问令牌有效期 **1 小时**。刷新令牌会轮换。重复使用已用过的刷新令牌会丢掉该客户端的令牌。

## 登录批准

- Standard 的 `GET /oauth/authorize`（`resource` = `{网关来源}/mcp`）不要求网关上所有者登录，也不得重定向到 `/owner`。不会立刻重定向到智能体。页面显示智能体名称、`client_id`、上述登记标签与一次性**登录码**（格式与绑定码相同）。页面每隔几秒自动刷新，同一请求始终显示同一登录码。
- 若 `client_id` 为 CIMD URL，网关须先验证文档再显示页面。无效或不匹配元数据在本地拒绝（HTTP 400）。暂时拉取失败为 HTTP 503。上述情况不得重定向到声称的 `redirect_uri`。私网、回环与链路本地元数据 URL 拒绝（应改用 DCR）。
- 若 `client_id` 未知且不是有效 CIMD URL，在本地拒绝（HTTP 400）；不得要求所有者登录 `/owner` 完成 Standard 授权。
- 登录码只能使用一次，**10 分钟**内有效。每个智能体同时最多打开 32 个登录页面，超出返回 `429`。
- **还没有设备的智能体：**主人把登录码输入 `fintetherd install`。设备会提示该智能体正在登录，并要求确认。确认后，这台设备完成绑定，登录也随之获批。
- **已经有设备的智能体：**在新电脑上，`fintetherd install` 会拒绝这个登录码（`409`，`agent_has_devices`）。主人在已经绑定该智能体的电脑上运行 `fintetherd approve-signin` 并输入登录码。设备会显示该智能体能访问多少台设备，并要求确认：获批的登录可以访问其中每一台。
- 确认后，页面带着 `code` 和 `state` 重定向到智能体的 `redirect_uri`。智能体用 PKCE verifier 在 `POST /oauth/token` 兑换授权码。拒绝，或登录码过期时，重定向带上 `error=access_denied`。
- 绑定到其他智能体的设备不能批准这次登录。

`approve-signin` 使用的设备端点（JSON，不带 bearer 令牌；设备用自己的设备令牌证明身份）：

| 端点 | 请求体 | 返回 |
|---|---|---|
| `POST /v1/agent-signins` | `device_token`、`code` | `claim_id`、`agent`（`client_id`、`client_name`）、`devices` |
| `POST /v1/agent-signins/confirm` | `device_token`、`claim_id` | `approved: true` |
| `POST /v1/agent-signins/cancel` | `device_token`、`claim_id` | `approved: false` |

## 设备绑定码

- 已认证的智能体用 `POST /v1/device-binding-codes` 签发绑定码。
- 绑定码是 Crockford 字母表中的 16 个字符，显示为 `XXXX-XXXX-XXXX-XXXX`。
- 它 **只能使用一次**，从签发起 **10 分钟**（`600` 秒）内有效。
- 设备主人在那台电脑上把它输入 `fintetherd install`（并设定**显示名称**，通过安装提示或 `--name`）。设备会显示智能体的名称和 `client_id`，并在保存绑定之前要求确认。
- 网关记下 `client_id` ↔ `device_id`，以便转发。这份目录不是允许清单。
- 第二台设备使用同一智能体签发的新绑定码。扩大智能体可以运行的内容，或改绑另一个智能体，都要再次在这台设备上操作。
- 智能体可以删除自己的目录记录（`POST /v1/device-binds/revoke`）。这会停止调用，不会增加命令。

## 允许清单文件

路径：`<数据目录>/access.toml`，权限 `0600`，属主是运行 `fintetherd` 的用户。设备在每次调用时重新读取它。

### 设备显示名称

- 安装时，主人设定**显示名称**（`fintetherd install --name …` 或 `Name this device` 提示）。保存在本地的 `device_profile.json` 中，并在注册与每次 `connect` 时发给网关。
- `list_devices` 以 `display_name` 返回。智能体可以把它展示给主人；**`call_device_tool` 仍只使用 `device_id`**。
- 名称在去掉首尾空白后为 1–64 个 Unicode 字符；控制字符会被拒绝。同一智能体下允许重名显示名称；用 `device_id` 区分设备。
- 只能在设备上改名：`fintetherd rename --name …`，`--data-dir` 须与 install 时相同。重启 `fintetherd connect`，让下一次 hello 发布新名称（Standard 会话没有运行中改名）。网关或 `/owner` 不能改名。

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
- 每次运行都在自己的进程组里启动。运行退出、超时或达到输出上限时，设备会停止整个进程组，包括命令启动的后台任务。命令不能靠留下后台进程让调用一直不结束。
- 进程仍在运行时，stdout 和 stderr 就会发给智能体（工具调用响应流上的 MCP `notifications/message`）。最终结果会再次带上已捕获的输出，并在进程退出时带上 `exit_code`。超时没有退出码。
- 输出是 UTF-8 文本。跨两次读取被拆开的字符会保持完整；不是有效 UTF-8 的字节变成 `U+FFFD`。
- 每路输出最多 1 MiB。超过后运行停止，`error_code` 为 `output_limit`。截断点落在字符边界上。
- 在设备和网关之间，输出只通过流式帧传送，每帧最多 4 KiB 文本；设备的最后一帧只带状态，不带输出。网关用这些帧拼出最终结果。序列化后超过 48,000 字节的 `args` 会被拒绝，返回 `invalid_args`。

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
| 某一路输出超过 1 MiB | `output_limit` |
| 设备上的 `access.toml` 缺失或无法解析 | `access_file_invalid` |

`call_device_tool` 不会一次发给多台设备。要用多台设备时，智能体按每个 `device_id` 分别调用。
