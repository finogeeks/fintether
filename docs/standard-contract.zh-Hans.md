# FinTether Standard 契约

这是 FinTether Standard 里设备访问的契约。覆盖 Mac、Linux 和 Windows。在 Windows 上，工作区 shell 条目以及 `.bat` 或 `.cmd` 程序会以 `shell_unsupported` 拒绝，FinShield 受保护执行会以 `guarded_platform_unsupported` 拒绝。签名的所有者配对、引导、所有者文件系统访问和 `fintetherd rename` 不属于 Windows 设备。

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
- 智能体可以删除自己的目录记录（`POST /v1/device-binds/revoke`）。这会停止调用，包括正在运行的调用：设备停止该命令，等待中的调用得到 `revoked`，设备会话被关闭。它不会增加命令。

## 允许清单文件

路径：`<数据目录>/access.toml`，权限 `0600`，属主是运行 `fintetherd` 的用户。设备在每次调用时重新读取它，并且只在它与主人批准过的内容一致时才使用它（见[主人对文件的批准](#主人对文件的批准)）。

### 设备显示名称

- 安装时，主人设定**显示名称**（`fintetherd install --name …` 或 `Name this device` 提示）。保存在本地的 `device_profile.json` 中，并在注册与每次 `connect` 时发给网关。
- `list_devices` 以 `display_name` 返回。智能体可以把它展示给主人；**`call_device_tool` 仍只使用 `device_id`**。
- 名称在去掉首尾空白后为 1–64 个 Unicode 字符；控制字符会被拒绝。同一智能体下允许重名显示名称；用 `device_id` 区分设备。
- 只能在设备上改名：`fintetherd rename --name …`，`--data-dir` 须与 install 时相同。重启 `fintetherd connect`，让下一次 hello 发布新名称（Standard 会话没有运行中改名）。网关或 `/owner` 不能改名。

`fintetherd install` 提供三种选择：工作区、命名命令，或两者都要。在 Windows 上只提供命名命令。文件至少有一条、至多 32 条。

命名命令或工作区条目是这台设备上的一个工具。计算机使用条目按每个允许的动作各成为一个工具。没有内置工具目录。不在文件里的名字会在设备上被拒绝，即使网关把调用转了过来。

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
| `env` | 否 | 最多 16 个环境变量名。除基本变量外，命令还会从守护进程的环境中得到这些变量（见[环境变量](#环境变量)）。 |
| `network` | 否 | 只在设备用 FinShield 限制命令时起作用。`true` 表示命令可以使用网络。默认 `false`。 |
| `read` | 否 | 只在设备限制命令时起作用。命令可以额外读取的文件夹，最多 16 个。绝对路径或 `~/` 路径。 |
| `write` | 否 | 只在设备限制命令时起作用。命令可以额外读写的文件夹，最多 16 个。绝对路径或 `~/` 路径。 |
| `program` | 计算机使用 | 已安装程序的绝对路径，或加载时展开的 `~/…`。不能是 shell。不能和 `run`、`shell` 同时出现。 |
| `actions` | 计算机使用 | `screenshot`、`click`、`type`、`key` 中的一个或多个，不能重复。 |
| `interface` | 否 | `cli`（默认）或 `mcp`。只和 `program` 一起用。 |
| `argv` | 否 | 仅 CLI。动作 → 参数模板（1–16 个字符串）。见[计算机使用](#计算机使用)。 |
| `mcp_args` | 否 | 仅 MCP。程序名之后的固定参数，最多 16 个。不是 shell 命令。 |
| `mcp_tool` | 否 | 仅 MCP。动作 → 该服务自己的工具名。默认就是动作名。 |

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

如果占位符位于某个 argv 元素的开头（`"{query}"`），以 `-` 开头的值会被拒绝，返回 `invalid_args`，因为程序会把这个值当成自己的选项。位于元素内部的占位符（`"--regexp={pattern}"`）接受任何值。

没有 FinShield 时，`in` 是起始目录，不是隔离墙。shell 或工作区命令仍然可以访问该用户账户能够访问的任何内容。当文件里有工作区条目时，`fintetherd install` 会把这句提示打印一次，然后接受主人的选择。FinShield 是另一个产品；用它启动 `fintetherd connect` 时，它会限制命令的活动范围（见[限制命令](#限制命令)）。

已列出的条目在被调用时就会运行，主人不在设备旁也一样。未列出的调用不会运行。这条路径没有逐次调用的主人批准。

### 计算机使用

计算机使用条目指定一个已安装的程序，以及这个程序可以执行的动作。它既不是命名命令，也不是工作区。智能体不能选择程序，也不能传入 shell 命令。`fintetherd install` 不写这种条目；编辑 `access.toml` 之后运行 `approve-access`。主人路径的 `tools.toml` 不是退路，也没有计算机使用这种条目。网关仍然只转发 `list_devices` 和 `call_device_tool`。

程序的文件名不能是 shell（`sh`、`bash`、`zsh`、`dash`、`ksh`、`fish`、`csh`、`tcsh`、`pwsh`、`powershell`、`cmd`、`cmd.exe`）。`argv` 和 `mcp_args` 拒绝这些名字，以及 `-c`、`--command`、`-lc`、`-ic`。

`DISPLAY` 和 `WAYLAND_DISPLAY` 不在基本环境里。程序需要图形会话时，把它们写进 `env`。

一次调用只执行一个动作，然后设备停止该进程组，包括程序自己启动的进程。命令行程序应当自己退出。`interface` 为 `mcp` 时，设备用 `mcp_args` 为这一次调用启动程序，在 stdin 上写入换行分隔的 JSON-RPC（一次 `initialize`、一次 `notifications/initialized`、一次 `tools/call`），读到对应结果后停止进程。服务不会留在运行中。

`list_devices` 公布 `{条目}_{动作}`（例如 `desk_screenshot`）。条目自己的 `name` 不是工具，调用它返回 `not_allowed`。每个公布的工具带有 `computer: true`、`shell: false`、`confined: false`、`finshield: "unverified"`、`action`，以及固定的 `input_schema`。模式里没有的参数（包括 `program` 或 `command`）返回 `invalid_args`，并且不会启动程序。作为整个参数的占位符不能以 `-` 开头。

| 动作 | 参数 |
|---|---|
| `screenshot` | 无（`{}`） |
| `click` | `x` 和 `y`，0 到 100000 的整数；可选 `button`：`left`、`right` 或 `middle` |
| `type` | `text`，1–4000 个字符，不含 NUL |
| `key` | `key`，1–64 个 `[A-Za-z0-9_+-]` 字符 |

`interface = "cli"` 时，`[allow.argv]` 是已安装程序实际接受的参数。占位符是 `{output}`、`{x}`、`{y}`、`{button}`、`{text}`、`{key}`，并且只能用该动作允许的那些。点击必须包含 `{x}` 和 `{y}`；输入必须包含 `{text}`；按键必须包含 `{key}`。模板含有 `{button}` 而智能体没有给时，设备使用 `left`。模板没有 `{button}` 时，传入 `button` 会得到 `invalid_args`。`{output}` 是设备为这一次调用在临时目录里创建的文件，调用结束时删除。省略 `argv` 时的默认值是 `screenshot --output {output}`、`click --x {x} --y {y}`、`type --text {text}`、`key --key {key}`。这些默认值并不适合每一个程序；请写成该程序接受的参数。

`interface = "mcp"` 时，`[allow.mcp_tool]` 给出每个动作在该服务上的工具名。设备发送的参数是：`screenshot` 为 `{}`，`click` 为 `x`、`y` 和 `button`（默认 `left`），`type` 为 `text`，`key` 为 `key`。

截屏是图像，不是命令文本。设备接受 PNG 或 JPEG：来自 `{output}` 文件、stdout 上的原始图像字节、整段 stdout 都是 PNG 或 JPEG 的 base64，或 MCP 结果里的第一个图像块。这些字节不会再作为文本返回。其他 stdout（例如文件截屏旁边的 JSON）仍是文本。图像上限为 8 MiB。超过后调用停止，`error_code` 为 `image_limit`，图像被丢弃。文本流仍是 1 MiB（`output_limit`）。

图像字节走 `output` 帧，`stream` 为 `image/png` 或 `image/jpeg`。设备的结果帧不携带图像。网关检查魔数和 8 MiB 上限，然后在文本结果旁边加上 MCP 内容块 `{ "type": "image", "data": "<base64>", "mimeType": "image/png" }` 或 `image/jpeg`。文本结果里没有这段 base64。网关审计不保存图像。

设备审计在 `standard_call_started` 中写入 `action`。`standard_call_finished` 写入 `action` 和 `image_bytes`（只是长度，包括 0）。不保存截屏。

计算机使用不经由 FinShield 运行。受限进程能否截屏并发送输入尚未验证。用 FinShield 启动 `connect` 时，计算机使用调用返回 `confinement_failed`，并且不会启动程序。不用 FinShield 时，它以设备用户的账户运行，和其他不受限制的条目一样。这里不增加逐次调用的主人确认。

```toml
[[allow]]
name = "desk"
description = "This screen"
program = "/usr/local/bin/usecomputer"
actions = ["screenshot", "click", "type", "key"]
env = ["DISPLAY"]
timeout = "30s"

[allow.argv]
screenshot = ["screenshot", "{output}", "--json"]
click = ["click", "-x", "{x}", "-y", "{y}"]
type = ["type", "{text}"]
key = ["press", "{key}"]
```

```toml
[[allow]]
name = "hands"
description = "This screen, one MCP call at a time"
program = "/usr/local/bin/open-computer-use"
actions = ["screenshot"]
interface = "mcp"
mcp_args = ["mcp"]

[allow.mcp_tool]
screenshot = "capture_display"
```

`mcp_tool` 必须是该服务实际公布的工具名。`capture_display` 是某一个服务在 macOS 上的工具，不是 FinTether 规定的名字。在 Linux 上，同一程序的全桌面截屏是 CLI 命令 `screenshot`，应写成 `interface = "cli"`。如何安装该程序或 usecomputer，并从智能体调用：[远程计算机使用](computer-use.md)（英文）。

### 主人对文件的批准

- `fintetherd install` 会把它写出的文件的 SHA-256 摘要记录在 `<数据目录>/access.approved`（权限 `0600`）。
- 当 `access.toml` 与这条记录不一致时，调用会被拒绝，返回 `access_file_changed`，不会启动任何进程。同样的状态下，`fintetherd connect` 拒绝启动。
- `fintetherd approve-access --data-dir …` 会列出每个条目允许的内容，并要求确认。它需要终端。正在运行的 `connect` 会在几秒内发现新的批准并重新连接，让 `list_devices` 显示新的条目。
- 在这条规则之前安装的设备没有记录。升级后运行一次 `approve-access`。
- 没有 FinShield 时，工作区命令以主人的账户运行，可以同时改写这两个文件。这条记录能阻止只改 `access.toml` 的修改生效；它不能代替限制命令。

### 环境变量

命令不会继承 `fintetherd` 的环境。它得到 `PATH`、`HOME`、`USER`、`LOGNAME`、`SHELL`、`LANG`、`LANGUAGE`、`TZ`、`TERM`、`TMPDIR`、所有 `LC_*` 变量，以及条目 `env` 里列出的名字，并且只包含守护进程已设置的那些。`env` 里的名字是 1–64 个 `[A-Za-z0-9_]` 字符，不能以数字开头。

当 FinShield 限制命令时，这些值作为 `/usr/bin/env` 的参数传入，在命令运行期间可以在设备的进程列表里看到。

### 限制命令

`fintetherd connect --execution-backend finsafe --finsafe-bin <路径>`（或 `FINTETHER_EXECUTION_BACKEND=finsafe` 加 `FINSAFE_BIN`）会让每个条目都经由 FinShield 运行。不带这个参数时，命令不受限制，`connect` 会说明这一点。

在 FinShield 之下，命令：

- 只能写入条目的 `in` 文件夹和 `write` 文件夹；
- 可以读取系统文件夹、条目的 `read` 文件夹；在 Linux 上还可以读取可写文件夹所在的顶层目录树中的其余内容，FinShield 内置凭据清单隐藏的部分除外；
- 不能读取或修改设备数据目录（`access.toml`、`access.approved`、设备令牌和密钥、审计日志）；
- 没有网络，除非条目设置了 `network = true`。

对文件夹的要求：每个都必须存在，不能是 `/`，也不能位于设备数据目录之内。FinShield 还会对命令隐藏每个可写文件夹顶层的 `.env`、`.env.local` 和 `.env.production`；子文件夹里的同名文件仍可读取。

设备在出问题时拒绝运行，而不是放行：

- FinShield 缺失或不可用时，`connect` 退出。
- 上线之前，`connect` 会经由 FinShield 运行一条测试命令。只有当这条命令进不了数据目录、能写入自己的文件夹、并且退出码被正确报告时，设备才会启动。
- 无法被限制的调用返回 `confinement_failed`，绝不会改为不受限制地运行。
- 计算机使用条目不受限制。带上这个参数时，这类调用返回 `confinement_failed`，并且不会启动。见[计算机使用](#计算机使用)。

`list_devices` 里的每个工具都会说明它是否受到限制（见 [MCP](#mcp)）。安装和局限：[FinShield 与 fintetherd](finshield.zh-Hans.md)。

### 时限、输出、退出码

- 每次运行在自己的 `timeout` 到达时停止。结果是 `error_code: "timed_out"`、`timed_out: true`，以及停止前已经捕获的输出。
- 每次运行都在自己的进程组里启动。运行退出、超时、达到输出上限或被取消时，设备会停止整个进程组，包括命令启动的后台任务。命令不能靠留下后台进程让调用一直不结束。
- 当智能体不再等待调用（它到网关的 HTTP 请求或事件流结束）、绑定被撤销，或设备失去与网关的会话时，调用会被取消。网关通知设备，设备停止命令。被取消但仍有接收方的调用以 `error_code: "cancelled"` 结束。
- 一台设备一次只运行一个调用。发给这台设备的其他调用依次等待。
- 进程仍在运行时，stdout 和 stderr 就会发给智能体（工具调用响应流上的 MCP `notifications/message`）。最终结果会再次带上已捕获的输出，并在进程退出时带上 `exit_code`。超时没有退出码。
- 输出是 UTF-8 文本。跨两次读取被拆开的字符会保持完整；不是有效 UTF-8 的字节变成 `U+FFFD`。
- 每路文本输出最多 1 MiB。超过后运行停止，`error_code` 为 `output_limit`。截断点落在字符边界上。
- 计算机使用的图像另有 8 MiB 上限。超过后调用停止，`error_code` 为 `image_limit`。见[计算机使用](#计算机使用)。
- 在设备和网关之间，输出只通过流式帧传送，每帧最多 4 KiB 文本；设备的最后一帧只带状态，不带输出。网关用这些帧拼出最终结果。序列化后超过 48,000 字节的 `args` 会被拒绝，返回 `invalid_args`。

## MCP

智能体带着 bearer 令牌调用 `{网关来源}/mcp`。

`tools/list` 公布两个网关工具：

- `list_devices` — 登记到这个智能体的每一台设备，包括离线的。每条包含 `device_id`、`display_name`、`status`（`online` 或 `offline`）、`last_seen_unix_ms`，以及设备上次连接时的 `tools`。每个工具有 `name`、`description`、`input_schema`、`shell` 和 `confined`：设备经由 FinShield 运行它时为 `true`。受限制的工具还带有 `network`（`true` 或 `false`）。计算机使用工具还带有 `computer: true`、`action` 和 `finshield: "unverified"`，并且 `confined` 始终为 `false`。
- `call_device_tool` — 一台设备。参数：`device_id`、`tool`（允许清单里的 `name`，计算机使用则是 `{条目}_{动作}`）、`args`（对象）。

结果：

| 情况 | `error_code` |
|---|---|
| 这个智能体没有绑定那台设备 | `unbound` |
| 设备没有活动会话，或会话在结果到达前结束 | `offline` |
| 名字不在 `access.toml` 里 | `not_allowed` |
| 运行到达时限 | `timed_out` |
| 参数与条目不符 | `invalid_args` |
| 某一路文本输出超过 1 MiB | `output_limit` |
| 计算机使用的图像超过 8 MiB | `image_limit` |
| 设备上的 `access.toml` 缺失或无法解析 | `access_file_invalid` |
| `access.toml` 在主人批准之后被改动 | `access_file_changed` |
| FinShield 无法限制该命令，或没有报告它的结果 | `confinement_failed` |
| 调用在完成前被停止 | `cancelled` |
| 调用运行期间绑定被撤销 | `revoked` |
| 网关或设备无法写入审计记录 | `audit_unavailable` |
| 设备无法启动该程序 | `unavailable` |
| 在 Windows 上调用了工作区条目，或 `.bat`、`.cmd` 程序 | `shell_unsupported` |

`call_device_tool` 不会一次发给多台设备。要用多台设备时，智能体按每个 `device_id` 分别调用。

## 审计

两端各自保存一份带哈希链的 JSON 行日志。两份日志都不保存命令行、占位符的值或输出；参数只以摘要出现。两端的 `call_id` 相同。

| 位置 | 文件 | 记录 |
|---|---|---|
| 设备 | `<数据目录>/standard-audit/events.jsonl` | `standard_start`（限制方式、FinShield 版本、允许清单的摘要）、`standard_call_started`（`call_id`、`tool`、`args_digest`、`confinement`；计算机使用还有 `action`）、`standard_call_finished`（`duration_ms`、`exit_code`、`timed_out`、`error_code`、输出大小；计算机使用还有 `action` 和 `image_bytes`，只是图像长度） |
| 网关 | 网关数据目录下的 `owner-audit.jsonl` | `standard_call`，`result` 先是 `dispatched`，然后是 `completed`、某个错误码、`offline`、`cancelled` 或 `revoked` 之一；`standard_revoke` |

如果网关写不了 `dispatched` 记录，或设备写不了开始记录，调用会被拒绝，返回 `audit_unavailable`。
