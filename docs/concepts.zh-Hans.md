[English](concepts.md) · **简体中文**

# 概念与术语

动手之前先读一遍。每个术语先用大白话解释，再给出你在其他指南里会看到的参数名或文件名。

## 全貌

```
 你的智能体（云端或某台电脑）            你的网关（你运行的机器）                 你的设备（Mac / Linux）
 Cursor · Codex · 自己的框架   ──►    fintether-gateway                  ◄──     fintetherd
      HTTPS + OAuth 令牌              OAuth 登录 · /mcp · 转发                   通过安全 WebSocket 主动外连
                                     （一个 HTTPS 端口）                        只运行 access.toml 中的条目
```

智能体从不直接连接设备，设备也从不接受外来连接。两者都连到你的网关。网关确认智能体是谁并转发调用；设备决定运行什么。

另见[架构图](architecture.png)和 [47 秒视频](../README.zh-Hans.md)。

## 两条信任路径

设备与你的网关保持一条**向外的会话**，每个**智能体**用 **OAuth 2.1 + PKCE** 登录。两者不共享凭据。它们在设备上交汇：设备批准每次智能体登录，设备的 `access.toml` 决定运行什么。

```mermaid
sequenceDiagram
    autonumber
    participant Owner as 所有者（在设备旁）
    participant Dev as fintetherd（设备）
    participant GW as fintether-gateway
    participant Agent as MCP 智能体

    Note over Agent,GW: 智能体登录（OAuth 2.1 + PKCE）
    Agent->>GW: client_id: HTTPS metadata URL (preferred), or POST /oauth/register
    Agent->>GW: GET /oauth/authorize (PKCE S256)
    GW->>Agent: 页面显示一次性登录码

    Note over Owner,GW: 设备绑定与批准（安装时）
    Owner->>Dev: fintetherd install：网关、代码、工作区 / 命令
    Dev->>GW: 带代码的绑定请求（HTTPS）
    Dev->>Owner: 显示智能体，请求确认
    Owner->>Dev: yes（写入 access.toml）
    Dev->>GW: 确认绑定
    GW->>Agent: 登录继续，智能体兑换令牌
    Dev->>GW: fintetherd connect（向外的 WebSocket，保持打开）

    Note over Agent,Dev: 工具调用（设备必须在线）
    Agent->>GW: MCP call_device_tool（bearer 令牌）
    GW->>GW: 令牌有效？智能体绑定了这台设备？设备在线？
    GW->>Dev: 通过设备的会话转发
    Dev->>Dev: 名字在 access.toml 中？运行
    Dev-->>Agent: stdout / stderr 流，然后是退出码
```

之后的电脑使用智能体签发的绑定码，而不是登录码。之后的登录在已经绑定该智能体的电脑上用 `fintetherd approve-signin` 批准。

如果设备离线，或 `fintetherd connect` 没有运行，调用会立即以 `offline` 失败。**没有**离线队列。

## 组成部分与角色

| 术语 | 大白话 | 在哪里看到 |
|---|---|---|
| **网关**（Gateway） | 位于中间、属于你自己的一台小服务器。它为智能体办理登录，记录每个智能体绑定了哪些设备，并转发调用。它不决定设备可以运行什么。 | `fintether-gateway` 程序 |
| **设备**（Device） | 你希望智能体使用其文件或工具的电脑。 | 运行 `fintetherd` |
| **fintetherd**（设备守护进程） | 设备上的程序。它保存 `access.toml`，只运行其中列出的内容。“守护进程”就是指它在后台一直运行。 | `fintetherd install`、`connect`、`approve-signin` |
| **所有者**（Owner） | 就是你。你运行网关和设备，并在每台设备上决定智能体可以运行什么。 | 设备的终端 |
| **智能体**（Agent） | 调用工具的 AI 程序：Cursor、Codex、你自己的框架。FinTether 也称智能体为“MCP 客户端”。 | 智能体的 MCP 设置 |
| **MCP**（Model Context Protocol） | AI 智能体发现和调用工具的通用方式。你的网关提供一个 MCP 地址。 | `https://<你的网关>/mcp` |

## 网关相关的词

| 术语 | 大白话 | 例子 |
|---|---|---|
| **来源**（Origin，网关来源） | 你网关的精确地址：`https://主机:端口`，后面不带任何内容。设备和智能体都必须使用这个完全相同的字符串。主机或端口不同就会被拒绝。 | `--owner-origin https://gw.example.com:8788` |
| **标准模式**（Standard mode） | 本指南中运行网关的方式。传入 `--owner-origin` 即开启。 | `fintether-gateway --owner-origin …` |
| **设置密码** | 你在网关本机设置页上选定一次的密码。它让网关进程开始提供服务。它不用于授权设备、智能体或命令。 | `http://127.0.0.1:8790/setup` |
| **TLS 证书** | 证明网关身份并加密连接的两个文件：证书（公开，通常叫 `fullchain.pem`）和私钥（保密，通常叫 `privkey.pem`）。 | `--tls-cert fullchain.pem --tls-key privkey.pem` |
| **证书颁发机构（CA）** | 签发证书的一方。Let's Encrypt 这样的公共 CA 到处都被信任。私有或自签名 CA 是你自己创建的，这时每台设备和每个智能体都必须拿到它的 `ca.pem`。 | [TLS 选项](gateway-setup.zh-Hans.md) |
| **http-bind** | 网关 HTTPS 监听的地址和端口（名字是历史原因）。默认 `127.0.0.1:8788`（只有本机）。用 `0.0.0.0:8788` 让其他机器能访问。 | `--http-bind 0.0.0.0:8788` |
| **owner-setup-bind** | 一次性设置页面的监听地址。它是明文 HTTP，所以留在 `127.0.0.1`。从其他电脑访问时用 SSH 隧道。设置完成后永久关闭（HTTP 410）。 | `--owner-setup-bind 127.0.0.1:8790` |
| **数据目录** | 网关存放数据库和签名密钥的地方。要备份，不要修改。 | `--data-dir /var/lib/fintether/gateway-data` |
| **反向代理** | 放在服务器前面的 nginx、Caddy 或 Cloudflare 的橙色云代理。网关不能放在反向代理后面：它自己持有证书，并拒绝经过代理的请求（`forwarded_header_forbidden`）。 | |
| **旧版令牌模式**（legacy token mode） | 一个旧的开发者模式，忘了传 `--owner-origin` 时就会进入，并要求设置 `FINTETHER_ADMIN_TOKEN`。绝不要使用。 | |

## 设备相关的词

| 术语 | 大白话 | 在哪里 |
|---|---|---|
| **绑定**（Bind） | 在 `fintetherd install` 时把设备与一个智能体关联起来。你输入一个一次性代码，并在设备的终端上确认智能体。 | 数据目录中的 `pairing.json` |
| **登录码** | 智能体登录页面上显示的一次性代码（`XXXX-XXXX-XXXX-XXXX`，10 分钟）。第一台设备时输入 `install`，之后的登录时输入 `approve-signin`。 | `/oauth/authorize` 页面 |
| **绑定码** | 已登录的智能体为添加另一台电脑而签发的一次性代码。格式和有效期相同。 | `POST /v1/device-binding-codes` |
| **`access.toml`** | 设备上的允许清单。每条 `[[allow]]` 是一个工具。已列出的条目被调用时就会运行；其他一切都在设备上被拒绝。文件被修改后，在你用 `fintetherd approve-access` 批准之前会被拒绝。权限 `0600`。 | `<数据目录>/access.toml` |
| **工作区条目** | 带 `shell = true` 的条目：智能体提供命令行，命令从你指定的某个文件夹开始运行。 | `in = ["~/code/app"]` |
| **命名命令** | 只有一条精确 argv 的条目，可以带由智能体填写的 `{占位符}`。 | `run = ["make", "build"]` |
| **`in`** | 条目的起始目录。它不是隔离墙：命令可以访问你的用户账户能访问的任何内容。 | |
| **FinShield** | 另一个产品，用操作系统级沙箱限制命令在电脑上能做什么。可选，强烈推荐。 | [FinShield](finshield.zh-Hans.md) |

## 智能体相关的词

| 术语 | 大白话 |
|---|---|
| **OAuth 2.1** | 标准的“用…登录”流程。智能体打开你网关上的一个页面，在设备批准这次登录后拿到令牌。 |
| **Client ID** | 网关用来识别某个智能体的名字。它可以是公网 HTTPS 元数据文档的 URL（首选），也可以是智能体通过 `POST /oauth/register` 获得的 `agent_…`（备选）。仅有 client ID 拿不到令牌。 |
| **重定向地址（回调）** | 登录后浏览器返回的地址，通常是智能体在本机开启的一个小监听，例如 `http://localhost:8787/callback`。必须与登记的某一个完全一致。 |
| **PKCE** | 一项额外检查，把登录过程与发起它的智能体绑定。智能体会自动处理。 |
| **访问令牌 / 刷新令牌** | 智能体的临时钥匙。访问令牌有效 1 小时；刷新令牌每次使用都会轮换。 |
| **`list_devices`** | 登记到该智能体的每一台设备，包括离线的，带 `online` / `offline` 状态。 |
| **`call_device_tool`** | 在一台设备上运行一条 `access.toml` 条目。输出以流的形式返回；退出码（或超时）在最后给出。 |
