[English](pairing-and-approvals.md) · **简体中文**

# 设备、登录与撤销

在 FinTether 中，访问权限在设备上决定。网关确认智能体是谁并转发调用；它没有用来授予工具或批准调用的页面。本页列出日常操作。完整参考见 [Standard 路径](standard-path.zh-Hans.md)和 [Standard 契约](standard-contract.zh-Hans.md)。

| 谁 | 决定什么 |
|---|---|
| **你，在设备旁** | 设备绑定到哪个智能体，以及该智能体可以在这里运行什么（`access.toml`） |
| **网关** | 调用者是否持有某个已登记智能体的有效令牌，以及该智能体绑定了哪些设备 |
| **智能体** | 调用哪一台已绑定的设备，以及何时调用 |

## 绑定第一台设备

先发起智能体的登录，让网关页面上出现一次性登录码（`XXXX-XXXX-XXXX-XXXX`）。在 Mac 或 Linux 电脑上运行 `fintetherd install`，输入网关地址和这个登录码，选择工作区文件夹、命名命令或两者都要，然后确认终端上显示的智能体。完成 install 才算完成这次登录。步骤：[快速开始](getting-started.zh-Hans.md)。

请保持登录页面打开。登录码 **10 分钟后过期**。在页面保持打开期间，请在 **约一分钟内** 完成 **`fintetherd install`** ——这是与 10 分钟有效期不同的较短窗口（Hermes 等 OAuth 客户端对时间更敏感）。

## 添加另一台电脑

智能体已经至少有一台设备之后，**不要发起新的智能体登录**，也**不要在新电脑上输入登录码**。智能体一旦已有设备，新电脑上的登录码会被拒绝。添加电脑请改用 **绑定码**。

签发绑定码 **不是** MCP 工具。网关的 MCP 接口只提供 `list_devices` 和 `call_device_tool`。不要在聊天里让智能体「生成绑定码」。

用该智能体在先前登录中拿到的访问令牌发起请求即可签发：

```sh
curl -sS --cacert /path/to/ca.pem -X POST "https://<网关>/v1/device-binding-codes" \
  -H "Authorization: Bearer <access_token>" -H 'Content-Type: application/json' -d '{}'
```

（私有或测试 CA 才需要 `--cacert`。）JSON 回复中的 `binding_code` 格式为 `XXXX-XXXX-XXXX-XXXX`，只能用一次，**10 分钟内有效**。

**令牌从哪来：**若你按过[本地试用](standard-quickstart.md)，用该指南里 OAuth 交换得到的 `$TOKEN`。若智能体通过 MCP 客户端登录，令牌由该客户端保管；签发仍然是同样的 HTTP 请求加 `Authorization: Bearer`，不是在 MCP 聊天里提示智能体。

**在新电脑上：**

1. 如未安装，先安装 `fintetherd`（[安装脚本](getting-started.zh-Hans.md#1-安装)）。
2. 运行 `fintetherd install`（可选 `--data-dir` 和 `--name`）。
3. 输入 **网关地址** 和 **绑定码**（不是登录码）。
4. 选择工作区访问、命名命令或两者都要——这台设备会有自己的 `access.toml`。
5. 按提示确认智能体。
6. 在这台电脑上保持 `fintetherd connect` 运行。

每台绑定设备各自维护允许清单。同一智能体仍可用 `list_devices` 和 `call_device_tool` 调用任意一台。

## 批准新的登录

**不是用来加设备的。** `fintetherd approve-signin` 只用于 **同一智能体** 需要 **重新登录**（新的 OAuth 会话，或丢失刷新令牌之后）。在 **已经绑定该智能体** 的电脑上运行——不是在你正要新加的那台电脑上。

此时智能体的登录页面会显示新的登录码。在任何已经绑定该智能体的电脑上：

```sh
fintetherd approve-signin --data-dir ~/.fintether
```

它会显示智能体以及它能访问多少台设备，并等待确认。获批的登录可以访问该智能体的所有设备，每台仍受本机 `access.toml` 约束。绑定到其他智能体的设备不能批准它。

## 修改设备允许的内容

编辑设备数据目录中的 `access.toml`，然后在那台设备的终端上运行 `fintetherd approve-access --data-dir <目录>`。它会显示每个条目允许的内容，并要求确认。在你批准之前，设备会以 `access_file_changed` 拒绝每一次调用，所以不是你做的修改不会自行生效。每条 `[[allow]]` 是一个工具；不在文件里的名字会在设备上被拒绝，即使网关转发了这次调用。字段见 [Standard 契约中的允许清单文件](standard-contract.zh-Hans.md#允许清单文件)。

已列出的条目在被调用时就会运行，你不在时也一样。网关上没有审批步骤。

## 让智能体停止使用某台设备

从智能体一侧：

```http
POST /v1/device-binds/revoke
Authorization: Bearer <access_token>
Content-Type: application/json

{"device_id":"<id>"}
```

这会从网关的目录中删除这条绑定。之后对那台设备的调用返回 `unbound`。在设备上，你也可以停止 `fintetherd connect`，或从 `access.toml` 中删除条目。

要绑定另一个智能体，或让设备改用另一个网关，就要用一个新的、空的 `--data-dir` 重新安装。
