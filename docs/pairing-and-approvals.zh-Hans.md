[English](pairing-and-approvals.md) · **简体中文**

# 设备、登录与撤销

在 FinTether 中，访问权限在设备上决定。网关确认智能体是谁并转发调用；它没有用来授予工具或批准调用的页面。本页列出日常操作。完整参考见 [Standard 路径](standard-path.zh-Hans.md)和 [Standard 契约](standard-contract.zh-Hans.md)。

| 谁 | 决定什么 |
|---|---|
| **你，在设备旁** | 设备绑定到哪个智能体，以及该智能体可以在这里运行什么（`access.toml`） |
| **网关** | 调用者是否持有某个已登记智能体的有效令牌，以及该智能体绑定了哪些设备 |
| **智能体** | 调用哪一台已绑定的设备，以及何时调用 |

## 绑定第一台设备

智能体打开它的登录页面，页面上显示一个登录码。在设备上运行 `fintetherd install`，输入网关地址和登录码，选择工作区访问、命名命令或两者都要，然后确认终端上显示的智能体。这样会绑定设备、写入 `access.toml`，并批准智能体的登录。步骤：[快速开始](getting-started.zh-Hans.md)。

## 添加另一台电脑

已登录的智能体签发一个绑定码：

```http
POST /v1/device-binding-codes
Authorization: Bearer <access_token>
Content-Type: application/json

{}
```

绑定码（`XXXX-XXXX-XXXX-XXXX`）只能用一次，10 分钟内有效。在新电脑上把它输入 `fintetherd install`。智能体有了设备之后，新电脑上的登录码会被拒绝；请使用绑定码。

## 批准新的登录

当智能体再次登录（新会话，或丢失刷新令牌之后），它的登录页面会显示一个新的登录码。在任何已经绑定该智能体的电脑上：

```sh
fintetherd approve-signin --data-dir ~/.fintether
```

它会显示智能体以及它能访问多少台设备，并等待确认。获批的登录可以访问该智能体的所有设备，每台仍受本机 `access.toml` 约束。绑定到其他智能体的设备不能批准它。

## 修改设备允许的内容

编辑设备数据目录中的 `access.toml`。设备在下一次调用时重新读取它。每条 `[[allow]]` 是一个工具；不在文件里的名字会在设备上被拒绝，即使网关转发了这次调用。字段见 [Standard 契约中的允许清单文件](standard-contract.zh-Hans.md#允许清单文件)。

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
