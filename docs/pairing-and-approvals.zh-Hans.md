[English](pairing-and-approvals.md) · **简体中文**

# 配对与审批：谁可以做什么

FinTether 有两道独立的“门”，钥匙都在你（所有者）手里：

1. **设备之门：**设备只有在你完成配对后才能连接你的网关。
2. **智能体之门：**智能体只有在你为它办理登录并选定工具后才能调用工具。每次写入还需要你点击批准。

```
 你（所有者）── 配对码 ──────►  设备（fintetherd）             设备之门
 你（所有者）── 授权页面 ────►  智能体（OAuth 授权：工具）      智能体之门
 你（所有者）── 点击批准 ────►  每一次写入                      逐次审批
```

## 授权设备（配对）

1. 用你在设置页自己选定的密码，在 `https://<你的网关>/owner` 登录 → **Devices → Create pairing code**。配对码 **15 分钟**内有效，只能用**一次**，并且要求你在最近 15 分钟内输入过这个密码。如果已经超过，在 `/owner` 上使用 **Verify password again**（重新验证密码）。这个按钮不会改密码。
2. 在设备上运行 `fintetherd pair --data-dir <文件夹>`，输入网关地址和配对码（[详情](fintetherd.zh-Hans.md#3-将设备与网关配对)）。
3. 设备会显示它将归属的所有者账号。只有是你的账号时才输入 `yes`。

背后发生了什么：设备生成自己的密钥对，证明它持有配对码，并把网关的公钥保存（“固定”）在 `pairing.json` 中。之后 `fintetherd connect` 用自己的密钥登录，检查网关是否仍持有固定的密钥，并保持一条安全的 WebSocket 连接。设备上不保存任何密码或配对码。

在 **Devices** 页面**移除设备**：

| 操作 | 效果 |
|---|---|
| **Unpair**（取消配对） | 删除登记并断开当前连接。之后可以用新的配对码重新配对。 |
| **Revoke**（吊销） | 断开连接，并永久封禁该设备密钥。 |

两者都会立即阻止所有智能体对该设备的授权。

## 授权智能体（OAuth 授权）

1. **为智能体登记一次。**运行 `scripts/register-oauth-client.sh`，传入网关地址、智能体的回调地址和一个 client ID。它会要求输入所有者密码，并打印 `client_id`。（[接入智能体](connect-an-agent.zh-Hans.md)给出了 Cursor 和 Codex 的具体取值。）
2. **先在浏览器中以所有者身份登录**（`https://<你的网关>/owner`）。使用你在设置页自己选定的密码。FinTether 不会发邮件，也不会再显示它。如果你用了可选的终端生成步骤，密码在 `$FT/owner-password.txt`。只有在你有所有者会话时，智能体的登录链接才有效。如果页面显示 **Request refused**，先在 `/owner` 登录，再重新从智能体发起登录。**Verify password again**（重新验证密码）要的是这同一个密码。它刷新大约 15 分钟的新鲜度，不是新密码。
3. **从智能体发起登录。**智能体会打开你网关的授权页面。
4. **在授权页面上**选择设备，填写该智能体可以使用的工具，用空格分隔，例如 `fs_read` 或 `fs_read fs_write say_hi`。不接受通配符。点击批准。浏览器随后打开该智能体已登记的回调。重新登录所有者会轮换会话，因此在那次登录之前打开的批准表单必须从智能体重新发起。
5. 智能体获得一个只针对该设备、只包含这些工具的令牌。

令牌有效期 1 小时，智能体会自动刷新。**7 天**后智能体必须重新登录（重复第 2–4 步）。

在 `/owner/grants` **查看和撤销授权**。撤销会在智能体下一次请求时生效。

## 审批写入

当智能体请求写入（或调用策略中标为 `prompt` 的任何操作）时，调用不会立即执行。智能体会收到 `needs_approval` 和一个 `approval_url`。

1. 以所有者身份登录后打开该链接。页面会显示设备、工具和确切的参数。
2. 点击 **Approve**（批准）或 **Deny**（拒绝）。如果密码校验已经超过大约 15 分钟，先打开 `/owner`，使用 **Verify password again**（重新验证密码），输入同一个所有者密码。这不会改密码。然后再回到审批页。
3. 智能体用 `get_task` 查询进度，得到 `succeeded` 和结果。

待审批事项也会列在你的所有者页面上。如果等待期间 `policy.json` 被修改，该审批会失效。

策略允许的读取无需审批即可运行，标为 `intent = "read"` 的声明命令也一样，所以请谨慎标注命令。

## 查看记录

两端都保存哈希链审计日志。校验它们没有被篡改：

```sh
fintether-cli audit-verify --audit-log /var/lib/fintether/gateway-data/owner-audit.jsonl     # 网关
fintether-cli audit-verify --audit-log ~/.local/share/fintetherd/owner-wss-audit/events.jsonl  # 设备
```

链条完整时会输出 `{"ok":true,…}`。（`execution-ledger/history.jsonl` 格式不同，此命令不校验它。）
