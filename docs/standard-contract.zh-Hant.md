# FinTether Standard 契約

這是 FinTether Standard 裡裝置存取的契約。只涵蓋 Mac 和 Linux。Windows 上的裝置常駐程式不在這份契約裡。

允許清單在裝置上。閘道器負責確認智能體身份並轉送呼叫。它不決定這台裝置上有哪些命令，也不能自行增加命令。

## 智能體身份

- 智能體是閘道器的 OAuth 2.1 公開客戶端（依 MCP 授權）。
- 智能體用 `POST /oauth/register` 登記（動態客戶端登記）。閘道器回傳一個穩定的 `client_id`，以 `agent_` 開頭。
- 然後智能體使用帶 PKCE `S256` 的授權碼。資源是 `{閘道器來源}/mcp`。範圍是 `fintether.device`。
- 登記時不要求裝置主人打開閘道器頁面去填寫工具名稱。沒有有效存取權杖的呼叫者會被拒絕（`401`，以及指向受保護資源元資料的 `WWW-Authenticate`）。
- 存取權杖有效期 **1 小時**。重新整理權杖會輪換。重複使用已用過的重新整理權杖會丟掉該客戶端的權杖。

## 裝置綁定碼

- 已認證的智能體用 `POST /v1/device-binding-codes` 簽發綁定碼。
- 綁定碼是 Crockford 字母表中的 16 個字元，顯示為 `XXXX-XXXX-XXXX-XXXX`。
- 它 **只能使用一次**，從簽發起 **10 分鐘**（`600` 秒）內有效。
- 裝置主人在那台電腦上把它輸入 `fintetherd install`。裝置會顯示智能體的 `client_id`，並在儲存綁定之前要求確認。
- 閘道器記下 `client_id` ↔ `device_id`，以便轉送。這份目錄不是允許清單。
- 第二台裝置使用同一智能體簽發的新綁定碼。擴大智能體可以執行的內容，或改綁另一個智能體，都要再次在這台裝置上操作。
- 智能體可以刪除自己的目錄紀錄（`POST /v1/device-binds/revoke`）。這會停止呼叫，不會增加命令。

## 允許清單檔案

路徑：`<資料目錄>/access.toml`，權限 `0600`，擁有者是執行 `fintetherd` 的使用者。裝置在每次呼叫時重新讀取它。

`fintetherd install` 提供三種選擇：工作區、命名命令，或兩者都要。檔案至少有一條、至多 32 條。

每一條 `[[allow]]` 都是這台裝置上的一個工具。沒有內建工具目錄。不在檔案裡的名稱會在裝置上被拒絕，即使閘道器把呼叫轉了過來。

### 欄位

| 欄位 | 是否必要 | 意義 |
|---|---|---|
| `name` | 是 | 工具名稱。`[A-Za-z0-9_-]`，1–64 個字元，在檔案內唯一。 |
| `description` | 是 | 顯示給智能體。1–512 個字元。 |
| `run` | 命名命令 | 精確的 argv。1–32 個字串。用 `{arg}` 表示由智能體填寫的值。 |
| `shell` | 工作區 | `true` 表示工作區條目。不能和 `run` 同時出現。 |
| `in` | 工作區：必要。命名命令：可選 | 起始目錄。一個字串；工作區也可以是 1–16 個字串的陣列。載入檔案時 `~/` 會展開為裝置使用者的主目錄。 |
| `timeout` | 否 | 時長：`[1-9][0-9]{0,3}[smh]`，最長 `24h`。預設 **`30m`**。 |
| `args` | 出現 `{arg}` 時 | 佔位符名稱 → 說明。每個佔位符都要有一項，每一項也都必須被用到。 |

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

工作區（智能體提供命令列；主人不必逐個列出建置工具）：

```toml
[[allow]]
name = "app_workspace"
description = "Build, test and edit my app"
shell = true
in = ["~/code/app"]
timeout = "30m"
```

工作區工具的參數是固定的：

| 參數 | 是否必要 | 意義 |
|---|---|---|
| `command` | 是 | 命令列。裝置用 `/bin/sh -c` 執行它。 |
| `cwd` | 否 | 起始目錄。必須是該條目 `in` 中的一個路徑。預設是第一個。 |

`in` 是起始目錄，不是隔離牆。shell 或工作區命令仍然可以存取該使用者帳戶能夠存取的任何內容。FinShield 是另一個產品，它可以限制命令的活動範圍。當檔案裡有工作區條目時，`fintetherd install` 會把這句提示印出一次，然後接受主人的選擇。

已列出的條目在被呼叫時就會執行，主人不在裝置旁也一樣。未列出的呼叫不會執行。

### 時限、輸出、結束碼

- 每次執行在自己的 `timeout` 到達時停止。結果是 `error_code: "timed_out"`、`timed_out: true`，以及停止前已經擷取的輸出。
- 行程仍在執行時，stdout 和 stderr 就會發給智能體（工具呼叫回應串流上的 MCP `notifications/message`）。最終結果會再次帶上已擷取的輸出，並在行程結束時帶上 `exit_code`。逾時沒有結束碼。
- 每路輸出最多 1 MiB。超過後執行停止，`error_code` 為 `output_limit`。

## MCP

智能體帶著 bearer 權杖呼叫 `{閘道器來源}/mcp`。

`tools/list` 公布兩個閘道器工具：

- `list_devices` — 登記到這個智能體的每一台裝置，包括離線的。每條包含 `device_id`、`display_name`、`status`（`online` 或 `offline`）、`last_seen_unix_ms`，以及 `tools`（裝置上次連線時的名稱、說明和輸入模式）。
- `call_device_tool` — 一台裝置。參數：`device_id`、`tool`（允許清單裡的 `name`）、`args`（物件）。

結果：

| 情況 | `error_code` |
|---|---|
| 這個智能體沒有綁定那台裝置 | `unbound` |
| 裝置沒有活動工作階段 | `offline` |
| 名稱不在 `access.toml` 裡 | `not_allowed` |
| 執行到達時限 | `timed_out` |
| 參數與條目不符 | `invalid_args` |

`call_device_tool` 不會一次發給多台裝置。要用多台裝置時，智能體按每個 `device_id` 分別呼叫。
