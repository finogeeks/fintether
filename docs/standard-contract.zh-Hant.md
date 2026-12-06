# FinTether Standard 契約

這是 FinTether Standard 裡裝置存取的契約。只涵蓋 Mac 和 Linux。Windows 上的裝置常駐程式不在這份契約裡。

允許清單在裝置上。閘道器負責確認 AI 代理身份並轉送呼叫。它不決定這台裝置上有哪些命令，也不能自行增加命令。

## AI 代理身份

- AI 代理是閘道器的 OAuth 2.1 公開客戶端（依 MCP 授權），使用 PKCE `S256`。資源是 `{閘道器來源}/mcp`。範圍是 `fintether.device`。
- **首選：客戶端 ID 中繼資料文件（CIMD）。** 若 AI 代理可提供穩定的公網 HTTPS 中繼資料文件，則以該文件 URL 作為 `client_id`。閘道器在授權時擷取文件（或短期 HTTP 快取），要求 `client_id` 與 URL 完全一致，且 `redirect_uri` 須列於文件中。CIMD 僅證明有人能在該 URL 提供 JSON。登入頁與裝置提示須顯示 URL（及其主機），並標示**未驗證、自述中繼資料、非第一方**。文件中的 `client_name` 不得看起來已驗證；自述的 `first_party` / `verified` 欄位忽略。擷取不得核發權杖。
- **後備：動態客戶端登記（DCR）。** 若 AI 代理無法提供閘道器可擷取的公網 HTTPS URL（無公網文件或私網／回環／同機位址），則以 `POST /oauth/register` 登記。閘道器回傳以 `agent_` 開頭的穩定 `client_id`。登記不核發權杖。登入與裝置提示須標示**自行登記**，並顯示 `agent_*` id 與登記的 `redirect_uri`；不得看起來已驗證。自行登記的 `client_name` 不是信任信號。
- 同時支援兩者的客戶端應優先使用 CIMD。閘道器同時公布 `client_id_metadata_document_supported: true` 與 `registration_endpoint`。
- 只知道 `client_id` 拿不到權杖。每次登入都由裝置主人在裝置上核准（見[登入核准](#登入核准)）。
- 沒有有效存取權杖的呼叫者會被拒絕（`401`，以及指向受保護資源元資料的 `WWW-Authenticate`）。
- 存取權杖有效期 **1 小時**。重新整理權杖會輪換。重複使用已用過的重新整理權杖會丟掉該客戶端的權杖。

## 登入核准

- Standard 的 `GET /oauth/authorize`（`resource` = `{閘道器來源}/mcp`）不要求閘道器上擁有者登入，亦不得重新導向至 `/owner`。不會立刻重新導向至 AI 代理。頁面顯示 AI 代理名稱、`client_id`、上述登記標籤與一次性的**登入碼**（格式與綁定碼相同）。頁面每隔幾秒自動重新整理，同一請求始終顯示同一登入碼。
- 若 `client_id` 為 CIMD URL，閘道器須先驗證文件再顯示頁面。無效或不匹配中繼資料在本地拒絕（HTTP 400）。暫時擷取失敗為 HTTP 503。不得重新導向至聲稱的 `redirect_uri`。私網、回環與鏈路本地位址的元資料 URL 拒絕（應改用 DCR）。
- 若 `client_id` 未知且不是有效 CIMD URL，在本地拒絕（HTTP 400）；不得要求擁有者登入 `/owner` 完成 Standard 授權。
- 登入碼只能使用一次，**10 分鐘**內有效。每個 AI 代理同時最多開啟 32 個登入頁面，超出回傳 `429`。
- **還沒有裝置的 AI 代理：**主人把登入碼輸入 `fintetherd install`。裝置會提示該 AI 代理正在登入，並要求確認。確認後，這台裝置完成綁定，登入也隨之獲准。
- **已經有裝置的 AI 代理：**在新電腦上，`fintetherd install` 會拒絕這個登入碼（`409`，`agent_has_devices`）。主人在已經綁定該 AI 代理的電腦上執行 `fintetherd approve-signin` 並輸入登入碼。裝置會顯示該 AI 代理能存取多少台裝置，並要求確認：獲准的登入可以存取其中每一台。
- 確認後，頁面帶著 `code` 和 `state` 重新導向到 AI 代理的 `redirect_uri`。AI 代理用 PKCE verifier 在 `POST /oauth/token` 兌換授權碼。拒絕，或登入碼過期時，重新導向帶上 `error=access_denied`。
- 綁定到其他 AI 代理的裝置不能核准這次登入。

`approve-signin` 使用的裝置端點（JSON，不帶 bearer 權杖；裝置用自己的裝置權杖證明身分）：

| 端點 | 請求本文 | 回傳 |
|---|---|---|
| `POST /v1/agent-signins` | `device_token`、`code` | `claim_id`、`agent`（`client_id`、`client_name`）、`devices` |
| `POST /v1/agent-signins/confirm` | `device_token`、`claim_id` | `approved: true` |
| `POST /v1/agent-signins/cancel` | `device_token`、`claim_id` | `approved: false` |

## 裝置綁定碼

- 已認證的 AI 代理用 `POST /v1/device-binding-codes` 簽發綁定碼。
- 綁定碼是 Crockford 字母表中的 16 個字元，顯示為 `XXXX-XXXX-XXXX-XXXX`。
- 它 **只能使用一次**，從簽發起 **10 分鐘**（`600` 秒）內有效。
- 裝置主人在那台電腦上把它輸入 `fintetherd install`（並設定**顯示名稱**，透過安裝提示或 `--name`）。裝置會顯示 AI 代理的名稱和 `client_id`，並在儲存綁定之前要求確認。
- 閘道器記下 `client_id` ↔ `device_id`，以便轉送。這份目錄不是允許清單。
- 第二台裝置使用同一 AI 代理簽發的新綁定碼。擴大 AI 代理可以執行的內容，或改綁另一個 AI 代理，都要再次在這台裝置上操作。
- AI 代理可以刪除自己的目錄紀錄（`POST /v1/device-binds/revoke`）。這會停止呼叫，不會增加命令。

## 允許清單檔案

路徑：`<資料目錄>/access.toml`，權限 `0600`，擁有者是執行 `fintetherd` 的使用者。裝置在每次呼叫時重新讀取它。

### 裝置顯示名稱

- 安裝時，主人設定**顯示名稱**（`fintetherd install --name …` 或 `Name this device` 提示）。保存在本機的 `device_profile.json` 中，並在註冊與每次 `connect` 時傳給閘道器。
- `list_devices` 以 `display_name` 回傳。AI 代理可以把它展示給主人；**`call_device_tool` 仍只使用 `device_id`**。
- 名稱在去掉首尾空白後為 1–64 個 Unicode 字元；控制字元會被拒絕。同一 AI 代理下允許重複顯示名稱；用 `device_id` 區分裝置。
- 只能在裝置上改名：`fintetherd rename --name …`，`--data-dir` 須與 install 時相同。請重新啟動 `fintetherd connect`，讓下一次 hello 發布新名稱（Standard 工作階段沒有執行中改名）。閘道器或 `/owner` 不能改名。

`fintetherd install` 提供三種選擇：工作區、命名命令，或兩者都要。檔案至少有一條、至多 32 條。

每一條 `[[allow]]` 都是這台裝置上的一個工具。沒有內建工具目錄。不在檔案裡的名稱會在裝置上被拒絕，即使閘道器把呼叫轉了過來。

### 欄位

| 欄位 | 是否必要 | 意義 |
|---|---|---|
| `name` | 是 | 工具名稱。`[A-Za-z0-9_-]`，1–64 個字元，在檔案內唯一。 |
| `description` | 是 | 顯示給 AI 代理。1–512 個字元。 |
| `run` | 命名命令 | 精確的 argv。1–32 個字串。用 `{arg}` 表示由 AI 代理填寫的值。 |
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

工作區（AI 代理提供命令列；主人不必逐個列出建置工具）：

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
- 每次執行都在自己的行程群組裡啟動。執行結束、逾時或達到輸出上限時，裝置會停止整個行程群組，包括命令啟動的背景工作。命令不能靠留下背景行程讓呼叫一直不結束。
- 行程仍在執行時，stdout 和 stderr 就會發給 AI 代理（工具呼叫回應串流上的 MCP `notifications/message`）。最終結果會再次帶上已擷取的輸出，並在行程結束時帶上 `exit_code`。逾時沒有結束碼。
- 輸出是 UTF-8 文字。跨兩次讀取被拆開的字元會保持完整；不是有效 UTF-8 的位元組變成 `U+FFFD`。
- 每路輸出最多 1 MiB。超過後執行停止，`error_code` 為 `output_limit`。截斷點落在字元邊界上。
- 在裝置和閘道器之間，輸出只透過串流訊框傳送，每個訊框最多 4 KiB 文字；裝置的最後一個訊框只帶狀態，不帶輸出。閘道器用這些訊框拼出最終結果。序列化後超過 48,000 位元組的 `args` 會被拒絕，回傳 `invalid_args`。

## MCP

AI 代理帶著 bearer 權杖呼叫 `{閘道器來源}/mcp`。

`tools/list` 公布兩個閘道器工具：

- `list_devices` — 登記到這個 AI 代理的每一台裝置，包括離線的。每條包含 `device_id`、`display_name`、`status`（`online` 或 `offline`）、`last_seen_unix_ms`，以及 `tools`（裝置上次連線時的名稱、說明和輸入模式）。
- `call_device_tool` — 一台裝置。參數：`device_id`、`tool`（允許清單裡的 `name`）、`args`（物件）。

結果：

| 情況 | `error_code` |
|---|---|
| 這個 AI 代理沒有綁定那台裝置 | `unbound` |
| 裝置沒有活動工作階段 | `offline` |
| 名稱不在 `access.toml` 裡 | `not_allowed` |
| 執行到達時限 | `timed_out` |
| 參數與條目不符 | `invalid_args` |
| 某一路輸出超過 1 MiB | `output_limit` |
| 裝置上的 `access.toml` 缺失或無法解析 | `access_file_invalid` |

`call_device_tool` 不會一次發給多台裝置。要用多台裝置時，AI 代理按每個 `device_id` 分別呼叫。
