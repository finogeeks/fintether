# Standard 路徑

Mac 和 Linux。逐項欄位見 [standard-contract.zh-Hant.md](standard-contract.zh-Hant.md)。

允許清單在裝置上。閘道器確認 AI 代理是誰，並轉送呼叫。主人不用打開閘道器頁面去填寫命令。

## 1. 閘道器

用 HTTPS 啟動 `fintether-gateway`。在設定頁建立一次操作密碼。這個密碼用來執行行程，不是用來授予命令的。

## 2. AI 代理

用帶 PKCE（`S256`）的 OAuth 2.1 登入。資源：`https://<閘道器>/mcp`。範圍：`fintether.device`。

**能發布公網 HTTPS 中繼資料文件時（首選）：** 以該文件 URL 作為 `client_id`。閘道器在 `/oauth/authorize` 時擷取，無需 `POST /oauth/register`。

**否則（後備）：** 動態客戶端登記：

```http
POST /oauth/register
Content-Type: application/json

{"client_name":"my-agent","redirect_uris":["http://127.0.0.1:9/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"]}
```

從 `GET /.well-known/oauth-authorization-server` 可看到 `client_id_metadata_document_supported` 與 `registration_endpoint`。沒有有效存取權杖的請求會被拒絕。

在瀏覽器裡開啟授權網址（`/oauth/authorize`，帶 `client_id`、`redirect_uri`、`resource`、`scope`、`code_challenge`、`code_challenge_method=S256`、`state`）。閘道器此時還不會給出授權碼。頁面顯示一個形如 `XXXX-XXXX-XXXX-XXXX` 的登入碼並等待。裝置主人在裝置上核准這次登入（第 3 步）。之後頁面會繼續跳轉到你的 `redirect_uri` 並帶上 `code`，你再用 PKCE verifier 在 `POST /oauth/token` 兌換。如果主人拒絕，或登入碼在 10 分鐘後過期，重新導向會帶上 `error=access_denied`。

以後要新增另一台電腦時，拿著存取權杖簽發綁定碼：

```http
POST /v1/device-binding-codes
Authorization: Bearer <access_token>
Content-Type: application/json

{}
```

綁定碼形如 `XXXX-XXXX-XXXX-XXXX`。它在 10 分鐘內有效，且只能用一次。把它交給在裝置旁邊的人。不要把它發到別處。

## 3. 裝置

在 Mac 或 Linux 電腦上：

```sh
fintetherd install --data-dir ~/.fintether
# 可選：fintetherd install --data-dir ~/.fintether --name "辦公室 Mac"
```

提示依序是閘道器來源（`https://…`）、這台電腦的**顯示名稱**（或使用 `--name`；沒有 TTY 時必須提供）、代碼（第一台裝置用 AI 代理頁面上的登入碼，之後用綁定碼），以及三種選擇之一：

1. 工作區 — 任意命令列，從你指定的資料夾開始。
2. 命名命令 — 每個條目一條精確的 argv。
3. 兩者都要。

如果選擇了工作區，安裝程式會把下面這句話印出一次，並等待確認：

> `in` 是這條 shell 或工作區條目的起始目錄，不是隔離牆。命令仍然可以存取這個使用者帳戶能夠存取的任何內容。FinShield 是另一個產品，它可以限制命令的活動範圍。

這會寫入 `access.toml`（權限 `0600`），並把裝置綁定到終端機上顯示的 AI 代理。使用登入碼時，終端機會提示該 AI 代理正在登入；只有這次登入是你發起的才確認。確認後，AI 代理的頁面也會繼續。第二台電腦使用同一 AI 代理簽發的綁定碼。

AI 代理有了裝置之後，新電腦上的登入碼會被拒絕。當 AI 代理再次登入（新工作階段，或重新整理權杖遺失後），在已經綁定的電腦上核准：

```sh
fintetherd approve-signin --data-dir ~/.fintether
```

它會要求輸入登入碼，顯示 AI 代理以及它能存取多少台裝置，並等待確認。獲准的登入可以存取該 AI 代理的每一台裝置，各自受本機 `access.toml` 約束。

讓裝置保持連線：

```sh
fintetherd connect --data-dir ~/.fintether
```

要用 [FinShield](finshield.md) 限制命令，改用下面的方式啟動。如果 FinShield 無法限制一條測試命令，它會拒絕啟動：

```sh
fintetherd connect --data-dir ~/.fintether --execution-backend finsafe --finsafe-bin ~/.local/finshield/finsafe
```

在裝置上編輯 `access.toml` 來增加或刪除條目，然後在終端機上核准這次修改：

```sh
fintetherd approve-access --data-dir ~/.fintether
```

它會顯示每個條目允許的內容，並等待確認。在此之前，每次呼叫都會被拒絕，回傳 `access_file_changed`，什麼都不會執行。正在執行的 `connect` 會在幾秒內發現這次核准。

## 4. 使用

`list_devices` 回傳登記到這個 AI 代理的每一台裝置，包括離線的（`status` 為 `online` 或 `offline`）。`call_device_tool` 指定一個 `device_id` 和一個允許清單裡的 `name`；電腦使用條目則是 `{條目}_{動作}`。

工作區呼叫傳入 `args.command`，可選地傳入 `args.cwd`，且必須是該條目 `in` 中的一個路徑。命名命令傳入 `args` 裡宣告的佔位符。電腦使用呼叫傳入一個允許的動作（`screenshot`、`click`、`type` 或 `key`）以及該動作的欄位。AI 代理不能選擇程式，也不能傳入 shell 命令。這種條目要編輯 `access.toml` 來新增，`install` 不會寫它。一次呼叫只執行一個動作，然後停止程式。截圖以影像回傳。只有條目在 `env` 裡列出 `DISPLAY` 時才會傳入它。電腦使用不經由 FinShield 執行：帶上 FinShield 參數時，這類呼叫回傳 `confinement_failed`，並且不會啟動。細節見[Standard 契約 § 電腦使用](standard-contract.zh-Hant.md#電腦使用)。安裝並呼叫 usecomputer 或 open-computer-use：[遠端電腦使用](computer-use.md)（英文）。

行程執行期間，stdout 和 stderr 會串流返回。最終結果包含 `exit_code`；若到達條目的 `timeout`（預設 `30m`），則為 `error_code: "timed_out"`。命令結束或逾時時，裝置也會停止它啟動的背景行程。不在檔案裡的名稱回傳 `not_allowed`。從未綁定到這個 AI 代理的裝置回傳 `unbound`。參數與條目不符回傳 `invalid_args`，`access.toml` 無法讀取回傳 `access_file_invalid`，`access.toml` 在主人核准之後被改動回傳 `access_file_changed`。

`list_devices` 裡的每個工具都有 `confined`。`true` 表示裝置經由 FinShield 執行它；這時 `network` 說明它是否可以使用網路。電腦使用工具帶有 `computer: true`、`confined: false` 和 `finshield: "unverified"`。裝置無法限制的呼叫回傳 `confinement_failed`。超過 8 MiB 的影像回傳 `image_limit`。

如果你不再等待某次呼叫（關閉請求或事件串流），裝置會停止該命令以及它啟動的一切。

從 AI 代理一側停止使用某台裝置：

```http
POST /v1/device-binds/revoke
Authorization: Bearer <access_token>
Content-Type: application/json

{"device_id":"<id>"}
```

這會刪除目錄紀錄。那台裝置上正在執行的呼叫會被停止，並回傳 `revoked`。它不會增加命令。擴大允許清單要在裝置上完成。
