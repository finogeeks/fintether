# Standard 路徑

Mac 和 Linux。逐項欄位見 [standard-contract.zh-Hant.md](standard-contract.zh-Hant.md)。

允許清單在裝置上。閘道器確認智能體是誰，並轉送呼叫。主人不用打開閘道器頁面去填寫命令。

## 1. 閘道器

用 HTTPS 啟動 `fintether-gateway`。在設定頁建立一次操作密碼。這個密碼用來執行行程，不是用來授予命令的。

## 2. 智能體

智能體先登記，再用帶 PKCE（`S256`）的 OAuth 2.1 登入。資源：`https://<閘道器>/mcp`。範圍：`fintether.device`。

```http
POST /oauth/register
Content-Type: application/json

{"client_name":"my-agent","redirect_uris":["http://127.0.0.1:9/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"]}
```

從 `GET /.well-known/oauth-authorization-server` 發現各個端點。沒有有效存取權杖的請求會被拒絕。

拿著存取權杖簽發綁定碼：

```http
POST /v1/device-binding-codes
Authorization: Bearer <access_token>
```

綁定碼形如 `XXXX-XXXX-XXXX-XXXX`。它在 10 分鐘內有效，且只能用一次。把它交給在裝置旁邊的人。不要把它發到別處。

## 3. 裝置

在 Mac 或 Linux 電腦上：

```sh
fintetherd install --data-dir ~/.fintether
```

提示依序是閘道器來源（`https://…`）、綁定碼，以及三種選擇之一：

1. 工作區 — 任意命令列，從你指定的資料夾開始。
2. 命名命令 — 每個條目一條精確的 argv。
3. 兩者都要。

如果選擇了工作區，安裝程式會把下面這句話印出一次，並等待確認：

> `in` 是這條 shell 或工作區條目的起始目錄，不是隔離牆。命令仍然可以存取這個使用者帳戶能夠存取的任何內容。FinShield 是另一個產品，它可以限制命令的活動範圍。

這會寫入 `access.toml`（權限 `0600`），並把裝置綁定到終端機上顯示的智能體 `client_id`。第二台電腦使用同一智能體簽發的新綁定碼。

讓裝置保持連線：

```sh
fintetherd connect --data-dir ~/.fintether
```

在裝置上編輯 `access.toml` 來增加或刪除條目。下一次呼叫會重新讀取檔案。

## 4. 使用

`list_devices` 回傳登記到這個智能體的每一台裝置，包括離線的（`status` 為 `online` 或 `offline`）。`call_device_tool` 指定一個 `device_id` 和一個允許清單裡的 `name`。

工作區呼叫傳入 `args.command`，可選地傳入 `args.cwd`，且必須是該條目 `in` 中的一個路徑。命名命令傳入 `args` 裡宣告的佔位符。

行程執行期間，stdout 和 stderr 會串流返回。最終結果包含 `exit_code`；若到達條目的 `timeout`（預設 `30m`），則為 `error_code: "timed_out"`。不在檔案裡的名稱回傳 `not_allowed`。從未綁定到這個智能體的裝置回傳 `unbound`。

從智能體一側停止使用某台裝置：

```http
POST /v1/device-binds/revoke
Authorization: Bearer <access_token>

{"device_id":"<id>"}
```

這會刪除目錄紀錄。它不會增加命令。擴大允許清單要在裝置上完成。
