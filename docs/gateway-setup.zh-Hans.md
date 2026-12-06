[English](gateway-setup.md) · **简体中文**

# 部署网关

网关由你自己运行。智能体调用它，你登录它，设备主动连到它。它可以运行在设备能够访问的任何一台机器上。网关使用自己的 TLS 证书（私有或自签名 CA 即可）。公有域名是可选的。

本指南是**公网 Linux 服务器**这一选项：一台有公网 IP 的 Linux 服务器或云主机、一个域名，以及一张公共 TLS 证书。下面的步骤只针对该选项。本地或私有 CA 的用法见 [standard-quickstart](standard-quickstart.md) 或[快速开始](getting-started.zh-Hans.md)。*所有者源地址*、*http-bind* 等术语的解释见[概念与术语](concepts.zh-Hans.md)。

官方二进制适用于 Linux（x64 或 arm64）。没有原生的 macOS 网关程序；在 Mac 上用 Docker 运行网关（见 [packaging/gateway](../packaging/gateway/README.md) — 这不是主要的标准安装方式）。

**用时：**约 30 分钟。**本选项需要：**一台有公网 IP 且可 `sudo` 的 Linux 服务器、一个你能管理的域名，以及 `fintether-gateway` 程序（[获取方式](getting-started.zh-Hans.md#你需要准备)）。

## 1. 把域名指向服务器

在 DNS 服务商处创建一条 **A** 记录（IPv4）或 **AAAA** 记录（IPv6），例如 `gw.example.com` → 你服务器的 IP 地址。

**使用 Cloudflare DNS？**请把该记录设为 **仅 DNS（灰色云）**。橙色云代理会让 Cloudflare 位于中间，网关会拒绝经过代理的请求。

在防火墙上放行网关端口（本指南使用 **8788**）；如果使用下面最简单的证书方式，还要放行 **80** 端口：

```sh
sudo ufw allow 22/tcp     # SSH
sudo ufw allow 8788/tcp   # FinTether 网关（所有者页面、OAuth、/mcp、设备）
sudo ufw allow 80/tcp     # 仅用于 Let's Encrypt HTTP 验证
sudo ufw enable
```

如果云服务商有安全组，也要在安全组中放行这些端口。

## 2. 获取 TLS 证书

网关必须自己持有证书和私钥（两个 PEM 文件），不能放在 nginx、Caddy 或 Cloudflare 代理后面。任选一种：

| 方式 | 适合 | 费用 |
|---|---|---|
| **A. Let's Encrypt，HTTP 验证**（推荐） | 可以开放 80 端口的服务器 | 免费，约每 60 天续期 |
| **B. Let's Encrypt，DNS 验证** | 无法开放 80 端口 | 免费；自动续期需要 DNS 服务商的 certbot 插件和 API 令牌 |
| **C. 你已有的证书** | 公司证书，或向商业证书机构购买的证书 | 视服务商而定 |
| **D. 私有 CA** | 仅限内部网络 | 免费，但每台设备和每个智能体都必须被告知信任你的 CA |

不支持：在网关前面放 HTTP 反向代理（nginx、Caddy、Traefik、Cloudflare 橙色云），以及 Cloudflare “Origin CA” 证书（只有 Cloudflare 自己的代理信任它）。

### 方式 A：用 certbot 申请 Let's Encrypt 证书（HTTP 验证）

```sh
sudo apt-get update && sudo apt-get install -y certbot
sudo certbot certonly --standalone -d gw.example.com \
  --agree-tos -m you@example.com --non-interactive
```

certbot 会短暂监听 80 端口以证明你拥有该域名，然后保存：

- `/etc/letsencrypt/live/gw.example.com/fullchain.pem`：证书（公开）
- `/etc/letsencrypt/live/gw.example.com/privkey.pem`：私钥（保密）

### 方式 B：用 DNS 验证申请 Let's Encrypt 证书

使用你 DNS 服务商对应的 certbot 插件，例如 `certbot-dns-cloudflare`，并把限定权限的 API 令牌保存在权限为 `0600` 的凭据文件中。单纯的 `certbot --manual --preferred-challenges dns` 只能用一次，**不会**自动续期。

### 方式 C：使用你自己的证书

你需要把完整证书链（你的证书加上中间证书）放在一个 PEM 文件里，对应的私钥放在另一个文件里。证书中的名称必须与你的域名一致。

### 方式 D：私有 CA

用你惯用的工具创建 CA（仓库中的 `scripts/gen-test-tls.sh` 只会生成 30 天有效、仅限 `localhost` 的测试 CA，用于试用）。在每台设备上，为 `fintetherd pair` 和 `connect` 设置 `FINTETHER_TLS_CA_FILE=/path/to/ca.pem`。每个智能体也必须信任该 CA（见[接入智能体](connect-an-agent.zh-Hans.md)）。永远不要关闭证书校验。

## 3. 安装网关并为它准备私有文件夹

```sh
sudo install -m 755 fintether-gateway fintether-cli /usr/local/bin/
sudo useradd --system --home-dir /var/lib/fintether --shell /usr/sbin/nologin fintether || true
sudo install -d -m 700 -o fintether -g fintether /var/lib/fintether/gateway-data
sudo install -d -m 700 -o fintether -g fintether /etc/fintether/tls
sudo cp /etc/letsencrypt/live/gw.example.com/fullchain.pem \
        /etc/letsencrypt/live/gw.example.com/privkey.pem /etc/fintether/tls/
sudo chown fintether:fintether /etc/fintether/tls/*.pem
sudo chmod 600 /etc/fintether/tls/*.pem
```

网关以独立的无特权用户 `fintether` 运行。它会拒绝其他用户可读的数据文件夹。

## 4. 运行网关

### 每个参数的含义

| 参数（环境变量） | 含义 | 取值 |
|---|---|---|
| `--owner-origin`（`FINTETHER_OWNER_ORIGIN`） | 网关的精确公网地址：`https://` + 主机名 + `:端口`，后面不带任何内容。浏览器、设备和智能体都必须使用完全相同的这个地址。设置它就会开启安全的**标准模式**。 | `https://gw.example.com:8788` |
| `--http-bind`（`FINTETHER_HTTP_BIND`） | 主 **HTTPS** 监听的地址和端口（名字是历史遗留）。所有者页面、OAuth、`/mcp` 和设备连接都用它。默认 `127.0.0.1:8788`，只有服务器本机能访问。 | `0.0.0.0:8788` |
| `--owner-setup-bind`（`FINTETHER_OWNER_SETUP_BIND`） | 一次性所有者设置页面（明文 HTTP）。**原生/二进制**安装必须为环回（`127.0.0.1`）。**生产 Docker 镜像**（`FINTETHER_GATEWAY_IN_CONTAINER=1`）在容器内使用 `0.0.0.0:8790` 以便 `docker -p` 生效；在 **Docker 宿主机**上仍通过 **`127.0.0.1:8790:8790`** 访问 **`http://127.0.0.1:8790/setup`**。默认 `127.0.0.1:8790`。 | 二进制：`127.0.0.1:8790`；Docker：宿主机 `127.0.0.1:8790:8790` |
| `--data-dir`（`FINTETHER_DATA_DIR`） | 网关保存数据库（`owner.sqlite3`）、签名密钥（`gateway-signing.key`）和审计日志（`owner-audit.jsonl`）的位置。必填，请用绝对路径。 | `/var/lib/fintether/gateway-data` |
| `--tls-cert`（`FINTETHER_TLS_CERT`） | 证书文件（完整证书链）。必填。 | `/etc/fintether/tls/fullchain.pem` |
| `--tls-key`（`FINTETHER_TLS_KEY`） | 私钥文件。必填。 | `/etc/fintether/tls/privkey.pem` |

恢复用参数，只在网关停止时使用：

| 参数 | 何时使用 |
|---|---|
| `--owner-reset` | 忘记所有者密码。会要求你输入 `RESET` 和新密码，并撤销所有智能体授权。 |
| `--gateway-key-revoke`、`--gateway-key-recover` | 网关签名密钥的紧急处理。见 [http-api.md](http-api.md)（英文）。 |

可以忽略的参数：`--bind`、`--mcp-bind`、`--audit-log` 和 `--insecure-http` 属于只供开发使用的**旧版令牌模式**，在标准模式下不起作用。目前还没有 `--version` 参数。

**用 443 端口？**如果进程有权限绑定 443（root 或 `CAP_NET_BIND_SERVICE`），可以使用 `https://gw.example.com`，但经过测试的默认端口是 8788。

### 先在前台试运行

```sh
sudo -u fintether env RUST_LOG=warn,fintether_owner_web_refusal=info \
  /usr/local/bin/fintether-gateway \
  --owner-origin https://gw.example.com:8788 \
  --http-bind 0.0.0.0:8788 \
  --owner-setup-bind 127.0.0.1:8790 \
  --data-dir /var/lib/fintether/gateway-data \
  --tls-cert /etc/fintether/tls/fullchain.pem \
  --tls-key /etc/fintether/tls/privkey.pem
```

在所有者账号创建之前，公网端口对所有请求都会回复 **“Request refused”**（日志原因为 `owner_not_provisioned`），这是正常的。现在就去做第 5 步，然后在笔记本上检查：

```sh
curl -sS https://gw.example.com:8788/.well-known/oauth-protected-resource
# → 返回包含 "resource":"https://gw.example.com:8788/mcp" 的 JSON
```

确认正常后，按 Ctrl-C 停止前台网关，再安装为服务。

### 作为服务运行（systemd）

`/etc/fintether/gateway.env`：

```sh
RUST_LOG=warn,fintether_owner_web_refusal=info
FINTETHER_OWNER_ORIGIN=https://gw.example.com:8788
FINTETHER_HTTP_BIND=0.0.0.0:8788
FINTETHER_OWNER_SETUP_BIND=127.0.0.1:8790
FINTETHER_DATA_DIR=/var/lib/fintether/gateway-data
FINTETHER_TLS_CERT=/etc/fintether/tls/fullchain.pem
FINTETHER_TLS_KEY=/etc/fintether/tls/privkey.pem
```

`/etc/systemd/system/fintether-gateway.service`：

```ini
[Unit]
Description=FinTether gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=fintether
Group=fintether
EnvironmentFile=/etc/fintether/gateway.env
ExecStart=/usr/local/bin/fintether-gateway
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/fintether/gateway-data

[Install]
WantedBy=multi-user.target
```

网关会从上面的环境变量读取所有参数，所以 `ExecStart` 不需要再写参数。

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now fintether-gateway
journalctl -u fintether-gateway -f      # 日志时间为 UTC
```

## 5. 创建所有者账号

第一次启动后**立即**完成。在所有者创建之前，任何能在*服务器本机*访问 8790 端口的程序都可以抢先创建。

在你的笔记本上打开到设置页面的 SSH 隧道：

```sh
ssh -L 127.0.0.1:8790:127.0.0.1:8790 you@gw.example.com
```

在笔记本浏览器中打开 **http://127.0.0.1:8790/setup**。你自己设定至少 15 个字符的密码并确认。FinTether 不会生成密码，不会发邮件，之后也不会再显示它。设置页面随后永久关闭（HTTP 410）。它不会写出密码文件。

用这同一个密码在 **https://gw.example.com:8788/owner** 登录。你会在这里生成配对码、批准智能体和写入、撤销访问。建议收藏。之后智能体在浏览器里要密码时，就是这个密码。该页面上的 **Verify password again**（重新验证密码）要的也是这个密码。它不是另一个账号，也不会改密码。它把新鲜度刷新大约 15 分钟，配对和审批需要这段时间。

**忘记密码？**这不是查询。重置会设一个新密码，并撤销所有智能体授权。先停止网关，然后在服务器上：

```sh
sudo systemctl stop fintether-gateway
sudo -u fintether /usr/local/bin/fintether-gateway --owner-reset \
  --data-dir /var/lib/fintether/gateway-data --owner-origin https://gw.example.com:8788
sudo systemctl start fintether-gateway
```

所有智能体授权都会被撤销，智能体需要重新登录。

## 6. 保持证书续期

网关在启动时加载证书，所以续期后必须**重启**。使用方式 A 时，添加一个 certbot 钩子，复制新文件并重启网关：

```sh
sudo install -d /etc/letsencrypt/renewal-hooks/deploy
sudo tee /etc/letsencrypt/renewal-hooks/deploy/fintether.sh >/dev/null <<'HOOK'
#!/bin/sh
set -e
case "${RENEWED_LINEAGE:-}" in
  /etc/letsencrypt/live/gw.example.com) ;;
  *) exit 0 ;;
esac
cp "$RENEWED_LINEAGE/fullchain.pem" "$RENEWED_LINEAGE/privkey.pem" /etc/fintether/tls/
chown fintether:fintether /etc/fintether/tls/fullchain.pem /etc/fintether/tls/privkey.pem
chmod 600 /etc/fintether/tls/fullchain.pem /etc/fintether/tls/privkey.pem
systemctl restart fintether-gateway
HOOK
sudo chmod 755 /etc/letsencrypt/renewal-hooks/deploy/fintether.sh
sudo certbot renew --dry-run
```

重启会让设备连接短暂中断；`fintetherd connect` 会自动重连，不需要新的配对码。

## 7. 备份

私下备份 `/var/lib/fintether/gateway-data`（尤其是 `gateway-signing.key`）和 TLS 私钥。设备记住了网关的签名密钥；如果丢失，设备需要重新配对。

## 安全检查清单

- 裸机安装：`--owner-setup-bind` 保持在 `127.0.0.1`；不要将 8790 暴露到局域网。Docker：宿主机仅发布 **`127.0.0.1:8790:8790`**（不要用 `0.0.0.0:8790:8790`）。
- 只有网关端口（8788）需要公开。所有者登录页与 `/mcp` 共用这个端口；如果想减少暴露，可以按来源 IP 限制该端口，或通过 VPN 访问。
- 以无特权用户 `fintether` 运行网关；数据文件夹保持 `0700`，密钥保持 `0600`。
- 永远不要在网络环境中设置 `FINTETHER_INSECURE_*` 变量。
- 每个智能体只给它最少需要的工具（除非确实需要写入，否则只给 `fs_read`）。
- 定期校验审计日志：`fintether-cli audit-verify --audit-log /var/lib/fintether/gateway-data/owner-audit.jsonl`。

## 故障排查

| 现象或日志 `reason=` | 原因 | 解决 |
|---|---|---|
| `FINTETHER_ADMIN_TOKEN must be set` | 没有 `--owner-origin`，进入了旧版模式 | 设置 `--owner-origin` / `FINTETHER_OWNER_ORIGIN` |
| `owner mode requires direct TLS certificate and key` | 缺少 `--tls-cert` 或 `--tls-key` | 传入两个 PEM 文件 |
| `owner setup must bind an explicit loopback address` | 二进制：`--owner-setup-bind` 非环回；或 Docker：未经入口脚本的局域网 / 通配绑定 | 二进制：`127.0.0.1:8790`。Docker：使用生产镜像入口脚本；宿主机发布 `127.0.0.1:8790:8790` |
| `forwarded_header_forbidden`（403） | 有反向代理或 Cloudflare 橙色云 | 直接连接；DNS 用灰色云 |
| `host_mismatch` / `post_origin_missing_or_mismatch` | 使用的地址 ≠ `--owner-origin` | 所有地方使用相同的协议、主机名和端口 |
| `/setup` 返回 410 | 所有者已存在。密码是你当时自己设定的，之后不会再显示 | 在 `/owner` 登录。只有密码丢了才用 `--owner-reset`。重置会撤销所有智能体授权 |
| 所有页面都显示 “Request refused”，日志为 `owner_not_provisioned` | 还没有所有者 | 创建所有者（第 5 步） |
| 续期后客户端 TLS 失败 | 网关没有重启 | `systemctl restart fintether-gateway` |
| 重启后数据像是“丢了” | `--data-dir` 用了相对路径 | 改用绝对路径 |

## Docker？

`packaging/gateway` 镜像在设置 `FINTETHER_OWNER_ORIGIN`（或传入 `--owner-origin`）并挂载 `FINTETHER_TLS_CERT` / `FINTETHER_TLS_KEY` 时可启动**标准所有者模式** — 见 [packaging/gateway/README.md](../packaging/gateway/README.md)。此情况下入口脚本**不**要求旧版 `FINTETHER_ADMIN_TOKEN` / MCP 令牌。

在 **Docker 宿主机**（Mac 或 Linux）上，首次所有者设置与二进制路径相同：**http://127.0.0.1:8790/setup**。仅发布环回：

```sh
docker run --rm \
  -p 127.0.0.1:8788:8788 \
  -p 127.0.0.1:8790:8790 \
  … # TLS 挂载与 FINTETHER_OWNER_ORIGIN — 见 packaging/gateway/README.md
```

不要使用 `-p 8790:8790` 或 `-p 0.0.0.0:8790:8790`。若在**所有**主机接口上发布 **8790**（`0.0.0.0:8790`），发送 `Host: 127.0.0.1:8790` 与环回 `Origin` 的非浏览器客户端可在所有者创建前完成设置（之后为 HTTP 410）；宿主机环回发布是安全边界。设置完成后，在 `--owner-origin`（**8788** 映射）上用 HTTPS 访问 `/owner` 与智能体流量。远程 Linux Docker 主机：与上文第 5 步相同，使用 `ssh -L 127.0.0.1:8790:127.0.0.1:8790 …`。Compose 请用 [`packaging/gateway/docker-compose.yml`](../packaging/gateway/docker-compose.yml)（非仓库根目录测试 harness）；见 [packaging/gateway/README.md](../packaging/gateway/README.md)。生产镜像入口脚本在启动前将 **`FINTETHER_DATA_DIR` 设为 `0700`**，以便命名卷在首次 `up` 时通过仅所有者存储检查。

Docker 仍**不是**主要生产安装方式（musl 压缩包 / `install-gateway.sh`）。在配置 TLS 与宿主机环回发布后，可作为有文档的打包选项使用。
