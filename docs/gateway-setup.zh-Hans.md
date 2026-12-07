[English](gateway-setup.md) · **简体中文**

# 部署网关

网关由你自己运行。智能体登录并调用它，设备主动连到它。它检查智能体是谁，并转发调用。它不决定设备可以运行什么；每台设备在自己的 `access.toml` 中决定。

网关可以运行在设备能够访问的任何一台机器上：你网络中的 Linux 机器、云主机，或运行 Docker 的 Mac。它使用自己的 TLS 证书。私有或自签名 CA 即可，公有域名是可选的。*来源*（origin）、*http-bind* 等术语的解释见[概念与术语](concepts.zh-Hans.md)。

官方网关二进制适用于 Linux（x64 或 arm64）。没有原生的 macOS 网关二进制；在 Mac 上请[在 Docker 中运行网关](#在-docker-中运行网关mac)。长期运行的网关以 Linux 二进制为主要方式。

**Standard v0.2.0** 提供适用于 Linux 的 musl 网关压缩包和 `install-gateway.sh`（[发布页](https://github.com/finogeeks/fintether/releases/tag/v0.2.0)）。在 Mac 上请使用发布的网关 Docker 镜像，或从本仓库构建（[Docker](#在-docker-中运行网关mac)）。开发 FinTether 时请[从源码构建](build-from-source.zh-Hans.md)。

## 1. 选择地址

所有人都使用同一个精确的网关地址，即它的**来源**：`https://` + 主机 + `:端口`。选择一个设备和智能体都能访问、并且会写进证书的主机名或 IP：

| 位置 | 来源示例 |
|---|---|
| 与设备是同一台电脑 | `https://localhost:8788` |
| 你网络中的一台机器 | `https://192.168.1.20:8788` 或 `https://gw.lan:8788` |
| 有域名的服务器 | `https://gw.example.com:8788` |

向需要访问的设备和智能体开放网关端口（本指南使用 **8788**）。如果你使用云防火墙或 `ufw`，在那里放行 `8788/tcp`。

**使用 Cloudflare DNS？**请把该记录设为 **仅 DNS（灰色云）**。橙色云代理会让 Cloudflare 位于中间，网关会拒绝经过代理的请求。

## 2. 获取 TLS 证书

网关必须自己持有证书和私钥（两个 PEM 文件）。它不能放在 nginx、Caddy、Traefik 或 Cloudflare 代理后面。任选一种：

| 方式 | 适合 | 每台设备和每个智能体都必须信任一个 CA 文件？ |
|---|---|---|
| **A. 私有 CA**（家庭或办公网络推荐） | 任何地址，包括局域网 IP | 是 |
| **B. Let's Encrypt** | 公有域名 | 否 |
| **C. 你已有的证书** | 公司 PKI 或商业 CA | 仅当它是私有证书时 |

### 方式 A：私有 CA

如果只是在一台电脑上快速测试，`bash scripts/gen-test-tls.sh <folder>` 会生成一个 30 天有效的测试 CA，以及一张适用于 `localhost` 和 `127.0.0.1` 的证书。

对于其他名称或 IP，请自己创建 CA 和证书。把 `NAME` 设为来源中的主机。如果是 IP 地址，把 `subjectAltName` 那一行中的 `DNS:` 改成 `IP:`：

```sh
NAME=gw.lan
mkdir -p -m 700 tls && cd tls
openssl req -x509 -new -nodes -newkey rsa:2048 -keyout ca.key -out ca.pem -days 365 \
  -subj "/CN=My FinTether CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -new -nodes -newkey rsa:2048 -keyout privkey.pem -out server.csr -subj "/CN=$NAME"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$NAME" > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out fullchain.pem -days 365 -sha256 -extfile server.ext
chmod 600 ca.key privkey.pem
```

网关使用 `fullchain.pem` 和 `privkey.pem`。只把 `ca.pem`（公开）复制到每台设备和每个智能体。在设备上，为 `fintetherd install`、`approve-signin` 和 `connect` 设置 `FINTETHER_TLS_CA_FILE=/path/to/ca.pem`。每个智能体也必须信任该 CA（[接入智能体](connect-an-agent.zh-Hans.md)）。`ca.key` 要保密，永远不要关闭证书校验。

### 方式 B：Let's Encrypt（公有域名）

把一条 **A** 或 **AAAA** 记录（例如 `gw.example.com`）指向服务器，临时开放 80 端口，然后运行：

```sh
sudo apt-get update && sudo apt-get install -y certbot
sudo certbot certonly --standalone -d gw.example.com \
  --agree-tos -m you@example.com --non-interactive
```

certbot 会保存 `/etc/letsencrypt/live/gw.example.com/fullchain.pem`（证书）和 `privkey.pem`（私钥）。如果无法开放 80 端口，请使用你 DNS 服务商对应的 certbot DNS 插件。Cloudflare “Origin CA” 证书不可用（只有 Cloudflare 自己的代理信任它）。

### 方式 C：你自己的证书

你需要把完整证书链（你的证书，然后是中间证书）放在一个 PEM 文件里，对应的私钥放在另一个文件里。证书中的名称必须与来源中的主机一致。

## 3. 在 Linux 上安装网关

**从 v0.2.0 发布安装（推荐）：** 在 [v0.2.0 发布页](https://github.com/finogeeks/fintether/releases/tag/v0.2.0) 下载 **`install-gateway.sh`** 资源与 **`SHA256SUMS`**，核对脚本对应行，阅读脚本后执行（生产网关不要用 `curl` 管道进 `sh`）：

```sh
sudo env FINTETHER_VERSION=0.2.0 sh install-gateway.sh
```

脚本会从同一标签下载网关压缩包，并用 `SHA256SUMS` 校验。

**从构建产物安装：** 把你构建好的 `fintether-gateway`（以及可选的 `fintether-cli`）复制到服务器，然后为它准备独立的用户和私有文件夹：

```sh
sudo install -m 755 fintether-gateway fintether-cli /usr/local/bin/
sudo useradd --system --home-dir /var/lib/fintether --shell /usr/sbin/nologin fintether || true
sudo install -d -m 700 -o fintether -g fintether /var/lib/fintether/gateway-data
sudo install -d -m 700 -o fintether -g fintether /etc/fintether/tls
sudo cp fullchain.pem privkey.pem /etc/fintether/tls/
sudo chown fintether:fintether /etc/fintether/tls/*.pem
sudo chmod 600 /etc/fintether/tls/*.pem
```

请在与运行环境相同类型的机器上构建，或在对应架构的 Linux 容器中构建。网关会拒绝其他用户可读的数据文件夹。

## 4. 运行网关

### 每个参数的含义

| 参数（环境变量） | 含义 | 示例 |
|---|---|---|
| `--owner-origin`（`FINTETHER_OWNER_ORIGIN`） | 第 1 步中网关的来源：`https://` + 主机 + `:端口`，后面不带任何内容。设备和智能体都必须使用完全相同的这个地址。设置它就会开启 Standard 模式。 | `https://gw.example.com:8788` |
| `--http-bind`（`FINTETHER_HTTP_BIND`） | HTTPS 监听的地址和端口（名字是历史遗留）。OAuth、`/mcp` 和设备连接都用它。默认 `127.0.0.1:8788`，只有本机能访问。 | `0.0.0.0:8788` |
| `--owner-setup-bind`（`FINTETHER_OWNER_SETUP_BIND`） | 一次性设置页面（明文 HTTP）。二进制安装时必须是环回地址。默认 `127.0.0.1:8790`。与 8788 不同，**宿主机 8790 端口不可改映射** — 只能打开 **`http://127.0.0.1:8790/setup`**。 | `127.0.0.1:8790` |
| `--data-dir`（`FINTETHER_DATA_DIR`） | 网关保存数据库和签名密钥的位置。必填。请用绝对路径。 | `/var/lib/fintether/gateway-data` |
| `--tls-cert`（`FINTETHER_TLS_CERT`） | 证书文件（完整证书链）。必填。 | `/etc/fintether/tls/fullchain.pem` |
| `--tls-key`（`FINTETHER_TLS_KEY`） | 私钥文件。必填。 | `/etc/fintether/tls/privkey.pem` |

可以忽略的参数：`--bind`、`--mcp-bind`、`--audit-log` 和 `--insecure-http` 属于只供开发使用的旧版令牌模式，在 Standard 模式下不起作用。

**用 443 端口？**如果进程有权限绑定 443（root 或 `CAP_NET_BIND_SERVICE`），可以在 443 端口上使用 `https://gw.example.com`，但经过测试的默认端口是 8788。

### 先在前台试运行

```sh
sudo -u fintether /usr/local/bin/fintether-gateway \
  --owner-origin https://gw.example.com:8788 \
  --http-bind 0.0.0.0:8788 \
  --owner-setup-bind 127.0.0.1:8790 \
  --data-dir /var/lib/fintether/gateway-data \
  --tls-cert /etc/fintether/tls/fullchain.pem \
  --tls-key /etc/fintether/tls/privkey.pem
```

在完成设置（第 5 步）之前，HTTPS 端口对每个请求都回复 **Request refused**（日志原因为 `owner_not_provisioned`）。这是正常的。现在就去做第 5 步，然后在另一台机器上检查：

```sh
curl -sS https://gw.example.com:8788/.well-known/oauth-protected-resource   # 私有 CA 时加上 --cacert ca.pem
# → 返回包含 "resource":"https://gw.example.com:8788/mcp" 的 JSON
```

确认正常后，按 Ctrl-C 停止前台网关，再安装为服务。

### 作为服务运行（systemd）

`/etc/fintether/gateway.env`：

```sh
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
CapabilityBoundingSet=
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
```

网关会从上面的环境变量读取所有参数，所以 `ExecStart` 不需要再写参数。

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now fintether-gateway
journalctl -u fintether-gateway -f      # 日志时间为 UTC
```

## 5. 一次性设置密码

第一次启动后立即完成。在完成之前，任何能在*网关机器本机*访问 8790 端口的人都可以抢先完成设置。

如果网关在远程，在你的笔记本上打开一条 SSH 隧道：

```sh
ssh -L 127.0.0.1:8790:127.0.0.1:8790 you@gw.example.com
```

打开 **http://127.0.0.1:8790/setup**，设定一个至少 15 个字符的密码。页面随后永久关闭（HTTP 410）。

这个密码只是让网关进程开始提供服务。它不是授予设备、智能体或命令的方式，设置流程中也不会再用到它。设置完成后，在每台机器上用 `fintetherd install` 绑定设备（[快速开始](getting-started.zh-Hans.md#4-在设备上安装-fintetherd)）；Standard 设置不需要所有者网页登录。

## 6. 保持证书有效

网关在启动时加载证书，所以替换或续期证书后要**重启**它。重启会让设备连接短暂中断；`fintetherd connect` 会自动重连。

使用 Let's Encrypt 时，添加一个 certbot deploy 钩子，复制新文件并重启网关：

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

## 7. 备份

私下备份网关数据文件夹（`/var/lib/fintether/gateway-data`，包括 `gateway-signing.key`）和你的 TLS 私钥。已绑定的设备记住了这个网关；如果丢失数据文件夹，设备需要重新安装。

## 在 Docker 中运行网关（Mac）

在 Mac 上，Docker 是运行网关的预期方式。从 [v0.2.0 发布页](https://github.com/finogeeks/fintether/releases/tag/v0.2.0) 加载 `fintether-gateway-v0.2.0-linux-amd64.docker.tar` 或 arm64 归档（对照 `SHA256SUMS`），或拉取 `ghcr.io/finogeeks/fintether-gateway:0.2.0`（发布时摘要为 `sha256:bea647ac2aeb64c9ee311d1b0f89d52540715c960cdb674ae65796297c485744`），或从本仓库构建镜像（[packaging/gateway](../packaging/gateway/README.md)（英文））。把证书放在一个文件夹中，命名为 `cert.pem` 和 `key.pem`（如果是 `gen-test-tls.sh` 生成的文件夹，把 `fullchain.pem` 复制为 `cert.pem`，把 `privkey.pem` 复制为 `key.pem`）。

**设备在同一台 Mac 上。**在仓库根目录运行：

```sh
export FINTETHER_TLS_DIR=/path/to/tls
export FINTETHER_OWNER_ORIGIN=https://localhost:8788
docker compose -f packaging/gateway/docker-compose.yml up -d --build
```

该 compose 文件只在这台 Mac 上发布 `127.0.0.1:8788` 和 `127.0.0.1:8790`。

**设备在其他机器上。**在 Mac 的网络地址上发布 HTTPS 端口，设置端口保持在环回地址上，并为 Mac 的局域网名称或 IP 使用对应的来源和证书：

```sh
docker build -f packaging/gateway/Dockerfile -t fintether-gateway:local .
docker run -d --name fintether-gateway \
  -p 8788:8788 -p 127.0.0.1:8790:8790 \
  -v fintether-gateway-data:/var/lib/fintether \
  -v /path/to/tls:/tls:ro \
  -e FINTETHER_OWNER_ORIGIN=https://mac.lan:8788 \
  -e FINTETHER_TLS_CERT=/tls/cert.pem -e FINTETHER_TLS_KEY=/tls/key.pem \
  fintether-gateway:local
```

然后在 Mac 上打开 **http://127.0.0.1:8790/setup** 完成一次性设置（第 5 步）。

- 永远不要在所有接口上发布设置端口（`-p 8790:8790` 或 `0.0.0.0:8790`）。在完成设置之前，任何能访问它的人都可以完成设置。
- 设置端口只发布为 **`127.0.0.1:8790:8790`**，并打开 **`http://127.0.0.1:8790/setup`**。与 HTTPS **8788** 不同，**8790** 不能在宿主机上改映射（例如 `-p 127.0.0.1:47790:8790`）；改映射后访问设置页通常会返回 HTTP **403**。若网关机器上 8790 已被占用，请先释放该端口再启动网关。
- 宿主机 HTTPS 端口必须与 `FINTETHER_OWNER_ORIGIN` 一致。如果 **8788** 已被占用，发布另一个宿主机端口（例如 `38788:8788`），并把来源设为 `https://…:38788`。
- 命名卷会在重启之间保留网关数据。入口脚本在启动时把它设为 `0700` 权限。
- 仓库根目录的 `docker-compose.yml` 是开发者测试环境，不是这个网关。

## 安全检查清单

- 二进制安装时，`--owner-setup-bind` 保持在 `127.0.0.1`；在 Docker 中，只发布 `127.0.0.1:8790:8790`。
- 只有 HTTPS 端口（8788）需要能被访问。如果想减少暴露，可以按来源 IP 限制该端口，或通过 VPN 访问。
- 以无特权用户运行网关；数据文件夹保持 `0700`，密钥保持 `0600`。
- 永远不要在网络环境中设置 `FINTETHER_INSECURE_*` 变量。
- 每台设备的 `access.toml` 尽量简短。工作区条目可以访问设备用户能访问的任何东西；FinShield 是一个独立产品，可以限制命令（[FinShield](finshield.zh-Hans.md)）。

## 故障排查

| 现象或日志 `reason=` | 原因 | 解决 |
|---|---|---|
| `cannot listen on … address already in use`（**8788**） | HTTPS 端口已被占用 | 调整 `--http-bind`（或 Docker 发布，例如 `127.0.0.1:38788:8788`），并让 `--owner-origin` 使用相同的宿主机端口 |
| `cannot listen on … address already in use`（**8790**） | 网关机器上设置端口已被占用 | 释放 **8790**，不要改映射 |
| Docker 访问 `/setup` 返回 HTTP **403** | 设置端口在宿主机上被改映射（不是 8790） | 使用 `127.0.0.1:8790:8790` 和 `http://127.0.0.1:8790/setup` |
| `FINTETHER_ADMIN_TOKEN must be set` | 没有 `--owner-origin`，于是启动了旧的开发模式 | 设置 `--owner-origin` / `FINTETHER_OWNER_ORIGIN` |
| `owner mode requires direct TLS certificate and key` | 缺少 `--tls-cert` 或 `--tls-key` | 传入两个 PEM 文件 |
| `owner setup must bind an explicit loopback address` | 二进制安装时 `--owner-setup-bind` 不是环回地址 | 使用 `127.0.0.1:8790`。在 Docker 中，使用镜像的入口脚本，并发布 `127.0.0.1:8790:8790` |
| 每个请求都显示 **Request refused**；日志显示 `owner_not_provisioned` | 还没有完成设置 | 完成第 5 步 |
| `/setup` 返回 410 | 设置已经完成 | 其他地方都不需要这个密码 |
| `forwarded_header_forbidden`（403） | 有反向代理或 Cloudflare 橙色云 | 直接连接；DNS 用灰色云 |
| `host_mismatch` / `post_origin_missing_or_mismatch` | 使用的地址与 `--owner-origin` 不完全一致 | 所有地方使用相同的协议、主机名和端口 |
| 设备或智能体 TLS 失败 | 私有 CA 未被信任，或证书名称与来源不一致 | 把 `ca.pem` 交给它们；让证书的 `subjectAltName` 与主机一致 |
| 续期后客户端 TLS 失败 | 网关没有重启 | `systemctl restart fintether-gateway` |
| 重启后数据像是“丢了” | `--data-dir` 用了相对路径 | 改用绝对路径 |
