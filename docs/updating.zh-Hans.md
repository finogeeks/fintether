[English](updating.md) · **简体中文**

# 更新 FinTether

更新就是替换程序文件并重启。你的数据文件夹保持不变，所以**设备保持绑定，它们的 `access.toml` 也保持你写的样子**。

**发布安装**的更新方式：固定新版本号并重新运行相同的安装脚本（设备上用 `install.sh`，网关上用 `install-gateway.sh`）。数据目录保持不变；常规版本升级不需要再次运行 `fintetherd install`（见下文）。`fintetherd`、网关和 `fintether-cli` 目前还没有 `--version` 或 `update` 命令。若从 `main` 构建，请拉取并重新构建（[从源码构建](build-from-source.zh-Hans.md)）。

## 更新之前

- 备份网关的数据文件夹和每台设备的数据文件夹。
- 先更新网关，再更新设备。

## 更新网关

**发布安装（Linux）：**

```sh
sudo systemctl stop fintether-gateway
sudo cp -a /var/lib/fintether/gateway-data /var/lib/fintether/gateway-data.bak   # 备份
sudo env FINTETHER_VERSION=0.3.0 sh install-gateway.sh   # 请先从目标版本发布页下载 install-gateway.sh 与 SHA256SUMS 并校验
sudo systemctl start fintether-gateway
journalctl -u fintether-gateway -n 20
```

**从源码构建：**

```sh
git pull && cargo build --release --locked -p fintether-server -p fintether-cli --bins
sudo systemctl stop fintether-gateway
sudo cp -a /var/lib/fintether/gateway-data /var/lib/fintether/gateway-data.bak   # 备份
sudo install -m 755 target/release/fintether-gateway target/release/fintether-cli /usr/local/bin/
sudo systemctl start fintether-gateway
journalctl -u fintether-gateway -n 20
```

Mac 上的 Docker：在 `git pull` 之后运行 `docker compose -f packaging/gateway/docker-compose.yml up -d --build`，会重新构建并重启网关，数据卷保持不变。

已连接的设备会短暂断开，然后自动重连。

## 在设备上更新 fintetherd

```sh
git pull && cargo build --release --locked -p fintetherd --bins
```

**Linux（systemd 用户服务）**

```sh
systemctl --user stop fintetherd
install -m 755 target/release/fintetherd ~/.local/bin/fintetherd
systemctl --user start fintetherd
journalctl --user -u fintetherd -n 20
```

**macOS（launchd）**

```sh
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/ai.finaios.fintetherd.plist
install -m 755 target/release/fintetherd ~/.local/bin/fintetherd
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/ai.finaios.fintetherd.plist
```

**不要**重新运行 `fintetherd install`，也不要删除数据文件夹；现有的绑定会继续有效。

**从 v0.2.0 或更早的版本升级：**设备现在只在 `access.toml` 与你批准过的内容一致时才使用它，而旧的安装没有批准记录。更新之后，`fintetherd connect` 会以 `access.toml does not match the allow-list you approved` 停止。阅读这个文件，然后在终端上批准一次，再重新启动服务：

```sh
fintetherd approve-access --data-dir ~/.fintether
```

命令也不再继承 `fintetherd` 的环境。如果某个条目依赖基本变量（`PATH`、`HOME`、`USER`、`LOGNAME`、`SHELL`、`LANG`、`LANGUAGE`、`TZ`、`TERM`、`TMPDIR`、`LC_*`）之外的变量，请在批准之前把它写进该条目的 `env` 列表。

## 更新 FinShield

用新版本替换整个 FinShield 文件夹（辅助程序放在一起），然后运行 `finsafe doctor`。
