[English](updating.md) · **简体中文**

# 更新 FinTether

更新就是替换程序文件并重启。你的数据文件夹保持不变，所以**设备保持配对，智能体保持登录**。

> **计划在后续版本提供：**`fintetherd --version`（设备已安装版本）和 `fintetherd update`（检查并安装新版 `fintetherd`）。网关与 `fintether-cli` 也尚无 `--version`。在这些功能发布前，请按下面的方法手动更新。

## 更新之前

- 阅读 [Releases 页面](https://github.com/finogeeks/fintether/releases)上的版本说明。
- 备份网关的数据文件夹和设备的数据文件夹。
- 除非版本说明另有要求，先更新网关，再更新设备。

## 更新网关

```sh
sudo systemctl stop fintether-gateway
sudo cp /var/lib/fintether/gateway-data /var/lib/fintether/gateway-data.bak -a   # 备份
sudo install -m 755 fintether-gateway fintether-cli /usr/local/bin/
sudo systemctl start fintether-gateway
journalctl -u fintether-gateway -n 20
```

已连接的设备会短暂断开，然后自动重连。

## 在设备上更新 fintetherd

获取新的 `fintetherd`（来自已校验的发布压缩包，或[从源码构建](build-from-source.zh-Hans.md)），然后：

**Linux（systemd 用户服务）**

```sh
systemctl --user stop fintetherd
install -m 755 fintetherd ~/.local/bin/fintetherd
systemctl --user start fintetherd
journalctl --user -u fintetherd -n 20     # 应看到 "Owner-authenticated WSS connected"
```

**macOS（launchd）**

```sh
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/ai.finaios.fintetherd.plist
VER=<版本>
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
# 或本地压缩包：bash packaging/device/macos/install.sh ~/Downloads/fintetherd-v<版本>-macos-arm64.tar.gz
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/ai.finaios.fintetherd.plist
```

新下载的程序可能需要再次在 Gatekeeper 中点击**仍要打开**（[方法](fintetherd.zh-Hans.md#macos允许运行未签名的程序)）。

**不要**重新运行 `fintetherd pair`，也不要删除数据文件夹；现有的配对会继续有效。

## 网关要求更新设备时

如果网关需要更新版本的 `fintetherd`，旧设备会被拒绝并收到 `upgrade_required`，你的所有者页面会显示升级提示。FinTether 从不自行下载或安装软件；请按上面的方法更新设备。

## 更新 FinShield

停止 `fintetherd`，用新版本替换整个 FinShield 文件夹（辅助程序放在一起），运行 `finsafe doctor`，然后重新启动 `fintetherd`。
