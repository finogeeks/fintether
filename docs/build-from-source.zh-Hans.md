[English](build-from-source.md) · **简体中文**

# 从源码构建

**Standard v0.2.0** 已发布；除非你在开发 FinTether，请使用 `install.sh` 和 `install-gateway.sh`（[快速开始](getting-started.zh-Hans.md)）。本页说明如何从当前 `main` 构建。

## Linux（Debian/Ubuntu）

```sh
sudo apt-get install -y build-essential pkg-config libssl-dev git curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
git clone https://github.com/finogeeks/fintether.git
cd fintether
cargo build --release --locked -p fintether-server -p fintetherd -p fintether-cli --bins
```

## macOS

安装 Xcode 命令行工具（`xcode-select --install`）和 [rustup](https://rustup.rs/)，然后运行同样的 `git clone` 和 `cargo build` 命令。在 Mac 上，使用你在这里构建的 `fintetherd`。在 Mac 上网关运行在 Docker 中（[部署网关 § Docker](gateway-setup.zh-Hans.md#在-docker-中运行网关mac)）；该镜像从本仓库构建网关。

## 结果

程序位于 `target/release/`：

| 文件 | 放到哪里 |
|---|---|
| `fintether-gateway` | 网关机器（Linux） |
| `fintetherd` | 每台设备（Mac 或 Linux） |
| `fintether-cli` | 可选的开发者工具；设备上不需要 |

把它们复制到 `/usr/local/bin`（服务器）或 `~/.local/bin`（设备）。请在与运行环境相同类型的机器上构建（例如给 Mac 用的 `fintetherd` 在 Mac 上构建）。

说明：

- `rust-toolchain.toml` 会自动选择 Rust 版本。
- 保留 `--locked`，以便严格使用 `Cargo.lock` 中的依赖版本。
- 按上面的方式在一条命令中构建三个包；不要把多个 `-p` 与 `--bin` 混用。
- 只构建一个程序：设备上用 `-p fintetherd --bins`，网关上用 `-p fintether-server --bins`。

下一步：[快速开始](getting-started.zh-Hans.md)。面向贡献者的构建、测试和测试环境：[developer-guide.md](developer-guide.md)（英文）、[developing.md](developing.md)（英文）。
