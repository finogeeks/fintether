**English** · [简体中文](build-from-source.zh-Hans.md)

# Build from source

A Standard release has not been published yet, so building from current `main` is how you get `fintether-gateway` and `fintetherd` today. The binaries and installers on the Releases page do not follow the Standard setup.

## Linux (Debian/Ubuntu)

```sh
sudo apt-get install -y build-essential pkg-config libssl-dev git curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
git clone https://github.com/finogeeks/fintether.git
cd fintether
cargo build --release --locked -p fintether-server -p fintetherd -p fintether-cli --bins
```

## macOS

Install the Xcode command-line tools (`xcode-select --install`) and [rustup](https://rustup.rs/), then run the same `git clone` and `cargo build` commands. On a Mac, use the `fintetherd` you build here. The gateway runs in Docker on a Mac ([gateway-setup § Docker](gateway-setup.md#run-the-gateway-in-docker-mac)); that image builds the gateway from this repository.

## Result

The programs are in `target/release/`:

| File | Put it on |
|---|---|
| `fintether-gateway` | The gateway machine (Linux) |
| `fintetherd` | Each device (Mac or Linux) |
| `fintether-cli` | Optional developer tools; not needed on devices |

Copy them to `/usr/local/bin` (server) or `~/.local/bin` (device). Build on the same kind of machine you will run on (for example, build `fintetherd` for a Mac on a Mac).

Notes:

- `rust-toolchain.toml` selects the Rust version automatically.
- Keep `--locked` so you build exactly the dependency versions in `Cargo.lock`.
- Build all three packages in one command as shown; do not combine several `-p` with `--bin`.
- To build only one program: `-p fintetherd --bins` on a device, `-p fintether-server --bins` on a gateway.

Next: [Getting started](getting-started.md). Building, testing and the test harness for contributors: [developer-guide.md](developer-guide.md), [developing.md](developing.md).
