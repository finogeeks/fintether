# Operator setup

This guide has been replaced by the v2 operator docs. Use the table below instead of the old staged Docker / Mac / Windows installer narrative.

| I want to… | Doc |
|------------|-----|
| See the full journey | [getting-started.md](getting-started.md) |
| Put a gateway on a server (TLS, systemd) | [gateway-setup.md](gateway-setup.md) |
| Install and run `fintetherd` | [fintetherd.md](fintetherd.md) |
| Pair devices and approve agent writes | [pairing-and-approvals.md](pairing-and-approvals.md) |
| Connect Cursor, Codex, or another MCP client | [connect-an-agent.md](connect-an-agent.md) |
| Pass setup to an agent (two machines, binaries only) | [agent-setup.md](agent-setup.md) |
| Scripted curl quickstart from source (developers) | [standard-quickstart.md](standard-quickstart.md) |
| Build, tests, Docker Compose harness | [developing.md](developing.md) · [developer-guide.md](developer-guide.md) |

Release **v0.1.0** binaries and `SHA256SUMS` are on the [Releases page](https://github.com/finogeeks/fintether/releases), including Windows x64 `fintetherd` when that release was built with cross-platform CI. **Primary Standard production:** musl gateway tarball / `install-gateway.sh` ([agent-setup.md](agent-setup.md)). **Do not** use the root `docker-compose.yml` or `docker pull` GHCR gateway images for Standard `--owner-origin` — those target legacy token / e2e flows. Optional **Standard in Docker** (build from this tree, host loopback publishes only): [packaging/gateway/README.md](../packaging/gateway/README.md) and [packaging/gateway/docker-compose.yml](../packaging/gateway/docker-compose.yml).