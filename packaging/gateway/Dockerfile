# Production gateway image (build from repository root):
#   docker build -f packaging/gateway/Dockerfile -t fintether-gateway:<version> .
#
# Ships fintether-gateway and fintether-cli only. No test TLS generation in the image.
# Registry publication is a separate, explicitly authorized step (see docs/releasing.md).

FROM rust:1-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --locked --release \
    -p fintether-server --bin fintether-gateway \
    -p fintether-cli --bin fintether-cli

FROM debian:bookworm-slim AS runtime
# Ownership label required by the Official MCP Registry for OCI packages; the value
# must match the `name` in the registry server.json (see docs/releasing.md).
LABEL io.modelcontextprotocol.server.name="io.github.finogeeks/fintether"
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/fintether-gateway /usr/local/bin/
COPY --from=builder /app/target/release/fintether-cli /usr/local/bin/
COPY packaging/gateway/docker-entrypoint.sh /usr/local/bin/fintether-gateway-entrypoint.sh
RUN chmod +x /usr/local/bin/fintether-gateway-entrypoint.sh

# Container-mode binds (0.0.0.0 inside the netns) so host `docker -p` / compose
# publishing works. Prefer mapping host ports to 127.0.0.1 only. Operator TLS is
# always required; legacy admin/MCP tokens only when Standard owner mode is off
# (see docker-entrypoint.sh). Standard setup listens on :8790 inside the netns;
# publish 127.0.0.1:8790:8790 on the host only (see README).
ENV FINTETHER_DATA_DIR=/var/lib/fintether \
    FINTETHER_GATEWAY_IN_CONTAINER=1
VOLUME ["/var/lib/fintether"]
EXPOSE 8787 8788 8789 8790

ENTRYPOINT ["/usr/local/bin/fintether-gateway-entrypoint.sh"]
CMD []