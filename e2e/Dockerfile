FROM docker.io/library/debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b AS runtime

# Rust compilation is a moon dependency. This image only packages its outputs.
FROM runtime AS app
COPY target/tun/debug/kotoconn /usr/local/bin/kotoconn
COPY target/tun/debug/libcronet.so target/tun/debug/libnode.so.* target/tun/debug/libkotoconn_node.so /usr/local/lib/
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* && ldconfig
ENTRYPOINT ["kotoconn"]
CMD ["--log-format", "json", "run", "--config", "/config/main.ts", "--shutdown-timeout", "3"]

FROM runtime AS anytls-interop
COPY target/anytls-interop/anytls-tests /usr/local/bin/anytls-tests
COPY target/anytls-interop/anytls-go-peer /usr/local/bin/anytls-go-peer
ENTRYPOINT ["anytls-tests"]

FROM ghcr.io/astral-sh/uv:0.14.0 AS uv

FROM runtime AS test-runtime
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PYTHON_INSTALL_DIR=/opt/python UV_PYTHON_PREFERENCE=only-managed
COPY .python-version /tmp/.python-version
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iproute2 openssl util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && uv python install "$(cat /tmp/.python-version)" \
    && ln -s "$(uv python find "$(cat /tmp/.python-version)")" /usr/local/bin/python3 \
    && ln -s /usr/local/bin/python3 /usr/local/bin/python
WORKDIR /workspace
ENTRYPOINT ["python3"]
