# syntax=docker/dockerfile:1

FROM rust:1.89-bookworm AS builder

WORKDIR /src

RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends \
        libdbus-1-dev \
        pkg-config \
        cmake \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY migrations ./migrations
COPY config.example.toml ./config.example.toml

RUN cargo build --release --locked --bin xplan

FROM debian:bookworm-slim AS runtime

RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends \
        ca-certificates \
        curl \
        tini \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /home/xplanflow xplanflow \
    && mkdir -p /data \
    && chown -R xplanflow:xplanflow /data

COPY --from=builder /src/target/release/xplan /usr/local/bin/xplan
RUN ln -sf /usr/local/bin/xplan /usr/local/bin/xplanflow \
    && chmod 0755 /usr/local/bin/xplan

ENV XPLAN_SERVER__HOST=0.0.0.0 \
    XPLAN_SERVER__PORT=8787 \
    HOME=/home/xplanflow

WORKDIR /data
VOLUME ["/data"]
EXPOSE 8787

USER xplanflow

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${XPLAN_SERVER__PORT:-8787}/api/v2/health" >/dev/null || exit 1

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["sh", "-eu", "-c", "if [ ! -f /data/xplanflow.toml ]; then xplan server init --dir /data; fi; exec xplan server serve --config /data/xplanflow.toml"]
