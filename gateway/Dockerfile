FROM rust:1-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release --bin agent-guard-gateway

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 10001 appuser

COPY --from=builder /app/target/release/agent-guard-gateway /usr/local/bin/agent-guard-gateway
USER appuser
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/agent-guard-gateway"]
