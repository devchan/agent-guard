FROM rust:1-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
# Pre-build dependencies for fast incremental rebuilds
RUN mkdir -p src/bin && echo "pub fn _dummy() {}" > src/lib.rs && echo "fn main() {}" > src/main.rs && echo "fn main() {}" > src/bin/fast_mock_mcp.rs \
    && cargo build --release --bins \
    && rm -rf src

COPY src ./src
RUN touch src/lib.rs src/main.rs src/bin/fast_mock_mcp.rs && cargo build --release --bins

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 10001 appuser

COPY --from=builder /app/target/release/agent-guard-gateway /usr/local/bin/agent-guard-gateway
COPY --from=builder /app/target/release/fast-mock-mcp /usr/local/bin/fast-mock-mcp
USER appuser
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/agent-guard-gateway"]
