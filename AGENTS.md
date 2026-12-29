# AGENTS.md — `agent-guard` Engineering & Security Governance

## Repository Map
- `gateway/` — Rust (Axum + Tokio) MCP JSON-RPC 2.0 HTTP/SSE Security Gateway (Data Plane).
  - `src/config.rs` — Fail-closed environment configuration.
  - `src/canonical.rs` — Deterministic canonical JSON & SHA-256 helpers (must match Python `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)`).
  - `src/auth.rs` — Zero-trust OIDC JWKS fetcher & `RS256`-only JWT verifier + tenant context extraction.
  - `src/schema_pin.rs` — OWASP MCP03 schema pinning against `policies/tools.lock.json` & live rug-pull guard.
  - `src/router.rs` — Fail-closed multi-upstream router (`UpstreamRouter`).
  - `src/metrics.rs` — Prometheus `/metrics` exposition (`0.0.4`) with fail-closed public auth, dedicated internal `:9090` listener, and constant-time SHA-256 `METRICS_BEARER_TOKEN`.
  - `src/policy.rs` — Fail-closed body size cap, YAML RBAC/ABAC engine (`tools/*`, `resources/*`, `prompts/*`, `roots/list`, `sampling/createMessage`), `sqlparser` AST SQL inspector, path & resource URI traversal jails, outbound email/secret exfiltration guard.
  - `src/circuit_breaker.rs` — Redis-backed tenant-namespaced session binding, single-RTT atomic Lua rate limiter, loop detector, and token/cost budget ceiling.
  - `src/hitl.rs` — High-risk tool pause (`PENDING_APPROVAL`), HMAC-signed `approval_id`, four-eyes approval/denial endpoints.
  - `src/audit.rs` — Append-only SHA-256 + HMAC-SHA256 chained JSONL audit logger, fail-closed WORM HTTP sink (`AUDIT_SINK_URL`), & OTLP/SIEM JSON telemetry emitter.
  - `src/proxy.rs` — Axum HTTP/SSE JSON-RPC 2.0 proxy handlers.
  - `src/bin/fast_mock_mcp.rs` — Lightweight Rust mock MCP server for `make bench-fast`.
- `deploy/` — Production Helm v3 chart, real OIDC IdP templates (Okta, Entra ID, Keycloak, Auth0), and TLS 1.3 + mTLS Nginx config.
- `control/` — Python 3.12+ (`uv`) Control, Red-Team, Benchmarking & Governance Plane.
  - `services/mock_oidc.py` — Ephemeral `RS256` OIDC provider (`/.well-known/jwks.json`, `/token`).
  - `services/mock_mcp.py` — Naive upstream MCP JSON-RPC 2.0 server with `/admin/simulate-rug-pull` & `/admin/reset`.
  - `src/agent_guard/` — CLI (`agent-guard`), log chain verifier, 52-payload OWASP MCP Top 10:2025 red-team harness, 6 attack-vs-fix demos, async load/latency benchmarker (`bench` + `bench-fast` with isolated `policies/bench.yaml`), and NIST AI RMF + EU AI Act compliance mapper.
- `policies/` — `default.yaml` (declarative per-tenant/role policy) & `tools.lock.json` (canonical tool SHA-256 pins).
- `reports/` — Generated compliance reports (`compliance.md`).

## Build & Verification Gates
- **Rust Gate (`gateway/`):**
  ```bash
  cd gateway && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
  ```
- **Python Gate (`control/`):**
  ```bash
  cd control && uv run ruff check . && uv run pytest
  ```
- **End-to-End Stack:**
  ```bash
  make up && make redteam && make demo && make bench && make verify-log && make compliance
  ```

## Security Invariants (Non-Negotiable)
1. **Fail-Closed Defaults:** Missing/expired/tampered/alg-confused JWTs, unpinned or mutated tool schemas, unparseable or mutating SQL, path traversal/encoding tricks, payloads > `MAX_BODY_BYTES` (256 KB default), missing tenant policies, missing `AUDIT_HMAC_SECRET`, or unreachable Redis in production MUST reject the request. Never silently allow or fallback.
2. **Strict Multi-Tenant Isolation:** Every policy lookup, Redis key (`ag:{tenant_id}:...`), session binding (`ag:session:{session_id}`), HITL approval record, and audit log entry is scoped to `tenant_id`. Cross-tenant access and session replay are structurally blocked.
3. **Canonical JSON Parity:** Rust (`serde_json` without `preserve_order`, `BTreeMap` key ordering) and Python (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`) must produce byte-identical canonical JSON. Never place floats inside signed audit payloads.
4. **Four-Eyes HITL Enforcement:** `POST /v1/approvals/{id}/approve` requires `approver` role, matching `tenant_id`, and `approver.sub != requester.sub`. Approved payloads are bound by `payload_sha256` and single-use (`CONSUMED`).

## Milestone Checklist
- [x] **Milestone 1:** Scaffold, governance files, `policies/default.yaml`, `policies/tools.lock.json`, `mock_oidc`, `mock_mcp`, `docker-compose.yml`, and Python service tests.
- [x] **Milestone 2:** Rust Gateway Core (`auth`, `schema_pin`, `policy` with `sqlparser` AST, fail-closed body limits, HTTP/SSE proxy) + Rust unit tests.
- [x] **Milestone 3:** Distributed Redis circuit breaker, tenant-scoped HITL gate, HMAC hash-chained audit logger, OTLP/SIEM telemetry + integration tests.
- [x] **Milestone 4:** Control Plane CLI (`verify-log`, `approve`, `redteam`, `demo`, `bench`, `compliance-report`), 30+ red-team payloads, 6 demos, benchmarker + Python tests.
- [x] **Milestone 5:** Multi-stage Dockerfiles, `Makefile`, `.github/workflows/ci.yml`, live E2E verification, and `README.md`.
- [x] **v2.0 Upgrade:** MCP `resources/*` & `prompts/*` enforcement, Prometheus `/metrics`, `fast-mock-mcp` + `bench-fast` (`0.00 ms` p50 overhead, `7.023 MiB` RSS), 38-payload red-team suite, Helm v3 chart, OIDC IdP templates, and TLS 1.3 mTLS config.
- [x] **v3.0 Upgrade:** Multi-upstream `UpstreamRouter`, `roots/list` & `sampling/createMessage` enforcement + upstream server-request blocking, dedicated `:9090/metrics` + fail-closed public `/metrics`, `policies/bench.yaml` isolation, fail-closed WORM HTTP audit sink (`AUDIT_SINK_URL`), 50-payload red-team suite (since extended to 52), and Helm chart `0.3.0`.
