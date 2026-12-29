# `agent-guard` — Hybrid Rust + Python MCP Agent Security Gateway

An open-source reference implementation of a **Hybrid Rust + Python Model Context Protocol (MCP) Security Gateway** ([MIT License](./LICENSE)) built around **OWASP MCP Top 10:2025** defenses, zero-trust OIDC/JWT identity passthrough, distributed Redis state, tamper-evident audit logging, and automated compliance verification.

---

## Architecture

```mermaid
flowchart LR
    A["AI Agent / MCP Client<br/>(Bearer RS256 JWT + Mcp-Session-Id)"] -->|HTTP / SSE JSON-RPC 2.0| B["agent-guard Gateway (Rust / Axum)"]
    B -->|1. Verify RS256 & JWKS| C["OIDC Provider (mock-oidc)"]
    B -->|2. Single-Flight Pin Check| D["policies/tools.lock.json"]
    B -->|3. RBAC + SQL AST + Path + Exfil| E["policies/default.yaml"]
    B -->|4. 1-RTT Atomic Lua + HITL CAS| F["Redis 7 (Auth Required)"]
    B -->|5. Verified Request + RLS Headers| G["Upstream MCP Server (mock-mcp)"]
    B -->|6. Async Buffered HMAC JSONL + OTLP| H["audit-data/audit.jsonl & SIEM"]
    I["Control Plane (Python 3.12 / uv)"] -->|Red-Team, Demos, Bench, Verify-Log, Compliance| B
    I -->|Verify Chain & Seq| H
```

### Hybrid Plane Separation
- **`gateway/` (Rust Data Plane):** High-concurrency Axum + Tokio JSON-RPC 2.0 HTTP/SSE reverse proxy. Owns `RS256`-only JWKS verification (with `nbf` enforcement, `mcp:tools` scope check, cache TTL, HTTP timeouts, and single-flight refresh cooldown), streaming `MAX_BODY_BYTES` enforcement (256 KB default on both request and upstream response), single-flight `tools.lock.json` SHA-256 schema pinning (including SSE `tools/list` filtering), `sqlparser` full-AST `Visitor` read-only SQL inspection with per-tenant `allowed_sql_tables`, recursive percent-decoded path jailing, strict single-`@` email/secret exfiltration guards, single-round-trip atomic Redis Lua session + subject-scoped rate/loop/budget circuit breakers, full-record MAC'd CAS HITL four-eyes gates (`HITL_HMAC_SECRET`), upstream RLS identity header propagation (`X-Agent-Guard-Tenant-Id`, `X-Agent-Guard-Subject`, `X-Agent-Guard-Roles`, `X-Agent-Guard-Trace-Id`), and monotonic `seq` + tail-verified fail-closed HMAC-SHA256 audit logging with OTLP JSON telemetry.
- **`control/` (Python 3.12+ / `uv` Control, Testing & Governance Plane):** CLI (`agent-guard`), 34-case synthetic OWASP MCP Top 10:2025 / LLM10 red-team harness, 6 reproducible attack-vs-fix demos, 50-concurrent-client async benchmarker, cryptographic log chain & sequence verifier, NIST AI RMF + EU AI Act + OWASP MCP compliance mapper, and `mock_oidc` / `mock_mcp` services.

---

## OWASP MCP Top 10:2025 & Availability Defense Matrix

| Category | Official Risk | Status | `agent-guard` Control |
| :--- | :--- | :---: | :--- |
| **MCP01** | Token Mismanagement & Secret Exposure | **Covered** | Short-lived `RS256` JWT verification + recursive argument/key scanner for AWS keys, PEM private keys, `sk-live` tokens, GitHub PATs & JWTs |
| **MCP02** | Privilege Escalation via Scope Creep | **Covered** | Default-deny per-tenant/role YAML RBAC ([policies/default.yaml](./policies/default.yaml)) + required `mcp:tools` scope + four-eyes HITL gate |
| **MCP03** | Tool Poisoning | **Covered** | Canonical SHA-256 pinning ([policies/tools.lock.json](./policies/tools.lock.json)) enforced on `tools/list` (JSON & SSE) and `tools/call` |
| **MCP04** | Software Supply Chain Attacks & Dependency Tampering | **Partial** | Runtime tool catalog pinning (`tools.lock.json`) + locked builds (`Cargo.lock`, `uv.lock`); does not scan upstream server OS/package CVEs |
| **MCP05** | Command Injection & Execution | **Covered** | `sqlparser` full-AST `Visitor` + `allowed_sql_tables` + recursive `%`-decoded path jail rejecting residual `%`, `\0`, `..`, and prefix confusion |
| **MCP06** | Prompt Injection via Contextual Payloads | **Partial** | Outbound injection-marker & strict single-`@` domain allowlist + four-eyes HITL pause on high-risk calls (blocks impact; does not sanitize inbound context) |
| **MCP07** | Insufficient Authentication & Authorization | **Covered** | `RS256`-only JWKS validation (`exp`, `nbf`, `iss`, `aud`), Redis `Mcp-Session-Id` binding, and `ag:{tenant_id}:...` key namespacing |
| **MCP08** | Lack of Audit and Telemetry | **Covered** | Append-only SHA-256 + HMAC-SHA256 chained JSONL with monotonic `seq`, tail verification, fail-closed `ALLOW` writes, OTLP JSON telemetry, and `verify-log` |
| **MCP09** | Shadow MCP Servers | **Partial** | Centralized gateway choke point + pinned tool catalog; network-wide shadow server discovery is out of scope |
| **MCP10** | Context Injection & Over-Sharing | **Partial** | Cross-tenant session/SQL/path isolation + upstream RLS identity headers; upstream vector-DB/memory isolation is out of scope |
| **LLM10** | Unbounded Consumption & Availability | **Covered** | Streaming `MAX_BODY_BYTES` cap (`413`) + single-RTT Redis Lua session & subject-scoped rate limit, loop detector, and token budget ceiling (`429`) |

---

## Quickstart

### Prerequisites
- Docker & Docker Compose v2
- Rust stable (`cargo`, `rustfmt`, `clippy`)
- Python 3.12+ & `uv`

### Run the Full Stack & Demos
```bash
# 1. Start private password-protected Redis, mock-oidc, mock-mcp, and Rust gateway
make up

# 2. Run the 34-case synthetic red-team suite
make redteam

# 3. Run all 6 reproducible attack-vs-fix demos
make demo

# 4. Run 50-concurrent-client latency & throughput benchmark
make bench

# 5. Cryptographically verify the live audit log chain, seq & HMACs
make verify-log

# 6. Generate compliance report (reports/compliance.md)
make compliance

# 7. Tear down containers and volumes
make down
```

### Run Local Quality Gates
```bash
make test
```

---

## Observed Verification Results (Docker Compose E2E)

**Test Environment:** `Ubuntu 24.04` (`Linux 7.0.0-44-generic x86_64`), `Intel Core i5-1035G1` (4 cores / 8 threads @ `1.00 GHz`), `19 GiB` RAM, `Docker 29.1.3`, `Docker Compose v2.29.1`.

| Check | Result | Details |
| :--- | :--- | :--- |
| **Local Quality Gates (`make test`)** | **PASS** | `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `10` Rust unit tests + `1` E2E integration test, `ruff check .`, and `7` Python `pytest` suites |
| **Red-Team Suite (`make redteam`)** | **34 / 34 BLOCKED** | All 34 synthetic test cases blocked by `agent-guard` vs. the naive local `mock-mcp` upstream |
| **Live Demos (`make demo`)** | **6 / 6 PASS** | SQL comment-smuggled `DROP TABLE`, cross-tenant session hijack, live rug-pull, prompt-injection exfil + HITL 4-eyes approval, runaway loop breaker, and audit log tamper detection |
| **Audit Chain (`make verify-log`)** | **PASS (625 entries)** | Cumulative count across one clean `redteam + demo + bench` run; every entry verified for monotonic `seq`, SHA-256 `prev_hash`, and `AUDIT_HMAC_SECRET` |
| **Compliance (`make compliance`)** | **8 / 8 PASS** | NIST AI RMF, EU AI Act (Art. 12, 14, 15), and OWASP MCP Top 10:2025 ([reports/compliance.md](./reports/compliance.md)) |

### Observed Benchmark (`make bench` — 500 Requests @ 50 Concurrency)

*Note: `make bench` measures end-to-end throughput against the single-process Python `uvicorn` `mock-mcp` container on the 4-core laptop above, which sets the `~171 ms` direct baseline and contributes to tail latency under 50-way concurrency.*

| Metric | Observed Value |
| :--- | :--- |
| **Gateway Throughput** | `164.7 req/s` |
| **Gateway p50 Latency** | `196.19 ms` |
| **Gateway p95 Latency** | `798.49 ms` |
| **Gateway p99 Latency** | `1428.87 ms` |
| **Direct Mock MCP p50** | `171.01 ms` |
| **Net Proxy Overhead (p50)** | `25.19 ms` |
| **Gateway RSS Memory** | `11.54 MiB` |

---

## Known Limitations & Non-Goals

- **Local Mock Services & Compose Defaults:** `mock-oidc`, `mock-mcp`, and the fallback secrets in [docker-compose.yml](./docker-compose.yml) / [Makefile](./Makefile) are for local testing only. Production deployments must configure a real OIDC provider (Okta, Entra ID, Auth0, Keycloak) and inject strong `AUDIT_HMAC_SECRET`, `HITL_HMAC_SECRET`, and `REDIS_PASSWORD` values via a secrets manager.
- **Regex Exfiltration Limits:** `outbound_secret_exfil_guard` catches common plaintext secret patterns (`AKIA...`, PEM keys, `sk-...`, `ghp_...`, JWTs) and injection markers, but cannot detect base64/encrypted payloads or steganographic exfiltration.
- **Single-Writer Local JSONL Ledger:** The local `audit.jsonl` chain supports one gateway writer per file; multi-replica clusters should ship OTLP telemetry (`OTLP_HTTP_ENDPOINT`) to a centralized WORM/SIEM store or use per-instance log files with external hash anchoring.
- **No Upstream Process Sandboxing:** `agent-guard` inspects JSON-RPC traffic at the HTTP/SSE boundary; it does not sandbox the upstream MCP server OS process, filesystem, or host environment variables.
- **Semantic Abuse of Authorized Tools:** If an authenticated user/agent has legitimate RBAC permission to call a tool with valid syntax and non-secret arguments, semantic misuse (e.g., querying an allowed table for business-unintended reasons) requires upstream RLS and business-logic controls.

---

## CLI Reference (`agent-guard`)

```bash
cd control
uv run agent-guard redteam
uv run agent-guard demo --audit-log ../audit-data/audit.jsonl
uv run agent-guard bench --requests 500 --concurrency 50
uv run agent-guard verify-log ../audit-data/audit.jsonl --secret-env AUDIT_HMAC_SECRET
uv run agent-guard approve <approval_id> --tenant-id tenant-a --sub boss@acme-a.com
uv run agent-guard compliance-report --output ../reports/compliance.md
uv run agent-guard lock-tools --mcp-url http://127.0.0.1:8082/mcp
```
