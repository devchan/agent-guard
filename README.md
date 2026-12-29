# `agent-guard` — Hybrid Rust + Python MCP Agent Security Gateway

Enterprise-grade, open-source **Model Context Protocol (MCP) Security Gateway** built around **OWASP MCP Top 10** defenses, zero-trust OIDC/JWT identity passthrough, distributed Redis state, cryptographic audit logging, and automated compliance verification.

---

## Architecture

```mermaid
flowchart LR
    A["AI Agent / MCP Client<br/>(Bearer RS256 JWT + Mcp-Session-Id)"] -->|HTTP / SSE JSON-RPC 2.0| B["agent-guard Gateway (Rust / Axum)"]
    B -->|1. Verify RS256 & JWKS| C["OIDC Provider (mock-oidc)"]
    B -->|2. Pin Check| D["policies/tools.lock.json"]
    B -->|3. RBAC + SQL AST + Path + Exfil| E["policies/default.yaml"]
    B -->|4. Session Bind, Rate/Loop/Budget, HITL CAS| F["Redis 7 (Distributed State)"]
    B -->|5. Verified Request| G["Upstream MCP Server (mock-mcp)"]
    B -->|6. Hash-Chained HMAC JSONL + OTLP| H["audit-data/audit.jsonl & SIEM"]
    I["Control Plane (Python 3.12 / uv)"] -->|Red-Team, Demos, Bench, Verify-Log, Compliance| B
    I -->|Verify Chain| H
```

### Hybrid Plane Separation
- **`gateway/` (Rust Data Plane):** Stateless, high-concurrency Axum + Tokio JSON-RPC 2.0 HTTP/SSE proxy. Owns `RS256`-only JWKS verification (with `nbf` enforcement, `mcp:tools` scope check, cache TTL & single-flight refresh cooldown), fail-closed `MAX_BODY_BYTES` enforcement (256 KB default), `tools.lock.json` SHA-256 schema pinning (including SSE `tools/list` filtering), `sqlparser` full-AST `Visitor` read-only SQL inspection with per-tenant `allowed_sql_tables`, recursive percent-decoded path jailing, strict single-`@` email/secret exfiltration guards, atomic Redis Lua session + subject-scoped rate/loop/budget circuit breakers, full-record MAC'd CAS HITL four-eyes gates (`HITL_HMAC_SECRET`), upstream RLS identity header propagation (`X-Agent-Guard-Tenant-Id`, `X-Agent-Guard-Subject`, `X-Agent-Guard-Roles`, `X-Agent-Guard-Trace-Id`), and monotonic `seq` + tail-verified fail-closed HMAC-SHA256 audit logging with OTLP JSON telemetry.
- **`control/` (Python 3.12+ / `uv` Control, Testing & Governance Plane):** CLI (`agent-guard`), 34-payload OWASP MCP Top 10 red-team harness, 6 reproducible attack-vs-fix demos, 50-concurrent-client async benchmarker, cryptographic log chain verifier, NIST AI RMF + EU AI Act + OWASP MCP compliance mapper, and `mock_oidc` / `mock_mcp` services.

---

## OWASP MCP Top 10 Defense Matrix

| OWASP Category | Threat Vector | `agent-guard` Control |
| :--- | :--- | :--- |
| **MCP01** | Prompt Injection & Unauthorized High-Risk Actions | Outbound exfil/injection regex guard + **Four-Eyes HITL Gate** (`PENDING_APPROVAL` + atomic Redis CAS + `approver.sub != requester.sub`) |
| **MCP02** | Privilege Escalation & Over-Privileged Tools | Declarative per-tenant + per-role YAML policy (`policies/default.yaml`) with strict **default-deny** |
| **MCP03** | Tool Poisoning & Live Rug-Pulls | Canonical SHA-256 schema pinning (`policies/tools.lock.json`) enforced on both `tools/list` (JSON & SSE) and `tools/call` |
| **MCP04** | DoS, Payload Flooding & Budget Exhaustion | Fail-closed `MAX_BODY_BYTES` pre-parse cap (`413`) + Redis Lua sliding-window rate limit, loop detector & token budget ceiling (`429`) |
| **MCP05** | SQL & Path Command Injection | `sqlparser` full AST `Visitor` (blocks stacked queries, DML/DDL, `SELECT INTO`, `pg_sleep`/file functions, quoted bypasses) + recursive `%`-decoded path jail |
| **MCP06** | Sensitive Data & Secret Exfiltration | Strict single-`@` email domain allowlist + recursive argument scan for AWS keys, PEM private keys, `sk-live` tokens, GitHub PATs & JWTs |
| **MCP07** | Broken Auth & Cross-Tenant Session Hijacking | `RS256`-only JWT/JWKS validation (`exp`, `iss`, `aud`) + Redis `Mcp-Session-Id` binding + `ag:{tenant_id}:...` key namespacing |

---

## Quickstart

### Prerequisites
- Docker & Docker Compose v2
- Rust stable (`cargo`, `rustfmt`, `clippy`)
- Python 3.12+ & `uv`

### Run the Full Stack & Demos
```bash
# 1. Start Redis, mock-oidc, mock-mcp, and Rust gateway
make up

# 2. Run the 34-payload OWASP MCP Top 10 red-team suite
make redteam

# 3. Run all 6 reproducible attack-vs-fix demos
make demo

# 4. Run 50-concurrent-client latency & throughput benchmark
make bench

# 5. Cryptographically verify the live audit log chain & HMACs
make verify-log

# 6. Generate NIST AI RMF + EU AI Act compliance report (reports/compliance.md)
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

| Check | Result | Details |
| :--- | :--- | :--- |
| **Red-Team Suite (`make redteam`)** | **34 / 34 BLOCKED** | 100% of OWASP MCP Top 10 payloads blocked by `agent-guard` vs. exposed naive upstream |
| **Live Demos (`make demo`)** | **6 / 6 PASS** | SQL comment-smuggled `DROP TABLE`, cross-tenant session hijack, live rug-pull, prompt-injection exfil + HITL 4-eyes approval, runaway loop breaker, and audit log tamper detection |
| **Audit Chain (`make verify-log`)** | **PASS (624 entries)** | Every entry verified for monotonic `seq`, SHA-256 `prev_hash` linkage, and `AUDIT_HMAC_SECRET` signature |
| **Compliance (`make compliance`)** | **8 / 8 PASS** | NIST AI RMF, EU AI Act (Art. 12, 14, 15), and OWASP MCP Top 10 (`reports/compliance.md`) |
| **v1.0 Production Hardening** | **Verified** | Separate `HITL_HMAC_SECRET` + full-record MAC, JWKS TTL + single-flight cooldown, subject-scoped breakers + `allowed_sql_tables`, upstream RLS headers, monotonic `seq` + tail-verified fail-closed audit, private password-protected Redis, cached Cargo Docker builds |

### Observed Benchmark (`make bench` — 500 Requests @ 50 Concurrency)

| Metric | Observed Value |
| :--- | :--- |
| **Gateway Throughput** | `154.3 req/s` |
| **Gateway p50 Latency** | `211.79 ms` |
| **Gateway p95 Latency** | `882.92 ms` |
| **Gateway p99 Latency** | `1214.34 ms` |
| **Direct Mock MCP p50** | `173.13 ms` |
| **Net Proxy Overhead (p50)** | `38.65 ms` |
| **Gateway RSS Memory** | `10.8 MiB` |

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
