# `agent-guard` Compliance & Governance Report

- **Generated:** `2026-12-29T18:04:28.970674+00:00`
- **Overall Status:** PASS
- **Policy File:** `../policies/default.yaml`
- **Tools Lockfile:** `../policies/tools.lock.json`

| Framework | Control ID | Requirement | Status | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| NIST AI RMF | `GOVERN 1.2 / 1.4` | Declarative Default-Deny Policy & RBAC | **PASS** | default_action=deny, tenants=3 |
| NIST AI RMF | `MAP 2.3 / 5.1` | Tool Supply-Chain Inventory & Risk Tagging | **PASS** | 6 SHA-256 pinned tools; high-risk tools tagged for HITL |
| NIST AI RMF | `MEASURE 2.6 / 2.7` | Tamper-Evident Audit Chain & Telemetry | **PASS** | Verified 632 hash-chained HMAC entries |
| NIST AI RMF | `MANAGE 2.2 / 4.1` | Runtime Circuit Breakers & AST Inspection | **PASS** | sql_readonly AST, path_jailed, rate/loop/budget breakers active |
| EU AI Act | `Article 12` | Automatic Record-Keeping & Traceability | **PASS** | Verified 632 hash-chained HMAC entries |
| EU AI Act | `Article 14` | Human Oversight (Four-Eyes HITL Gate) | **PASS** | High-risk tools require approver (TTL=300s) |
| EU AI Act | `Article 15` | Accuracy, Robustness & Cybersecurity | **PASS** | RS256 OIDC, AST SQL guard, path jail, 256KB fail-closed cap, schema pinning |
| OWASP MCP Top 10 | `MCP01 / MCP02 / MCP03 / MCP05 / MCP06 / MCP07 / MCP08` | Secrets, RBAC/HITL, Tool Poisoning, Injection, Prompt Exfil, Auth, Audit | **PASS** | All primary OWASP MCP Top 10:2025 technical controls enforced |
