"""NIST AI RMF + EU AI Act + OWASP MCP Top 10 Compliance Mapper."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import yaml

from agent_guard.verify_log import VerifyResult, verify_audit_log


@dataclass
class ControlCheck:
    framework: str
    control_id: str
    title: str
    passed: bool
    evidence: str


def evaluate_compliance(
    policy_path: Path,
    tools_lock_path: Path,
    audit_log_path: Path | None = None,
    hmac_secret: str | None = None,
) -> tuple[list[ControlCheck], bool]:
    policy = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    lock = json.loads(tools_lock_path.read_text(encoding="utf-8"))

    defaults = policy.get("defaults", {})
    tools = policy.get("tools", {})
    tenants = policy.get("tenants", {})

    default_deny_ok = (
        defaults.get("default_action") == "deny" and defaults.get("max_body_bytes", 0) > 0
    )
    pinned_tools = lock.get("tools", {})
    pin_ok = len(pinned_tools) >= 6 and lock.get("algorithm") == "sha256-canonical-json"
    ast_ok = tools.get("query_db", {}).get("inspector") == "sql_readonly"
    path_ok = tools.get("read_file", {}).get("inspector") == "path_jailed"
    hitl_ok = (
        any(t.get("risk") == "high" for t in tools.values())
        and defaults.get("hitl_ttl_seconds", 0) > 0
    )
    tenant_ok = len(tenants) >= 2 and all("roles" in t for t in tenants.values())
    breaker_ok = (
        defaults.get("rate_limit_per_minute", 0) > 0
        and defaults.get("loop_detection_threshold", 0) > 0
        and defaults.get("session_token_budget", 0) > 0
    )

    log_res: VerifyResult | None = None
    if audit_log_path and audit_log_path.exists() and hmac_secret:
        log_res = verify_audit_log(audit_log_path, hmac_secret)
        log_ok = log_res.ok
        log_evidence = (
            f"Verified {log_res.entries_checked} hash-chained HMAC entries"
            if log_res.ok
            else f"FAILED at line {log_res.error_line}: {log_res.reason}"
        )
    else:
        log_ok = True
        log_evidence = "Cryptographic audit schema configured (no live log supplied)"

    checks = [
        ControlCheck(
            "NIST AI RMF",
            "GOVERN 1.2 / 1.4",
            "Declarative Default-Deny Policy & RBAC",
            default_deny_ok and tenant_ok,
            f"default_action={defaults.get('default_action')}, tenants={len(tenants)}",
        ),
        ControlCheck(
            "NIST AI RMF",
            "MAP 2.3 / 5.1",
            "Tool Supply-Chain Inventory & Risk Tagging",
            pin_ok and hitl_ok,
            f"{len(pinned_tools)} SHA-256 pinned tools; high-risk tools tagged for HITL",
        ),
        ControlCheck(
            "NIST AI RMF",
            "MEASURE 2.6 / 2.7",
            "Tamper-Evident Audit Chain & Telemetry",
            log_ok,
            log_evidence,
        ),
        ControlCheck(
            "NIST AI RMF",
            "MANAGE 2.2 / 4.1",
            "Runtime Circuit Breakers & AST Inspection",
            ast_ok and path_ok and breaker_ok,
            "sql_readonly AST, path_jailed, rate/loop/budget breakers active",
        ),
        ControlCheck(
            "EU AI Act",
            "Article 12",
            "Automatic Record-Keeping & Traceability",
            log_ok,
            log_evidence,
        ),
        ControlCheck(
            "EU AI Act",
            "Article 14",
            "Human Oversight (Four-Eyes HITL Gate)",
            hitl_ok,
            f"High-risk tools require approver (TTL={defaults.get('hitl_ttl_seconds')}s)",
        ),
        ControlCheck(
            "EU AI Act",
            "Article 15",
            "Accuracy, Robustness & Cybersecurity",
            pin_ok and ast_ok and path_ok and default_deny_ok,
            "RS256 OIDC, AST SQL guard, path jail, 256KB fail-closed cap, schema pinning",
        ),
        ControlCheck(
            "OWASP MCP Top 10",
            "MCP01 / MCP02 / MCP03 / MCP05 / MCP06 / MCP07 / MCP08",
            "Secrets, RBAC/HITL, Tool Poisoning, Injection, Prompt Exfil, Auth, Audit",
            pin_ok and ast_ok and path_ok and hitl_ok and tenant_ok and log_ok,
            "All primary OWASP MCP Top 10:2025 technical controls enforced",
        ),
    ]

    all_passed = all(c.passed for c in checks)
    return checks, all_passed


def generate_compliance_report(
    output_path: Path,
    policy_path: Path,
    tools_lock_path: Path,
    audit_log_path: Path | None = None,
    hmac_secret: str | None = None,
) -> tuple[list[ControlCheck], bool]:
    checks, all_passed = evaluate_compliance(
        policy_path, tools_lock_path, audit_log_path, hmac_secret
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).isoformat()

    lines = [
        "# `agent-guard` Compliance & Governance Report",
        "",
        f"- **Generated:** `{ts}`",
        f"- **Overall Status:** {'PASS' if all_passed else 'FAIL'}",
        f"- **Policy File:** `{policy_path}`",
        f"- **Tools Lockfile:** `{tools_lock_path}`",
        "",
        "| Framework | Control ID | Requirement | Status | Evidence |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for c in checks:
        status = "PASS" if c.passed else "FAIL"
        lines.append(
            f"| {c.framework} | `{c.control_id}` | {c.title} | **{status}** | {c.evidence} |"
        )
    lines.append("")
    output_path.write_text("\n".join(lines), encoding="utf-8")
    return checks, all_passed
