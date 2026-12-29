"""Typer CLI entrypoint for agent-guard."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Annotated

import httpx
import typer
from rich.console import Console

from agent_guard.bench import run_benchmark
from agent_guard.canonical import compute_tool_digest
from agent_guard.compliance import generate_compliance_report
from agent_guard.demos import run_all_demos
from agent_guard.redteam import run_redteam_suite
from agent_guard.verify_log import verify_audit_log

app = typer.Typer(help="agent-guard: Control, Red-Team, Benchmarking & Governance CLI")
console = Console()


@app.command("verify-log")
def verify_log_cmd(
    path: Annotated[Path, typer.Argument(help="Path to audit.jsonl")],
    secret_env: Annotated[
        str, typer.Option("--secret-env", help="Env var holding AUDIT_HMAC_SECRET")
    ] = "AUDIT_HMAC_SECRET",
) -> None:
    """Verify SHA-256 hash chain and HMAC signatures of an audit log."""
    secret = os.getenv(secret_env, "")
    res = verify_audit_log(path, secret)
    if res.ok:
        console.print(f"[green]PASS[/green] Verified {res.entries_checked} entries in {path}")
        raise typer.Exit(0)
    console.print(
        f"[red]FAIL[/red] Tampering detected at line {res.error_line}: {res.reason}"
    )
    raise typer.Exit(1)


@app.command("approve")
def approve_cmd(
    approval_id: Annotated[str, typer.Argument(help="HITL approval_id")],
    gateway_url: Annotated[str, typer.Option("--gateway-url")] = "http://127.0.0.1:8080",
    oidc_url: Annotated[str, typer.Option("--oidc-url")] = "http://127.0.0.1:8081",
    tenant_id: Annotated[str, typer.Option("--tenant-id")] = "tenant-a",
    approver_sub: Annotated[str, typer.Option("--sub")] = "boss@acme-a.com",
    deny: Annotated[bool, typer.Option("--deny", help="Deny instead of approve")] = False,
) -> None:
    """Approve or deny a pending HITL request as a tenant approver."""
    with httpx.Client(timeout=10.0) as client:
        tok = client.post(
            f"{oidc_url}/token",
            json={
                "sub": approver_sub,
                "tenant_id": tenant_id,
                "roles": ["approver"],
                "scopes": ["mcp:tools"],
            },
        )
        tok.raise_for_status()
        jwt_tok = tok.json()["access_token"]
        action = "deny" if deny else "approve"
        resp = client.post(
            f"{gateway_url}/v1/approvals/{approval_id}/{action}",
            headers={"Authorization": f"Bearer {jwt_tok}"},
        )
        if resp.status_code >= 400:
            console.print(f"[red]ERROR ({resp.status_code}):[/red] {resp.text}")
            raise typer.Exit(1)
        console.print(f"[green]{action.upper()} OK:[/green] {resp.json()}")


@app.command("redteam")
def redteam_cmd(
    gateway_url: Annotated[str, typer.Option("--gateway-url")] = "http://127.0.0.1:8080/mcp",
    oidc_url: Annotated[str, typer.Option("--oidc-url")] = "http://127.0.0.1:8081",
    direct_mcp_url: Annotated[
        str, typer.Option("--direct-mcp-url")
    ] = "http://127.0.0.1:8082/mcp",
    admin_mcp_url: Annotated[str, typer.Option("--admin-mcp-url")] = "http://127.0.0.1:8082",
) -> None:
    """Run 52 OWASP MCP Top 10 red-team payloads against gateway & naive upstream."""
    passed, total = asyncio.run(
        run_redteam_suite(gateway_url, oidc_url, direct_mcp_url, admin_mcp_url)
    )
    if passed != total:
        raise typer.Exit(1)


@app.command("demo")
def demo_cmd(
    gateway_url: Annotated[str, typer.Option("--gateway-url")] = "http://127.0.0.1:8080/mcp",
    oidc_url: Annotated[str, typer.Option("--oidc-url")] = "http://127.0.0.1:8081",
    direct_mcp_url: Annotated[
        str, typer.Option("--direct-mcp-url")
    ] = "http://127.0.0.1:8082/mcp",
    admin_mcp_url: Annotated[str, typer.Option("--admin-mcp-url")] = "http://127.0.0.1:8082",
    audit_log: Annotated[Path, typer.Option("--audit-log")] = Path("../audit-data/audit.jsonl"),
    secret_env: Annotated[str, typer.Option("--secret-env")] = "AUDIT_HMAC_SECRET",
) -> None:
    """Run all 6 attack-vs-fix live demos."""
    secret = os.getenv(secret_env, "")
    if audit_log and audit_log.exists() and not secret:
        console.print(
            f"[red]ERROR:[/red] {secret_env} must be set when verifying {audit_log}"
        )
        raise typer.Exit(1)
    ok = asyncio.run(
        run_all_demos(
            gateway_url, oidc_url, direct_mcp_url, admin_mcp_url, audit_log, secret
        )
    )
    if not ok:
        raise typer.Exit(1)


@app.command("bench")
def bench_cmd(
    gateway_url: Annotated[str, typer.Option("--gateway-url")] = "http://127.0.0.1:8080/mcp",
    oidc_url: Annotated[str, typer.Option("--oidc-url")] = "http://127.0.0.1:8081",
    direct_mcp_url: Annotated[
        str, typer.Option("--direct-mcp-url")
    ] = "http://127.0.0.1:8082/mcp",
    requests: Annotated[int, typer.Option("--requests")] = 500,
    concurrency: Annotated[int, typer.Option("--concurrency")] = 50,
    container_name: Annotated[str, typer.Option("--container-name")] = "agent-guard-gateway",
) -> None:
    """Run 50-concurrent-client throughput and latency benchmark."""
    asyncio.run(
        run_benchmark(
            gateway_url, oidc_url, direct_mcp_url, requests, concurrency, container_name
        )
    )


@app.command("compliance-report")
def compliance_report_cmd(
    output: Annotated[Path, typer.Option("--output")] = Path("../reports/compliance.md"),
    policy: Annotated[Path, typer.Option("--policy")] = Path("../policies/default.yaml"),
    tools_lock: Annotated[
        Path, typer.Option("--tools-lock")
    ] = Path("../policies/tools.lock.json"),
    audit_log: Annotated[
        Path | None, typer.Option("--audit-log")
    ] = Path("../audit-data/audit.jsonl"),
    secret_env: Annotated[str, typer.Option("--secret-env")] = "AUDIT_HMAC_SECRET",
) -> None:
    """Generate NIST AI RMF + EU AI Act + OWASP MCP Top 10 compliance report."""
    secret = os.getenv(secret_env, "")
    if audit_log and audit_log.exists() and not secret:
        console.print(
            f"[red]ERROR:[/red] {secret_env} must be set when verifying {audit_log}"
        )
        raise typer.Exit(1)
    checks, all_passed = generate_compliance_report(
        output, policy, tools_lock, audit_log, secret
    )
    for c in checks:
        tag = "[green]PASS[/green]" if c.passed else "[red]FAIL[/red]"
        console.print(f"{tag} {c.framework} {c.control_id}: {c.evidence}")
    console.print(f"Report written to {output}")
    if not all_passed:
        raise typer.Exit(1)


@app.command("lock-tools")
def lock_tools_cmd(
    mcp_url: Annotated[str, typer.Option("--mcp-url")] = "http://127.0.0.1:8082/mcp",
    output: Annotated[Path, typer.Option("--output")] = Path("../policies/tools.lock.json"),
) -> None:
    """Fetch tools/list from upstream MCP and write canonical SHA-256 tools.lock.json."""
    with httpx.Client(timeout=10.0) as client:
        resp = client.post(mcp_url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        resp.raise_for_status()
        tools = resp.json()["result"]["tools"]
    lock = {
        "version": "1.0",
        "algorithm": "sha256-canonical-json",
        "tools": {
            t["name"]: {
                "sha256": compute_tool_digest(t),
                "description": t.get("description", ""),
            }
            for t in tools
        },
    }
    output.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    console.print(f"[green]Locked {len(tools)} tools to {output}[/green]")
