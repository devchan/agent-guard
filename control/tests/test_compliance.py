"""Tests for NIST AI RMF + EU AI Act + OWASP MCP Top 10 compliance mapper."""

from __future__ import annotations

from pathlib import Path

from agent_guard.compliance import generate_compliance_report

ROOT = Path(__file__).resolve().parents[2]


def test_compliance_report_passes_on_default_policies(tmp_path: Path) -> None:
    out = tmp_path / "compliance.md"
    checks, all_passed = generate_compliance_report(
        output_path=out,
        policy_path=ROOT / "policies" / "default.yaml",
        tools_lock_path=ROOT / "policies" / "tools.lock.json",
    )
    assert all_passed
    assert len(checks) >= 8
    text = out.read_text(encoding="utf-8")
    assert "NIST AI RMF" in text
    assert "EU AI Act" in text
    assert "OWASP MCP Top 10" in text
