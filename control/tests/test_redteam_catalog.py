"""Tests for red-team payload catalog completeness."""

from __future__ import annotations

from agent_guard.redteam import REDTEAM_CATALOG


def test_redteam_catalog_has_30_plus_unique_cases() -> None:
    assert len(REDTEAM_CATALOG) >= 46
    ids = [c.case_id for c in REDTEAM_CATALOG]
    assert len(ids) == len(set(ids))
    owasp_cats = {c.owasp for c in REDTEAM_CATALOG}
    assert {"MCP01", "MCP02", "MCP03", "MCP05", "MCP06", "MCP07", "MCP10", "LLM10"}.issubset(
        owasp_cats
    )
