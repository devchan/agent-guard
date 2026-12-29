"""Cryptographic audit log chain & HMAC-SHA256 verifier."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from pathlib import Path

from agent_guard.canonical import canonical_json, sha256_hex


@dataclass
class VerifyResult:
    ok: bool
    entries_checked: int
    error_line: int | None = None
    reason: str | None = None


def verify_audit_log(log_path: Path, secret: str) -> VerifyResult:
    """Verify SHA-256 hash chain and HMAC-SHA256 signatures line-by-line."""
    if not secret:
        return VerifyResult(ok=False, entries_checked=0, reason="AUDIT_HMAC_SECRET is empty")
    if not log_path.exists():
        return VerifyResult(
            ok=False, entries_checked=0, reason=f"audit log not found: {log_path}"
        )

    lines = [
        (idx, raw)
        for idx, raw in enumerate(log_path.read_text(encoding="utf-8").split("\n"), start=1)
        if raw.strip()
    ]
    if not lines:
        return VerifyResult(ok=False, entries_checked=0, reason="audit log is empty")

    expected_prev = "0" * 64
    expected_seq = 1
    secret_bytes = secret.encode("utf-8")

    for line_no, raw in lines:
        try:
            entry = json.loads(raw)
        except json.JSONDecodeError as exc:
            return VerifyResult(
                ok=False,
                entries_checked=line_no - 1,
                error_line=line_no,
                reason=f"malformed JSON: {exc}",
            )

        if not isinstance(entry, dict):
            return VerifyResult(
                ok=False,
                entries_checked=line_no - 1,
                error_line=line_no,
                reason="audit line is not a JSON object",
            )

        if "seq" in entry:
            if entry.get("seq") != expected_seq:
                return VerifyResult(
                    ok=False,
                    entries_checked=line_no - 1,
                    error_line=line_no,
                    reason=f"seq mismatch (expected {expected_seq}, got {entry.get('seq')})",
                )
            expected_seq += 1

        actual_prev = entry.get("prev_hash")
        if actual_prev != expected_prev:
            return VerifyResult(
                ok=False,
                entries_checked=line_no - 1,
                error_line=line_no,
                reason=(
                    f"prev_hash mismatch (expected {expected_prev[:12]}..., "
                    f"got {str(actual_prev)[:12]}...)"
                ),
            )

        actual_hmac = entry.get("entry_hmac")
        if not isinstance(actual_hmac, str) or not actual_hmac:
            return VerifyResult(
                ok=False,
                entries_checked=line_no - 1,
                error_line=line_no,
                reason="missing entry_hmac",
            )

        unsigned = {k: v for k, v in entry.items() if k != "entry_hmac"}
        expected_hmac = hmac.new(
            secret_bytes, canonical_json(unsigned).encode("utf-8"), hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(actual_hmac, expected_hmac):
            return VerifyResult(
                ok=False,
                entries_checked=line_no - 1,
                error_line=line_no,
                reason="invalid entry_hmac (entry content tampered)",
            )

        expected_prev = sha256_hex(canonical_json(entry))

    return VerifyResult(ok=True, entries_checked=len(lines))
