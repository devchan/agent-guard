"""Tests for cryptographic audit log chain & HMAC verification."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from agent_guard.canonical import canonical_json, sha256_hex
from agent_guard.verify_log import verify_audit_log


def _build_chain(entries: list[dict], secret: str) -> list[str]:
    prev = "0" * 64
    lines = []
    for item in entries:
        obj = dict(item)
        obj["prev_hash"] = prev
        sig = hmac.new(
            secret.encode("utf-8"), canonical_json(obj).encode("utf-8"), hashlib.sha256
        ).hexdigest()
        obj["entry_hmac"] = sig
        canon = canonical_json(obj)
        lines.append(canon)
        prev = sha256_hex(canon)
    return lines


def test_verify_log_valid_and_tamper_detection(tmp_path: Path) -> None:
    secret = "unit-test-secret"
    raw_entries = [
        {"event_id": "1", "decision": "ALLOW", "tool": "query_db", "latency_us": 120},
        {"event_id": "2", "decision": "DENY", "tool": "read_file", "latency_us": 90},
        {"event_id": "3", "decision": "ALLOW", "tool": "fetch_inbox", "latency_us": 200},
    ]
    lines = _build_chain(raw_entries, secret)
    log_file = tmp_path / "audit.jsonl"
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok_res = verify_audit_log(log_file, secret)
    assert ok_res.ok
    assert ok_res.entries_checked == 3

    bad_sec = verify_audit_log(log_file, "wrong-secret")
    assert not bad_sec.ok
    assert bad_sec.error_line == 1

    tampered_lines = list(lines)
    e2 = json.loads(tampered_lines[1])
    e2["decision"] = "ALLOW"
    tampered_lines[1] = canonical_json(e2)
    log_file.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")
    tampered_res = verify_audit_log(log_file, secret)
    assert not tampered_res.ok
    assert tampered_res.error_line == 2

    deleted_lines = [lines[0], lines[2]]
    log_file.write_text("\n".join(deleted_lines) + "\n", encoding="utf-8")
    del_res = verify_audit_log(log_file, secret)
    assert not del_res.ok
    assert del_res.error_line == 2

    # U+2028 / U+0085 inside JSON strings must not split lines
    u2028_entries = [
        {"event_id": "1", "decision": "ALLOW", "tool": "bad\u2028tool\u0085name", "latency_us": 10},
    ]
    u2028_lines = _build_chain(u2028_entries, secret)
    log_file.write_text("\n".join(u2028_lines) + "\n", encoding="utf-8")
    u2028_res = verify_audit_log(log_file, secret)
    assert u2028_res.ok
    assert u2028_res.entries_checked == 1

    # Sequence gap must fail
    seq_entries = [
        {"seq": 1, "event_id": "1", "decision": "ALLOW", "tool": "query_db", "latency_us": 10},
        {"seq": 3, "event_id": "2", "decision": "ALLOW", "tool": "query_db", "latency_us": 10},
    ]
    seq_lines = _build_chain(seq_entries, secret)
    log_file.write_text("\n".join(seq_lines) + "\n", encoding="utf-8")
    seq_res = verify_audit_log(log_file, secret)
    assert not seq_res.ok
    assert seq_res.error_line == 2
