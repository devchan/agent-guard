"""Canonical JSON & SHA-256 helpers matching the Rust gateway byte-for-byte."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json(obj: Any) -> str:
    """Serialize any JSON-compatible object deterministically."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: str | bytes) -> str:
    """Compute lowercase SHA-256 hex digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def compute_tool_digest(tool: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest over {description, inputSchema, name}."""
    pin_payload = {
        "name": tool["name"],
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
    }
    return sha256_hex(canonical_json(pin_payload))
