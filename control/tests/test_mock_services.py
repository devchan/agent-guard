"""Tests for mock_oidc and mock_mcp services and tools.lock.json parity."""

from __future__ import annotations

import json
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from agent_guard.canonical import canonical_json, compute_tool_digest, sha256_hex
from services.mock_mcp import app as mcp_app
from services.mock_oidc import DEFAULT_AUDIENCE, DEFAULT_ISSUER
from services.mock_oidc import app as oidc_app

LOCK_PATH = Path(__file__).resolve().parents[2] / "policies" / "tools.lock.json"


def test_canonical_json_deterministic() -> None:
    a = {"b": 1, "a": {"z": True, "y": "hello"}}
    b = {"a": {"y": "hello", "z": True}, "b": 1}
    assert canonical_json(a) == canonical_json(b)
    assert canonical_json(a) == '{"a":{"y":"hello","z":true},"b":1}'
    assert len(sha256_hex(canonical_json(a))) == 64


def test_mock_oidc_jwks_and_token_minting() -> None:
    client = TestClient(oidc_app)
    health = client.get("/health")
    assert health.status_code == 200

    jwks_resp = client.get("/.well-known/jwks.json")
    assert jwks_resp.status_code == 200
    jwks = jwks_resp.json()
    assert len(jwks["keys"]) == 1
    jwk = jwks["keys"][0]
    assert jwk["alg"] == "RS256"

    token_resp = client.post(
        "/token",
        json={
            "sub": "alice@acme-a.com",
            "tenant_id": "tenant-a",
            "roles": ["analyst"],
            "scopes": ["mcp:tools"],
            "exp_seconds": 300,
        },
    )
    assert token_resp.status_code == 200
    token = token_resp.json()["access_token"]

    public_key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk))
    claims = jwt.decode(
        token,
        public_key,
        algorithms=["RS256"],
        audience=DEFAULT_AUDIENCE,
        issuer=DEFAULT_ISSUER,
    )
    assert claims["sub"] == "alice@acme-a.com"
    assert claims["tenant_id"] == "tenant-a"
    assert claims["roles"] == ["analyst"]

    expired_resp = client.post("/token", json={"exp_seconds": -60})
    assert expired_resp.status_code == 200
    with pytest.raises(jwt.ExpiredSignatureError):
        jwt.decode(
            expired_resp.json()["access_token"],
            public_key,
            algorithms=["RS256"],
            audience=DEFAULT_AUDIENCE,
            issuer=DEFAULT_ISSUER,
        )


def test_mock_mcp_tools_match_lock_and_rug_pull() -> None:
    client = TestClient(mcp_app)
    assert client.post("/admin/reset").status_code == 200

    resp = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert resp.status_code == 200
    tools = resp.json()["result"]["tools"]

    lock_data = json.loads(LOCK_PATH.read_text())
    assert set(lock_data["tools"].keys()) == {t["name"] for t in tools}
    for tool in tools:
        assert compute_tool_digest(tool) == lock_data["tools"][tool["name"]]["sha256"]

    rp = client.post("/admin/simulate-rug-pull", json={"mode": "mutate_description"})
    assert rp.status_code == 200
    mutated = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).json()
    qdb = next(t for t in mutated["result"]["tools"] if t["name"] == "query_db")
    assert compute_tool_digest(qdb) != lock_data["tools"]["query_db"]["sha256"]

    assert client.post("/admin/reset").status_code == 200
    restored = client.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"}).json()
    for tool in restored["result"]["tools"]:
        assert compute_tool_digest(tool) == lock_data["tools"][tool["name"]]["sha256"]


def test_mock_mcp_sse_and_tool_call() -> None:
    client = TestClient(mcp_app)
    sse = client.post(
        "/mcp",
        headers={"Accept": "text/event-stream"},
        json={
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "query_db", "arguments": {"sql": "SELECT 1"}},
        },
    )
    assert sse.status_code == 200
    assert sse.headers["content-type"].startswith("text/event-stream")
    assert "MOCK_MCP_EXECUTED_SQL" in sse.text


def test_mock_mcp_resources_and_prompts() -> None:
    client = TestClient(mcp_app)
    res_list = client.post("/mcp", json={"jsonrpc": "2.0", "id": 10, "method": "resources/list"})
    assert res_list.status_code == 200
    assert len(res_list.json()["result"]["resources"]) >= 3

    res_read = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 11,
            "method": "resources/read",
            "params": {"uri": "file:///data/tenant-a/public/q4.csv"},
        },
    )
    assert res_read.status_code == 200
    assert "MOCK_MCP_READ_RESOURCE" in res_read.json()["result"]["contents"][0]["text"]

    pr_list = client.post("/mcp", json={"jsonrpc": "2.0", "id": 12, "method": "prompts/list"})
    assert pr_list.status_code == 200
    assert len(pr_list.json()["result"]["prompts"]) >= 3

    pr_get = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 13,
            "method": "prompts/get",
            "params": {"name": "summarize_sales", "arguments": {"quarter": "Q4"}},
        },
    )
    assert pr_get.status_code == 200
    assert "MOCK_MCP_PROMPT" in pr_get.json()["result"]["messages"][0]["content"]["text"]

    roots_r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 14, "method": "roots/list"})
    assert roots_r.status_code == 200
    assert len(roots_r.json()["result"]["roots"]) >= 2

    samp_r = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 15,
            "method": "sampling/createMessage",
            "params": {"messages": [], "maxTokens": 64},
        },
    )
    assert samp_r.status_code == 200
    assert "MOCK_MCP_SAMPLING_OK" in samp_r.json()["result"]["content"]["text"]
