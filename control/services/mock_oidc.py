"""Mock OIDC Provider for local zero-trust testing and demos.

Generates an ephemeral 2048-bit RSA keypair at startup, serves JWKS at
/.well-known/jwks.json, and mints RS256 JWTs via POST /token.
"""

from __future__ import annotations

import base64
import os
import time
import uuid
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from pydantic import BaseModel, Field

DEFAULT_ISSUER = os.getenv("OIDC_ISSUER", "http://mock-oidc:8081")
DEFAULT_AUDIENCE = os.getenv("OIDC_AUDIENCE", "agent-guard-mcp")

_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_public_numbers = _private_key.public_key().public_numbers()
_kid = f"mock-oidc-{uuid.uuid4().hex[:12]}"


def _b64url_uint(value: int) -> str:
    length = max(1, (value.bit_length() + 7) // 8)
    raw = value.to_bytes(length, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class TokenRequest(BaseModel):
    sub: str = Field(default="alice@acme-a.com")
    tenant_id: str = Field(default="tenant-a")
    roles: list[str] = Field(default_factory=lambda: ["analyst"])
    scopes: list[str] = Field(default_factory=lambda: ["mcp:tools"])
    exp_seconds: int = Field(default=3600)
    aud: str | None = None
    iss: str | None = None


app = FastAPI(title="mock-oidc", version="0.1.0")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "mock-oidc", "kid": _kid}


@app.get("/.well-known/openid-configuration")
def openid_config() -> dict[str, Any]:
    return {
        "issuer": DEFAULT_ISSUER,
        "jwks_uri": f"{DEFAULT_ISSUER}/.well-known/jwks.json",
        "token_endpoint": f"{DEFAULT_ISSUER}/token",
        "id_token_signing_alg_values_supported": ["RS256"],
    }


@app.get("/.well-known/jwks.json")
def jwks() -> dict[str, Any]:
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": _kid,
                "n": _b64url_uint(_public_numbers.n),
                "e": _b64url_uint(_public_numbers.e),
            }
        ]
    }


@app.post("/token")
def mint_token(req: TokenRequest) -> dict[str, Any]:
    now = int(time.time())
    payload = {
        "sub": req.sub,
        "tenant_id": req.tenant_id,
        "roles": req.roles,
        "scopes": req.scopes,
        "iss": req.iss or DEFAULT_ISSUER,
        "aud": req.aud or DEFAULT_AUDIENCE,
        "iat": now,
        "exp": now + req.exp_seconds,
        "jti": uuid.uuid4().hex,
    }
    token = jwt.encode(payload, _private_key, algorithm="RS256", headers={"kid": _kid})
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": req.exp_seconds,
    }
