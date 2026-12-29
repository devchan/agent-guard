# Connecting a real identity provider

The `*.env.example` files hold the gateway's three OIDC variables. In the Helm
chart they are `config.oidc.jwksUrl`, `config.oidc.issuer` and
`config.oidc.audience`.

## What the gateway accepts

Taken from `gateway/src/auth.rs`. Anything else is rejected with 401.

| Token part | Requirement |
|---|---|
| Header `alg` | `RS256` only |
| Header `kid` | Required, and present in the JWKS |
| `iss` | Exact string match with `OIDC_ISSUER`, including any trailing slash |
| `aud` | Must include `OIDC_AUDIENCE` |
| `exp` | Required. **No clock leeway**, so keep nodes NTP-synced |
| `nbf` | Enforced when present |
| `sub` | Non-empty string |
| `tenant_id` | Non-empty string, this exact top-level name |
| `roles` | Array of strings. Optional to authenticate, but without a matching role every tool call is denied |
| `scopes` | **Array** of strings containing `mcp:tools`, this exact name |

The usual `scope` (space-separated string) and `scp` claims are **ignored**. Every
provider needs a custom claim called `scopes`. A `roles` or `scopes` claim sent
as a plain string fails the whole token.

```json
{
  "iss": "https://idp.example.com/",
  "aud": "agent-guard-mcp",
  "sub": "user-123",
  "exp": 1767225600,
  "tenant_id": "tenant-a",
  "roles": ["analyst"],
  "scopes": ["mcp:tools"]
}
```

`tenant_id` must be a tenant key in the policy file, and each role must be a role
key under that tenant.

## Provider status

| Provider | Direct token compatibility | Notes |
|---|---|---|
| Keycloak | Direct | Protocol mappers emit `tenant_id`, `roles` and `scopes` array directly |
| Okta | Direct (Custom Authorization Server) | Org Auth Server cannot emit custom access-token claims; use a Custom Auth Server |
| Auth0 | Direct (Actions v2 custom claims) | Emit un-namespaced `tenant_id`, `roles` and `scopes` in Post-Login / M2M Actions |
| Microsoft Entra ID | Via OIDC broker (e.g. Keycloak) | Entra emits `roles` directly, but reserves `tenant_id` and emits space-delimited `scp`; see `entra-id.env.example` |

Decode a real access token and compare it with the table above before rollout,
whatever the status says.

## Rules that protect tenant isolation

- `tenant_id` and `roles` must come from data **only an administrator can edit**.
  If users can edit the source attribute, they can move themselves into another
  tenant.
- Give `approver` to people only, never to service or agent identities. Four-eyes
  only checks that the approver's `sub` differs from the requester's, so a second
  machine identity would satisfy it.
- Keep access token lifetimes short (for example 5 to 15 minutes). The gateway
  has no revocation check.

## Check a token

```bash
# Prints the claims of $TOKEN. Do this locally; do not paste tokens into websites.
printf '%s' "$TOKEN" | python3 -c 'import sys,base64,json
p = sys.stdin.read().split(".")[1]
print(json.dumps(json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))), indent=2))'

curl -isS https://agent-guard.example.com/mcp \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

(Add the client certificate flags from `deploy/tls/` if mTLS is in front.)

## Network and TLS notes

- The gateway trusts only the public Mozilla root certificates compiled into the
  binary. An IdP with a private or self-signed CA will fail, and mounting a CA
  bundle does not help.
- JWKS is cached for 300s (`JWKS_CACHE_TTL_SECS`). An unknown `kid` triggers a
  refresh, at most once per 10s (`JWKS_REFRESH_COOLDOWN_SECS`).
- Check the NetworkPolicy `oidc` egress rule allows your IdP.
