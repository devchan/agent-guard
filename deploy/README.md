# agent-guard deployment kit

| Path | Contents |
|---|---|
| `helm/agent-guard/` | Helm v3 chart |
| `oidc/` | Identity provider setup and claim requirements |
| `tls/` | nginx TLS 1.3 + mTLS termination |

## Install

You need a Redis, an upstream MCP server, an identity provider, and an image
built from `gateway/Dockerfile`.

```bash
docker build -t registry.example.com/agent-guard-gateway:2.0.0 gateway/
docker push registry.example.com/agent-guard-gateway:2.0.0

kubectl create namespace agent-guard

# Keep secrets out of shell history: write them to a 0600 file, then delete it.
umask 077
cat > agent-guard.secrets <<EOF
AUDIT_HMAC_SECRET=$(openssl rand -hex 32)
HITL_HMAC_SECRET=$(openssl rand -hex 32)
METRICS_BEARER_TOKEN=$(openssl rand -hex 32)
REDIS_URL=redis://:REPLACE_PASSWORD@redis:6379
EOF
# Edit REDIS_URL, store the HMAC secrets in your secret manager, then:
kubectl -n agent-guard create secret generic agent-guard-secrets \
  --from-env-file=agent-guard.secrets
rm agent-guard.secrets

helm upgrade --install agent-guard deploy/helm/agent-guard -n agent-guard \
  --set image.repository=registry.example.com/agent-guard-gateway \
  --set existingSecret=agent-guard-secrets \
  --set config.upstreamMcpUrl=http://mcp-server:8082/mcp \
  --set config.oidc.jwksUrl=https://idp.example.com/jwks \
  --set config.oidc.issuer=https://idp.example.com/ \
  --set config.oidc.audience=agent-guard-mcp \
  --set-file policy.defaultYaml=./my-policy.yaml \
  --set-file policy.toolsLockJson=./my-tools.lock.json
```

NetworkPolicy is **on** by default. It expects Redis pods labelled
`app.kubernetes.io/name=redis` (port 6379) and upstream pods labelled
`app.kubernetes.io/name=mcp-server` (port 8082) in the release namespace, and an
IdP on a public address (port 443). Adjust `networkPolicy.egress` to match your
cluster, or the gateway cannot reach them.

Keep the `AUDIT_HMAC_SECRET` for as long as you keep audit logs; without it they
cannot be verified.

## Roll back

`helm -n agent-guard rollback agent-guard <revision>` restores the previous
image, settings and policy. It does not restore Secret contents or audit logs
from replaced pods.

## Known limitations

These come from the gateway itself and cannot be fixed by the chart.

| Limitation | Effect | Mitigation |
|---|---|---|
| Audit log is a local file, here in an `emptyDir` | Lost on rollout, eviction, drain or scale down | Ship it with a sidecar (`extraContainers`) before relying on it |
| One hash chain per pod | No single global chain | Verify each pod's file separately |
| No log rotation | `auditData.sizeLimit` eventually evicts the pod | Monitor size |
| Startup verifies the last audit line | A half-written line crash-loops the pod | Save the file, then delete the pod |
| Built without Redis TLS | `rediss://` does not work | Keep Redis on a private network with a password, or use a TLS tunnel sidecar |
| Only public CA roots are trusted | Private-CA IdP, upstream or OTLP endpoints fail over https | Use publicly trusted certificates |
| `/health` is static | Pods stay Ready when the IdP or upstream is down | Monitor `/metrics` and real request errors |
| Redis must be reachable at startup | Pods crash-loop until it is | Deploy Redis first |
| `/metrics` requires bearer auth when `METRICS_BEARER_TOKEN` is set | Unauthenticated scrapes receive 401 | Enable `serviceMonitor.bearerAuth=true` (default) and do not expose `/metrics` publicly |
