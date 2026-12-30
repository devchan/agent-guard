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
docker build -t registry.example.com/agent-guard-gateway:3.0.0 gateway/
docker push registry.example.com/agent-guard-gateway:3.0.0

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

## v3.0.0

Chart 0.3.0 needs a gateway 3.0.0 image. An older gateway ignores the settings
below without any error: nothing listens on 9090 and no audit reaches the sink.

### Metrics listener (port 9090)

Metrics are scraped on a dedicated internal port (`metrics.port`,
`metrics.bindAddr`), exposed on the Service as `metrics`. The ServiceMonitor
uses that port and still sends `METRICS_BEARER_TOKEN`.

`/metrics` on the public port 8080 is fail-closed: it must not be served
without authentication. Keep `metrics.allowUnauthenticated=false`, and do not
publish 9090 through an Ingress or proxy. A `LoadBalancer` or `NodePort`
`service.type` publishes **both** ports.

With NetworkPolicy on, only `networkPolicy.metricsIngress.from` may reach 9090.
The default is pods labelled `app.kubernetes.io/name=prometheus` in the
`monitoring` namespace; change it to match yours.

### Multi-upstream routing

`upstreamMcpRoutes` is passed to the gateway as the JSON object
`UPSTREAM_MCP_ROUTES`. It is unset when empty, leaving only
`config.upstreamMcpUrl`. The chart does not validate keys or URLs; check what
your gateway release expects as a key. The names below are placeholders:

```yaml
# routes.yaml
upstreamMcpRoutes:
  billing: http://billing-mcp:8082/mcp
  search: http://search-mcp:8082/mcp
```

Add `-f routes.yaml` to the `helm upgrade` command. The default NetworkPolicy
only reaches `app.kubernetes.io/name=mcp-server` on port 8082, so add a
`networkPolicy.egress.extra` rule for every other upstream. Tool pins and policy
must cover the tools of each upstream.

### Centralized WORM audit sink

Set `auditSink.url` (`AUDIT_SINK_URL`) to send audit records off the pod. Use
`https` with a publicly trusted certificate, and enable write-once retention on
the sink itself; the chart cannot enforce it.

| `auditSink.failClosed` (`AUDIT_SINK_FAIL_CLOSED`) | When the sink is unavailable |
|---|---|
| `false` (default) | Calls continue; the sink can miss records |
| `true` | Calls are rejected; a sink outage stops the gateway serving them |

The chart refuses `failClosed=true` without a URL. For a token, add
`AUDIT_SINK_BEARER_TOKEN` to `existingSecret` (another key name:
`auditSink.bearerTokenSecretKey`) and restart the pods. The key is optional, so
a missing or misspelt one does not stop startup: check that the sink receives
records. The default `oidc` egress rule already allows public addresses on 443.
For a private or other-port sink, add `networkPolicy.egress.extra`, for example:

```yaml
auditSink:
  url: https://audit.example.com/v1/events
  failClosed: true
networkPolicy:
  egress:
    extra:
      - to:
          - ipBlock:
              cidr: 10.20.0.10/32
        ports:
          - protocol: TCP
            port: 443
```

### Upgrading from 2.0.0

- Do not use `helm upgrade --reuse-values`: it drops the new defaults and the
  render fails. Pass your values again, or use `--reset-then-reuse-values`.
- If Prometheus was listed in `networkPolicy.ingress.from`, move it to
  `networkPolicy.metricsIngress.from`.
- The example policy no longer has `tenant-bench`.

### Upgrading: strict policy config now fails closed

**Breaking changes.** Check your policy before upgrading.

#### Policies rejected at startup

- `tools.<name>.inspector` must be exactly one of `sql_readonly`,
  `path_jailed`, `outbound_email`, `outbound_exfil` or `none`. A missing, empty,
  wrong-case or unknown value stops the gateway with an error naming the tool
  and the bad value.
- Unknown keys are rejected at every level of the policy YAML: top level,
  `defaults`, `tools.<name>`, `tenants.<name>` and
  `tenants.<name>.roles.<name>`. A typo such as `allowed_sql_table` fails at
  startup.
- Duplicate keys in any policy map are rejected: `upstreams`, `tools`,
  `tenants`, and the roles within a tenant.
- `version` must be `"1.0"`, `defaults.default_action` must be `"deny"`, and
  every tool in `roles.<name>.allowed_tools` must be declared under `tools`.
- Empty or whitespace-only entries in any allowlist are rejected.
- `0` is rejected for `max_body_bytes` in `defaults`, and for
  `rate_limit_per_minute`, `subject_rate_limit_per_minute`,
  `session_token_budget` and `subject_token_budget` in `defaults` or a
  per-tenant override.

#### New denials

These apply when the tenant-level list is missing or empty, even if the
tenant's roles list values:

- `allowed_prompts`: all `prompts/get` calls are denied and `prompts/list` is
  stripped.
- `allowed_resource_uri_prefixes`: all `resources/read` calls are denied, and
  `resources/list` and `roots/list` are stripped.
- `allowed_sql_tables`: every query that reads a real table is denied until you
  add `allowed_sql_tables` to that tenant's policy. Table-free queries such as
  `SELECT 1` are still allowed.

Before upgrading, add these lists to every tenant that needs them:

```yaml
tenants:
  tenant-a:
    allowed_prompts:
      - summarize_sales
    allowed_resource_uri_prefixes:
      - file:///data/tenant-a/public
    allowed_sql_tables:
      - sales
      - orders_a
```

#### Startup warnings

The gateway logs a warning at startup for:

- tools with `inspector: none`;
- tenants whose roles list prompts, resource URI prefixes or `sql_readonly`
  tools without the matching tenant allowlist;
- `allowed_sql_tables` entries that can never match, for example `only`,
  leading or trailing whitespace, empty segments, quotes or forbidden SQL
  characters;
- role `allowed_prompts` or `allowed_resource_uri_prefixes` entries absent from
  the tenant's own list.

#### Check a policy before upgrading

From the root of a checkout of the new version, check your candidate policy and
tools lock:

```bash
cargo run --manifest-path gateway/Cargo.toml --bin agent-guard-gateway -- --check-policy --policy "$PWD/my-policy.yaml" --tools-lock "$PWD/policies/tools.lock.json"
```

`--check-policy` validates both files with the same code the gateway runs at
startup. It does not connect to Redis, JWKS or an upstream, writes no audit log
and needs no secrets. It prints any startup warnings.

- **Valid:** exits `0`. Review any warnings.
- **Invalid:** exits non-zero. Fix the reported error and run again.

With the chart, pass the updated policy with
`--set-file policy.defaultYaml=./my-policy.yaml`; the pods roll to load it.
Check the startup logs after upgrading.

## Upstream Database Least-Privilege Hardening

Gateway SQL AST inspection is **defense-in-depth**. It must never be the sole
protection for tenant data: the gateway does not parse SQL the way your database
does, and `allowed_sql_tables` is not a database permission.

Every database account used by an upstream MCP server **MUST** be:

- read-only: `NOSUPERUSER`, with no write or DDL privileges;
- restricted to only the tenant's own tables;
- subject to row-level security (RLS) on any table shared between tenants.

The chart cannot enforce this. Set it up in the database, one account per
tenant. A PostgreSQL starting point follows; the database, schema, table and
role names are placeholders, so adapt and test it against your own database:

```sql
CREATE ROLE mcp_tenant_a LOGIN
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- PUBLIC can create temporary tables by default, and before PostgreSQL 15
-- can also create objects in schema public. This affects every role.
REVOKE TEMPORARY ON DATABASE appdb FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

GRANT CONNECT ON DATABASE appdb TO mcp_tenant_a;
GRANT USAGE ON SCHEMA public TO mcp_tenant_a;
GRANT SELECT ON sales, orders_a, reports_a TO mcp_tenant_a;

-- Shared tables only: bind the policy to the role, not to a session setting
-- that a query could change.
ALTER TABLE shared_orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY mcp_tenant_a_read ON shared_orders
  FOR SELECT TO mcp_tenant_a USING (tenant_id = 'tenant-a');
GRANT SELECT ON shared_orders TO mcp_tenant_a;
```

Enabling RLS denies rows to every non-owner role that has no matching policy, so
add policies for the other users of a shared table first.

Also check that the account:

- does not own any table and is not a member of another role that widens its
  access (table owners bypass RLS);
- cannot run `SECURITY DEFINER` functions that read or write other data;
- cannot read other tenants' data through views, which by default run with the
  view owner's privileges.

### Attribute notation

PostgreSQL can call a function as if it were a column. On a real allowed table
alias (e.g., `SELECT s.row_to_json FROM sales s`) this only passes that table's
own row, but built-in or user-defined functions that take a row type can still
be called this way. Least-privilege roles and `REVOKE EXECUTE` on sensitive
functions therefore remain essential. `PUBLIC` can execute new functions by
default, so revoke from `PUBLIC`, not only from the tenant role, then grant back
to the roles that need it:

```sql
-- Placeholder function name and argument type.
REVOKE EXECUTE ON FUNCTION sensitive_fn(sales) FROM PUBLIC;
```

## Roll back

`helm -n agent-guard rollback agent-guard <revision>` restores the previous
image, settings and policy. It does not restore Secret contents or audit logs
from replaced pods.

## Known limitations

These come from the gateway itself and cannot be fixed by the chart.

| Limitation | Effect | Mitigation |
|---|---|---|
| SQL inspection is defense-in-depth, not a database permission boundary | A query the inspector misjudges runs with all the upstream account's privileges | Use a read-only, per-tenant account plus RLS on shared tables ([hardening](#upstream-database-least-privilege-hardening)); never rely on the gateway alone |
| Audit log is a local file, here in an `emptyDir` | Lost on rollout, eviction, drain or scale down | Set `auditSink.url`, or ship it with a sidecar (`extraContainers`), before relying on it |
| One hash chain per pod | No single global chain | Verify each pod's file separately |
| No log rotation | `auditData.sizeLimit` eventually evicts the pod | Monitor size |
| Startup verifies the last audit line | A half-written line crash-loops the pod | Save the file, then delete the pod |
| Built without Redis TLS | `rediss://` does not work | Keep Redis on a private network with a password, or use a TLS tunnel sidecar |
| Only public CA roots are trusted | Private-CA IdP, upstream or OTLP endpoints fail over https | Use publicly trusted certificates |
| `/health` is static | Pods stay Ready when the IdP or upstream is down | Monitor `/metrics` and real request errors |
| Redis must be reachable at startup | Pods crash-loop until it is | Deploy Redis first |
| Metrics require bearer auth | Unauthenticated scrapes receive 401 | Keep `serviceMonitor.bearerAuth=true` (default) and do not expose metrics publicly |
