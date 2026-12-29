# TLS 1.3 + mTLS in front of agent-guard

The gateway speaks plain HTTP. `nginx-mtls.conf` terminates TLS 1.3, requires a
client certificate, and proxies `/mcp`, `/v1/approvals/*` and `/health`.

Clients need **both** a certificate and a valid JWT. The two are not linked: any
accepted certificate can carry any valid token.

## Do not leave a way around the proxy

- Same host or sidecar outside Kubernetes: set `BIND_ADDR=127.0.0.1:8080`.
- Kubernetes: run nginx as its own Deployment, point the `upstream` at the
  gateway Service (for example
  `agent-guard.agent-guard.svc.cluster.local:8080`), and set
  `networkPolicy.ingress.from` in the chart to the nginx pods only. The CNI must
  enforce NetworkPolicy. Do not bind the gateway to loopback in Kubernetes; the
  health probes would fail.

## Metrics, routing and audit sink (v3.0.0)

- **Metrics** have their own listener on port 9090 (`METRICS_BIND_ADDR`). Do not
  proxy it: Prometheus scrapes it directly on the private network. Outside
  Kubernetes, bind it to a private interface or `127.0.0.1:9090`. Public
  `/metrics` is fail-closed, and this nginx config also returns 404 for it.
- **Multi-upstream routing** (`UPSTREAM_MCP_ROUTES`) happens in the gateway.
  Keep nginx pointed at the gateway, never at an upstream MCP server.
- **WORM audit sink** (`AUDIT_SINK_URL`, `AUDIT_SINK_FAIL_CLOSED`) is an
  outbound connection from the gateway, not through this proxy. The client
  certificate requirement here does not apply to it.

See [the deployment README](../README.md#v300) for chart settings.

## Test certificates

For testing only. In production use your PKI, and keep the CA key off this host.

```bash
mkdir -p certs && cd certs
EC="-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"

# CA used here for both server and client certificates
openssl req -x509 $EC -keyout ca.key -out ca.crt -days 30 -subj "/CN=agent-guard test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"

# Server
openssl req $EC -keyout server.key -out server.csr -subj "/CN=agent-guard.example.com"
printf 'subjectAltName=DNS:agent-guard.example.com\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 30 -extfile server.ext

# Client
openssl req $EC -keyout client.key -out client.csr -subj "/CN=agent-1"
printf 'extendedKeyUsage=clientAuth\n' > client.ext
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out client.crt -days 30 -extfile client.ext

cp ca.crt client-ca.crt
```

Copy `server.crt`, `server.key` and `client-ca.crt` to `/etc/nginx/tls/`
(`server.key` mode 0600), install the config, then:

```bash
nginx -t && nginx -s reload
```

## Verify

Run from `certs/`. `HOST` is where nginx listens.

```bash
HOST=127.0.0.1
R="--resolve agent-guard.example.com:443:$HOST --cacert ca.crt"
U=https://agent-guard.example.com

# 200
curl -sS $R --cert client.crt --key client.key $U/health

# 400 "No required SSL certificate was sent"
curl -sS $R $U/health

# Handshake failure: TLS 1.2 is refused
curl -sS $R --tls-max 1.2 --cert client.crt --key client.key $U/health

# 404: metrics are not exposed
curl -sS -o /dev/null -w '%{http_code}\n' $R --cert client.crt --key client.key $U/metrics

# MCP call through the proxy
curl -sSN $R --cert client.crt --key client.key $U/mcp \
  -H "Authorization: Bearer $TOKEN" -H 'Accept: text/event-stream' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Operations

- Alert before certificates expire, and reload nginx after replacing any of them.
- To revoke a client, publish a CRL, enable `ssl_crl` and reload.
- If another proxy or load balancer sits in front, it must pass TCP through;
  otherwise the client certificate never reaches nginx.
