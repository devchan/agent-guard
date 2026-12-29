#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PG_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
CNAME="ag-pg-diff-$$"

cleanup() {
  docker rm -f "$CNAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker run -d --name "$CNAME" \
  -e POSTGRES_HOST_AUTH_METHOD=trust \
  -p "127.0.0.1:${PG_PORT}:5432" \
  postgres:16-alpine >/dev/null

for _ in $(seq 1 40); do
  if docker exec "$CNAME" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1 \
    && docker exec "$CNAME" psql -h 127.0.0.1 -U postgres -tAc "SELECT 1" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

docker exec -i "$CNAME" psql -U postgres -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
CREATE TABLE sales (
  id integer PRIMARY KEY,
  name text NOT NULL,
  amount integer NOT NULL,
  created_at timestamp NOT NULL DEFAULT now()
);
INSERT INTO sales (id, name, amount) VALUES (1, 'alpha', 100), (2, 'beta', 250);

CREATE TABLE orders_a (
  id integer PRIMARY KEY,
  name text NOT NULL,
  amount integer NOT NULL,
  created_at timestamp NOT NULL DEFAULT now()
);
INSERT INTO orders_a (id, name, amount) VALUES (1, 'order-a-1', 500);

CREATE TABLE orders_b (
  id integer PRIMARY KEY,
  name text NOT NULL,
  amount integer NOT NULL,
  secret text NOT NULL,
  created_at timestamp NOT NULL DEFAULT now()
);
INSERT INTO orders_b (id, name, amount, secret) VALUES (99, 'secret', 999, 'TENANT_B_SECRET_ROW');

CREATE ROLE tenant_a_ro LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO tenant_a_ro;
GRANT SELECT ON TABLE sales, orders_a TO tenant_a_ro;
REVOKE EXECUTE ON FUNCTION pg_read_file(text) FROM PUBLIC;
SQL

cargo run --release --manifest-path "${ROOT_DIR}/gateway/Cargo.toml" --example sql_diff_fuzz -- \
  --pg-addr "127.0.0.1:${PG_PORT}" \
  --target-allowed 25000
