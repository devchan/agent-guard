.PHONY: up down logs test-rust test-python test test-sql-diff redteam demo bench bench-fast verify-log compliance clean

AUDIT_SECRET ?= dev-super-secret-audit-hmac-key-change-in-prod

up:
	mkdir -p audit-data && chmod 777 audit-data
	docker compose up -d --build --wait

down:
	docker compose --profile bench --profile bench-fast down -v

logs:
	docker compose logs -f

test-rust:
	cd gateway && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test

test-python:
	cd control && uv run ruff check . && uv run pytest

test: test-rust test-python

test-sql-diff:
	./scripts/sql_diff_test.sh

redteam:
	cd control && uv run agent-guard redteam

demo:
	cd control && AUDIT_HMAC_SECRET=$(AUDIT_SECRET) uv run agent-guard demo --audit-log ../audit-data/audit.jsonl

bench:
	mkdir -p audit-data && chmod 777 audit-data
	docker compose --profile bench up -d --build --wait gateway-bench
	cd control && uv run agent-guard bench --gateway-url http://127.0.0.1:8085/mcp --direct-mcp-url http://127.0.0.1:8082/mcp --container-name agent-guard-gateway-bench --requests 500 --concurrency 50

bench-fast:
	mkdir -p audit-data && chmod 777 audit-data
	docker compose --profile bench-fast up -d --build --wait fast-mock-mcp gateway-fast
	cd control && uv run agent-guard bench --gateway-url http://127.0.0.1:8084/mcp --direct-mcp-url http://127.0.0.1:8083/mcp --container-name agent-guard-gateway-fast --requests 1000 --concurrency 50

verify-log:
	cd control && AUDIT_HMAC_SECRET=$(AUDIT_SECRET) uv run agent-guard verify-log ../audit-data/audit.jsonl

compliance:
	cd control && AUDIT_HMAC_SECRET=$(AUDIT_SECRET) uv run agent-guard compliance-report --output ../reports/compliance.md --policy ../policies/default.yaml --tools-lock ../policies/tools.lock.json --audit-log ../audit-data/audit.jsonl

clean:
	rm -rf gateway/target control/.venv audit-data/*.jsonl
