.PHONY: up down logs test-rust test-python test redteam demo bench verify-log compliance clean

AUDIT_SECRET ?= dev-super-secret-audit-hmac-key-change-in-prod

up:
	mkdir -p audit-data && chmod 777 audit-data
	docker compose up -d --build --wait

down:
	docker compose down -v

logs:
	docker compose logs -f

test-rust:
	cd gateway && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test

test-python:
	cd control && uv run ruff check . && uv run pytest

test: test-rust test-python

redteam:
	cd control && uv run agent-guard redteam

demo:
	cd control && AUDIT_HMAC_SECRET=$(AUDIT_SECRET) uv run agent-guard demo --audit-log ../audit-data/audit.jsonl

bench:
	cd control && uv run agent-guard bench

verify-log:
	cd control && AUDIT_HMAC_SECRET=$(AUDIT_SECRET) uv run agent-guard verify-log ../audit-data/audit.jsonl

compliance:
	cd control && AUDIT_HMAC_SECRET=$(AUDIT_SECRET) uv run agent-guard compliance-report --output ../reports/compliance.md --policy ../policies/default.yaml --tools-lock ../policies/tools.lock.json --audit-log ../audit-data/audit.jsonl

clean:
	rm -rf gateway/target control/.venv audit-data/*.jsonl
