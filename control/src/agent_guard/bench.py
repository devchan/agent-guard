"""Async concurrency & latency benchmarker for agent-guard gateway."""

from __future__ import annotations

import asyncio
import statistics
import subprocess
import time
from dataclasses import dataclass

import httpx
from rich.console import Console
from rich.table import Table


@dataclass
class BenchResult:
    total_requests: int
    concurrency: int
    gateway_rps: float
    gateway_p50_ms: float
    gateway_p95_ms: float
    gateway_p99_ms: float
    direct_rps: float
    direct_p50_ms: float
    direct_p95_ms: float
    direct_p99_ms: float
    overhead_p50_ms: float
    gateway_rss_mb: str


def _quantile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round(q * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def _get_gateway_rss_mb(container_name: str = "agent-guard-gateway") -> str:
    try:
        out = subprocess.check_output(
            ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", container_name],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        ).strip()
        if out:
            return out.split("/")[0].strip()
    except Exception:
        pass
    return "N/A (local)"


async def _run_load(
    url: str,
    headers: dict[str, str],
    total_requests: int,
    concurrency: int,
) -> tuple[list[float], float]:
    sem = asyncio.Semaphore(concurrency)
    latencies_ms: list[float] = []
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "query_db", "arguments": {"sql": "SELECT id FROM sales WHERE id = 1"}},
    }

    limits = httpx.Limits(max_connections=concurrency + 10, max_keepalive_connections=concurrency)
    async with httpx.AsyncClient(limits=limits, timeout=10.0) as client:
        async def one_call() -> None:
            async with sem:
                t0 = time.perf_counter()
                resp = await client.post(url, headers=headers, json=payload)
                resp.raise_for_status()
                data = resp.json()
                if "result" not in data:
                    raise RuntimeError(f"JSON-RPC error response: {data}")
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        t_start = time.perf_counter()
        await asyncio.gather(*(one_call() for _ in range(total_requests)))
        elapsed = time.perf_counter() - t_start

    return sorted(latencies_ms), total_requests / max(elapsed, 1e-6)


async def run_benchmark(
    gateway_url: str,
    oidc_url: str,
    direct_mcp_url: str,
    total_requests: int = 500,
    concurrency: int = 50,
    container_name: str = "agent-guard-gateway",
) -> BenchResult:
    async with httpx.AsyncClient(timeout=10.0) as client:
        tok_resp = await client.post(
            f"{oidc_url}/token",
            json={
                "sub": "bench@bench.local",
                "tenant_id": "tenant-bench",
                "roles": ["analyst"],
                "scopes": ["mcp:tools"],
                "exp_seconds": 3600,
            },
        )
        tok_resp.raise_for_status()
        token = tok_resp.json()["access_token"]

    gw_headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    await _run_load(gateway_url, gw_headers, 20, 10)
    await _run_load(direct_mcp_url, {"Content-Type": "application/json"}, 20, 10)

    gw_lats, gw_rps = await _run_load(gateway_url, gw_headers, total_requests, concurrency)
    direct_lats, direct_rps = await _run_load(
        direct_mcp_url, {"Content-Type": "application/json"}, total_requests, concurrency
    )

    gw_p50 = statistics.median(gw_lats)
    gw_p95 = _quantile(gw_lats, 0.95)
    gw_p99 = _quantile(gw_lats, 0.99)
    direct_p50 = statistics.median(direct_lats)
    direct_p95 = _quantile(direct_lats, 0.95)
    direct_p99 = _quantile(direct_lats, 0.99)
    overhead_p50 = max(0.0, gw_p50 - direct_p50)
    rss = _get_gateway_rss_mb(container_name)

    res = BenchResult(
        total_requests=total_requests,
        concurrency=concurrency,
        gateway_rps=gw_rps,
        gateway_p50_ms=gw_p50,
        gateway_p95_ms=gw_p95,
        gateway_p99_ms=gw_p99,
        direct_rps=direct_rps,
        direct_p50_ms=direct_p50,
        direct_p95_ms=direct_p95,
        direct_p99_ms=direct_p99,
        overhead_p50_ms=overhead_p50,
        gateway_rss_mb=rss,
    )

    console = Console()
    title = f"agent-guard Benchmark ({total_requests} reqs @ {concurrency} concurrency)"
    table = Table(title=title)
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("Gateway Throughput", f"{res.gateway_rps:.1f} req/s")
    table.add_row("Gateway p50 Latency", f"{res.gateway_p50_ms:.2f} ms")
    table.add_row("Gateway p95 Latency", f"{res.gateway_p95_ms:.2f} ms")
    table.add_row("Gateway p99 Latency", f"{res.gateway_p99_ms:.2f} ms")
    table.add_row("Direct Upstream Throughput", f"{res.direct_rps:.1f} req/s")
    table.add_row("Direct Upstream p50", f"{res.direct_p50_ms:.2f} ms")
    table.add_row(
        "Direct Upstream p95 / p99", f"{res.direct_p95_ms:.2f} / {res.direct_p99_ms:.2f} ms"
    )
    table.add_row("Net Proxy Overhead (p50)", f"{res.overhead_p50_ms:.2f} ms")
    table.add_row("Gateway RSS Memory", res.gateway_rss_mb)
    console.print(table)
    return res
