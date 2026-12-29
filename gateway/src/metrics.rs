use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const HISTOGRAM_BUCKETS: &[f64] = &[
    0.0005, 0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0,
];

#[derive(Default)]
struct MetricsInner {
    requests: Mutex<BTreeMap<(String, String), u64>>,
    policy_denials: Mutex<BTreeMap<(String, String), u64>>,
    hitl_decisions: Mutex<BTreeMap<String, u64>>,
    schema_pin_violations: AtomicU64,
    bucket_counts: [AtomicU64; 11],
    duration_count: AtomicU64,
    duration_sum_micros: AtomicU64,
}

#[derive(Clone, Default)]
pub struct MetricsRegistry {
    inner: Arc<MetricsInner>,
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_request(&self, method: &str, decision: &str, elapsed_secs: f64) {
        let m = normalize_method(method);
        let d = normalize_decision(decision);
        if let Ok(mut guard) = self.inner.requests.lock() {
            *guard.entry((m.to_string(), d.to_string())).or_insert(0) += 1;
        }

        let micros = (elapsed_secs.max(0.0) * 1_000_000.0).round() as u64;
        self.inner.duration_count.fetch_add(1, Ordering::Relaxed);
        self.inner
            .duration_sum_micros
            .fetch_add(micros, Ordering::Relaxed);

        for (idx, bound) in HISTOGRAM_BUCKETS.iter().enumerate() {
            if elapsed_secs <= *bound {
                self.inner.bucket_counts[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_policy_denial(&self, rule: &str, owasp: &str) {
        if let Ok(mut guard) = self.inner.policy_denials.lock() {
            *guard
                .entry((sanitize_label(rule), sanitize_label(owasp)))
                .or_insert(0) += 1;
        }
    }

    pub fn record_schema_pin_violation(&self, count: u64) {
        if count > 0 {
            self.inner
                .schema_pin_violations
                .fetch_add(count, Ordering::Relaxed);
        }
    }

    pub fn record_hitl(&self, outcome: &str) {
        let o = match outcome {
            "pending" | "approved" | "denied" | "rejected" => outcome,
            _ => "other",
        };
        if let Ok(mut guard) = self.inner.hitl_decisions.lock() {
            *guard.entry(o.to_string()).or_insert(0) += 1;
        }
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);

        out.push_str("# HELP agent_guard_requests_total Total MCP requests processed by method and decision.\n");
        out.push_str("# TYPE agent_guard_requests_total counter\n");
        if let Ok(guard) = self.inner.requests.lock() {
            for ((method, decision), count) in guard.iter() {
                let _ = writeln!(
                    out,
                    "agent_guard_requests_total{{method=\"{method}\",decision=\"{decision}\"}} {count}"
                );
            }
        }

        out.push_str("# HELP agent_guard_policy_denials_total Total policy/guard denials by rule and OWASP category.\n");
        out.push_str("# TYPE agent_guard_policy_denials_total counter\n");
        if let Ok(guard) = self.inner.policy_denials.lock() {
            for ((rule, owasp), count) in guard.iter() {
                let _ = writeln!(
                    out,
                    "agent_guard_policy_denials_total{{rule=\"{rule}\",owasp=\"{owasp}\"}} {count}"
                );
            }
        }

        let sp_count = self.inner.schema_pin_violations.load(Ordering::Relaxed);
        out.push_str("# HELP agent_guard_schema_pin_violations_total Total upstream tool schema pin violations detected.\n");
        out.push_str("# TYPE agent_guard_schema_pin_violations_total counter\n");
        let _ = writeln!(out, "agent_guard_schema_pin_violations_total {sp_count}");

        out.push_str(
            "# HELP agent_guard_hitl_decisions_total Total HITL approval gate outcomes.\n",
        );
        out.push_str("# TYPE agent_guard_hitl_decisions_total counter\n");
        if let Ok(guard) = self.inner.hitl_decisions.lock() {
            for (outcome, count) in guard.iter() {
                let _ = writeln!(
                    out,
                    "agent_guard_hitl_decisions_total{{outcome=\"{outcome}\"}} {count}"
                );
            }
        }

        out.push_str("# HELP agent_guard_request_duration_seconds End-to-end gateway request latency in seconds.\n");
        out.push_str("# TYPE agent_guard_request_duration_seconds histogram\n");
        for (idx, bound) in HISTOGRAM_BUCKETS.iter().enumerate() {
            let c = self.inner.bucket_counts[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "agent_guard_request_duration_seconds_bucket{{le=\"{bound}\"}} {c}"
            );
        }
        let total_count = self.inner.duration_count.load(Ordering::Relaxed);
        let total_sum = self.inner.duration_sum_micros.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        let _ = writeln!(
            out,
            "agent_guard_request_duration_seconds_bucket{{le=\"+Inf\"}} {total_count}"
        );
        let _ = writeln!(
            out,
            "agent_guard_request_duration_seconds_sum {total_sum:.6}"
        );
        let _ = writeln!(
            out,
            "agent_guard_request_duration_seconds_count {total_count}"
        );

        out
    }
}

fn normalize_method(method: &str) -> &'static str {
    match method {
        "initialize" => "initialize",
        "notifications/initialized" => "notifications/initialized",
        "ping" => "ping",
        "tools/list" => "tools/list",
        "tools/call" => "tools/call",
        "resources/list" => "resources/list",
        "resources/read" => "resources/read",
        "prompts/list" => "prompts/list",
        "prompts/get" => "prompts/get",
        _ => "other",
    }
}

fn normalize_decision(decision: &str) -> &'static str {
    match decision {
        "allow" => "allow",
        "deny" => "deny",
        "pending_approval" => "pending_approval",
        "error" => "error",
        _ => "other",
    }
}

fn sanitize_label(val: &str) -> String {
    val.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect()
}
