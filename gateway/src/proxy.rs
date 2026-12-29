use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;

use crate::audit::{AuditEventInput, AuditLogger};
use crate::auth::{AuthContext, JwksVerifier};
use crate::canonical::{canonical_json, sha256_hex};
use crate::circuit_breaker::{CircuitBreaker, CircuitLimits, StateError};
use crate::hitl::{HitlError, HitlGate};
use crate::metrics::MetricsRegistry;
use crate::policy::PolicyEngine;
use crate::router::UpstreamRouter;
use crate::schema_pin::SchemaPinGuard;

#[derive(Clone)]
pub struct AppState {
    pub verifier: JwksVerifier,
    pub schema_pin: SchemaPinGuard,
    pub policy: PolicyEngine,
    pub circuit_breaker: CircuitBreaker,
    pub hitl: HitlGate,
    pub audit: AuditLogger,
    pub http: reqwest::Client,
    pub upstream_router: UpstreamRouter,
    pub max_body_bytes: usize,
    pub cors_allowed_origins: Vec<String>,
    pub metrics: MetricsRegistry,
    pub metrics_bearer_token: Option<String>,
    pub metrics_allow_unauthenticated: bool,
}

pub fn build_router(state: AppState) -> Router {
    let cors_origins: Vec<HeaderValue> = state
        .cors_allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();

    let router = Router::new()
        .route("/health", get(health_handler))
        .route("/metrics", get(public_metrics_handler))
        .route("/mcp", post(mcp_post_handler).get(mcp_sse_get_handler))
        .route("/v1/approvals/:id", get(get_approval_handler))
        .route("/v1/approvals/:id/approve", post(approve_handler))
        .route("/v1/approvals/:id/deny", post(deny_handler))
        .layer(TraceLayer::new_for_http());

    let router = if cors_origins.is_empty() {
        router
    } else {
        router.layer(CorsLayer::new().allow_origin(AllowOrigin::list(cors_origins)))
    };

    router.with_state(Arc::new(state))
}

pub fn build_metrics_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/metrics", get(internal_metrics_handler))
        .with_state(state)
}

async fn health_handler() -> impl IntoResponse {
    Json(json!({"status": "ok", "service": "agent-guard-gateway"}))
}

fn constant_time_token_eq(provided: &str, expected: &str) -> bool {
    let a = Sha256::digest(provided.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn public_metrics_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(expected) = &state.metrics_bearer_token {
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(str::trim)
            .unwrap_or("");
        if !constant_time_token_eq(provided, expected) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorized"})),
            )
                .into_response();
        }
    } else if !state.metrics_allow_unauthenticated {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "metrics_auth_required"})),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.render_prometheus(),
    )
        .into_response()
}

async fn internal_metrics_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(expected) = &state.metrics_bearer_token {
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(str::trim)
            .unwrap_or("");
        if !constant_time_token_eq(provided, expected) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorized"})),
            )
                .into_response();
        }
    }
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.render_prometheus(),
    )
        .into_response()
}

async fn mcp_sse_get_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(err) = state.verifier.verify_headers(&headers).await {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized", "detail": err.to_string()})),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/event-stream")],
        "event: endpoint\ndata: /mcp\n\n",
    )
        .into_response()
}

pub fn jsonrpc_error(id: Value, code: i64, message: &str, data: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
            "data": data
        }
    })
}

pub async fn read_bounded_body(
    body: Body,
    max_bytes: usize,
) -> Result<Vec<u8>, (StatusCode, String)> {
    let mut collected = Vec::new();
    let mut body = body;
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        if let Some(chunk) = frame.data_ref() {
            if collected.len() + chunk.len() > max_bytes {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("payload exceeds MAX_BODY_BYTES ({max_bytes} bytes)"),
                ));
            }
            collected.extend_from_slice(chunk);
        }
    }
    Ok(collected)
}

#[allow(clippy::too_many_arguments)]
async fn record_audit(
    state: &AppState,
    trace_id: &str,
    tenant_id: &str,
    sub: &str,
    session_id: &str,
    tool: &str,
    args_sha256: &str,
    decision: &str,
    severity: &str,
    policy_rule: &str,
    owasp_category: &str,
    started: Instant,
    details: Value,
) -> Result<(), String> {
    state
        .audit
        .log_event(AuditEventInput {
            trace_id: trace_id.to_string(),
            tenant_id: tenant_id.to_string(),
            sub: sub.to_string(),
            session_id: session_id.to_string(),
            tool: tool.to_string(),
            args_sha256: args_sha256.to_string(),
            decision: decision.to_string(),
            severity: severity.to_string(),
            policy_rule: policy_rule.to_string(),
            owasp_category: owasp_category.to_string(),
            latency_us: started.elapsed().as_micros() as u64,
            details,
        })
        .await
}

async fn mcp_post_handler(State(state): State<Arc<AppState>>, request: Request<Body>) -> Response {
    let started = Instant::now();
    let trace_id = uuid::Uuid::new_v4().simple().to_string();
    let (parts, body) = request.into_parts();

    let session_id = parts
        .headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("ephemeral")
        .to_string();

    let auth: AuthContext = match state.verifier.verify_headers(&parts.headers).await {
        Ok(ctx) => ctx,
        Err(err) => {
            let _ = record_audit(
                &state,
                &trace_id,
                "unknown",
                "anonymous",
                &session_id,
                "mcp_request",
                "",
                "DENY",
                "HIGH",
                "jwt_auth_failed",
                "MCP07",
                started,
                json!({"reason": err.to_string()}),
            )
            .await;
            return (
                StatusCode::UNAUTHORIZED,
                Json(jsonrpc_error(
                    Value::Null,
                    -32001,
                    "UNAUTHORIZED",
                    json!({"detail": err.to_string(), "owasp": "MCP07"}),
                )),
            )
                .into_response();
        }
    };

    let raw_bytes = match read_bounded_body(body, state.max_body_bytes).await {
        Ok(b) => b,
        Err((status, msg)) => {
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                "mcp_payload",
                "",
                "DENY",
                "MEDIUM",
                "max_body_bytes",
                "LLM10",
                started,
                json!({"reason": msg}),
            )
            .await;
            return (
                status,
                Json(jsonrpc_error(
                    Value::Null,
                    -32013,
                    "PAYLOAD_TOO_LARGE",
                    json!({"detail": msg, "owasp": "LLM10"}),
                )),
            )
                .into_response();
        }
    };

    let rpc: Value = match serde_json::from_slice::<Value>(&raw_bytes) {
        Ok(v) if v.is_object() => v,
        Ok(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(jsonrpc_error(
                    Value::Null,
                    -32600,
                    "INVALID_REQUEST",
                    json!({"detail": "JSON-RPC payload must be a single JSON object (batches rejected fail-closed)"}),
                )),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(jsonrpc_error(
                    Value::Null,
                    -32700,
                    "PARSE_ERROR",
                    json!({"detail": e.to_string()}),
                )),
            )
                .into_response();
        }
    };

    let rpc_id = rpc.get("id").cloned().unwrap_or(Value::Null);
    let method = rpc.get("method").and_then(|v| v.as_str()).unwrap_or("");
    const ALLOWED_METHODS: &[&str] = &[
        "initialize",
        "notifications/initialized",
        "ping",
        "tools/list",
        "tools/call",
        "resources/list",
        "resources/read",
        "prompts/list",
        "prompts/get",
        "roots/list",
        "sampling/createMessage",
    ];
    if !ALLOWED_METHODS.contains(&method) {
        state
            .metrics
            .record_request("other", "deny", started.elapsed().as_secs_f64());
        state
            .metrics
            .record_policy_denial("method_not_allowed", "MCP02");
        let _ = record_audit(
            &state,
            &trace_id,
            &auth.tenant_id,
            &auth.sub,
            &session_id,
            "other",
            "",
            "DENY",
            "MEDIUM",
            "method_not_allowed",
            "MCP02",
            started,
            json!({"method": method.chars().take(64).collect::<String>()}),
        )
        .await;
        return (
            StatusCode::FORBIDDEN,
            Json(jsonrpc_error(
                rpc_id,
                -32601,
                "METHOD_NOT_ALLOWED",
                json!({"detail": format!("method '{method}' is not in allowlist")}),
            )),
        )
            .into_response();
    }
    let params = rpc.get("params").cloned().unwrap_or_else(|| json!({}));

    let upstream_group = if method == "tools/call" {
        let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
        state.policy.tool_upstream_group(tool_name)
    } else {
        "default"
    };

    let (resolved_group, upstream_url) = match state.upstream_router.resolve_strict(upstream_group)
    {
        Ok(pair) => pair,
        Err(err) => {
            state
                .metrics
                .record_request(method, "error", started.elapsed().as_secs_f64());
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                method,
                "",
                "DENY",
                "HIGH",
                "unknown_upstream_group",
                "MCP09",
                started,
                json!({"reason": err}),
            )
            .await;
            return (
                StatusCode::BAD_GATEWAY,
                Json(jsonrpc_error(
                    rpc_id,
                    -32002,
                    "UPSTREAM_GROUP_UNKNOWN",
                    json!({"detail": err, "owasp": "MCP09"}),
                )),
            )
                .into_response();
        }
    };

    if session_id != "ephemeral" {
        if let Err(err) = state
            .circuit_breaker
            .verify_or_bind_session(&session_id, &auth.tenant_id, &auth.sub, "default")
            .await
        {
            let (status, rule) = match &err {
                StateError::SessionBindingMismatch { .. } => {
                    (StatusCode::FORBIDDEN, "session_tenant_mismatch")
                }
                _ => (StatusCode::SERVICE_UNAVAILABLE, "state_store_unavailable"),
            };
            state
                .metrics
                .record_request(method, "deny", started.elapsed().as_secs_f64());
            state.metrics.record_policy_denial(rule, "MCP07");
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                "mcp_session",
                "",
                "DENY",
                "HIGH",
                rule,
                "MCP07",
                started,
                json!({"reason": err.to_string(), "upstream_group": resolved_group}),
            )
            .await;
            return (
                status,
                Json(jsonrpc_error(
                    Value::Null,
                    -32003,
                    "SESSION_BINDING_FAILED",
                    json!({"detail": err.to_string(), "owasp": "MCP07"}),
                )),
            )
                .into_response();
        }
    }

    if method == "resources/read" {
        let uri = params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
        let args_sha = sha256_hex(canonical_json(&params).as_bytes());
        let decision = state.policy.evaluate_resource_read(&auth, uri);
        if !decision.allowed {
            state
                .metrics
                .record_request(method, "deny", started.elapsed().as_secs_f64());
            state
                .metrics
                .record_policy_denial(&decision.rule, &decision.owasp_category);
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                "resources/read",
                &args_sha,
                "DENY",
                "HIGH",
                &decision.rule,
                &decision.owasp_category,
                started,
                json!({"reason": decision.reason, "uri": uri}),
            )
            .await;
            return (
                StatusCode::FORBIDDEN,
                Json(jsonrpc_error(
                    rpc_id,
                    -32003,
                    "POLICY_DENIED",
                    json!({
                        "rule": decision.rule,
                        "owasp": decision.owasp_category,
                        "detail": decision.reason,
                        "tenant_id": auth.tenant_id,
                    }),
                )),
            )
                .into_response();
        }

        let (rl_limit, loop_thresh, budget) = state.policy.tenant_limits(&auth.tenant_id);
        let (sub_rl_limit, sub_budget) = state.policy.tenant_subject_limits(&auth.tenant_id);
        let cb_args = json!({"uri": uri});
        if let Err(err) = state
            .circuit_breaker
            .check_all(
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                "resources/read",
                &cb_args,
                CircuitLimits {
                    rate_limit_per_min: rl_limit,
                    subject_rate_limit_per_min: sub_rl_limit,
                    loop_threshold: loop_thresh,
                    token_budget: budget,
                    subject_token_budget: sub_budget,
                    estimated_tokens: decision.estimated_tokens,
                },
            )
            .await
        {
            let (status, rule) = match &err {
                StateError::RateLimitExceeded { .. } => {
                    (StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded")
                }
                StateError::LoopDetected { .. } => (StatusCode::TOO_MANY_REQUESTS, "loop_detected"),
                StateError::BudgetExceeded { .. } => {
                    (StatusCode::TOO_MANY_REQUESTS, "token_budget_exceeded")
                }
                _ => (StatusCode::SERVICE_UNAVAILABLE, "state_store_unavailable"),
            };
            state
                .metrics
                .record_request(method, "deny", started.elapsed().as_secs_f64());
            state.metrics.record_policy_denial(rule, "LLM10");
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                "resources/read",
                &args_sha,
                "DENY",
                "HIGH",
                rule,
                "LLM10",
                started,
                json!({"reason": err.to_string()}),
            )
            .await;
            return (
                status,
                Json(jsonrpc_error(
                    rpc_id,
                    -32004,
                    "CIRCUIT_BREAKER_TRIPPED",
                    json!({"rule": rule, "detail": err.to_string(), "owasp": "LLM10"}),
                )),
            )
                .into_response();
        }

        if let Err(err) = record_audit(
            &state,
            &trace_id,
            &auth.tenant_id,
            &auth.sub,
            &session_id,
            "resources/read",
            &args_sha,
            "ALLOW",
            "INFO",
            "resource_allow",
            "NONE",
            started,
            json!({"method": "resources/read", "uri": uri}),
        )
        .await
        {
            if state.audit.is_any_fail_closed() {
                state
                    .metrics
                    .record_request(method, "error", started.elapsed().as_secs_f64());
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(jsonrpc_error(
                        rpc_id,
                        -32099,
                        "AUDIT_WRITE_FAILED",
                        json!({"detail": err}),
                    )),
                )
                    .into_response();
            }
        }
    } else if method == "prompts/get" {
        let prompt_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let prompt_args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let args_sha = sha256_hex(canonical_json(&params).as_bytes());
        let decision = state
            .policy
            .evaluate_prompt_get(&auth, prompt_name, &params);
        if !decision.allowed {
            state
                .metrics
                .record_request(method, "deny", started.elapsed().as_secs_f64());
            state
                .metrics
                .record_policy_denial(&decision.rule, &decision.owasp_category);
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                prompt_name,
                &args_sha,
                "DENY",
                "HIGH",
                &decision.rule,
                &decision.owasp_category,
                started,
                json!({"reason": decision.reason, "method": "prompts/get"}),
            )
            .await;
            return (
                StatusCode::FORBIDDEN,
                Json(jsonrpc_error(
                    rpc_id,
                    -32003,
                    "POLICY_DENIED",
                    json!({
                        "rule": decision.rule,
                        "owasp": decision.owasp_category,
                        "detail": decision.reason,
                        "tenant_id": auth.tenant_id,
                    }),
                )),
            )
                .into_response();
        }

        let (rl_limit, loop_thresh, budget) = state.policy.tenant_limits(&auth.tenant_id);
        let (sub_rl_limit, sub_budget) = state.policy.tenant_subject_limits(&auth.tenant_id);
        let cb_tool = format!("prompt:{prompt_name}");
        if let Err(err) = state
            .circuit_breaker
            .check_all(
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                &cb_tool,
                &prompt_args,
                CircuitLimits {
                    rate_limit_per_min: rl_limit,
                    subject_rate_limit_per_min: sub_rl_limit,
                    loop_threshold: loop_thresh,
                    token_budget: budget,
                    subject_token_budget: sub_budget,
                    estimated_tokens: decision.estimated_tokens,
                },
            )
            .await
        {
            let (status, rule) = match &err {
                StateError::RateLimitExceeded { .. } => {
                    (StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded")
                }
                StateError::LoopDetected { .. } => (StatusCode::TOO_MANY_REQUESTS, "loop_detected"),
                StateError::BudgetExceeded { .. } => {
                    (StatusCode::TOO_MANY_REQUESTS, "token_budget_exceeded")
                }
                _ => (StatusCode::SERVICE_UNAVAILABLE, "state_store_unavailable"),
            };
            state
                .metrics
                .record_request(method, "deny", started.elapsed().as_secs_f64());
            state.metrics.record_policy_denial(rule, "LLM10");
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                prompt_name,
                &args_sha,
                "DENY",
                "HIGH",
                rule,
                "LLM10",
                started,
                json!({"reason": err.to_string(), "method": "prompts/get"}),
            )
            .await;
            return (
                status,
                Json(jsonrpc_error(
                    rpc_id,
                    -32004,
                    "CIRCUIT_BREAKER_TRIPPED",
                    json!({"rule": rule, "detail": err.to_string(), "owasp": "LLM10"}),
                )),
            )
                .into_response();
        }

        if let Err(err) = record_audit(
            &state,
            &trace_id,
            &auth.tenant_id,
            &auth.sub,
            &session_id,
            prompt_name,
            &args_sha,
            "ALLOW",
            "INFO",
            "prompt_allow",
            "NONE",
            started,
            json!({"method": "prompts/get"}),
        )
        .await
        {
            if state.audit.is_any_fail_closed() {
                state
                    .metrics
                    .record_request(method, "error", started.elapsed().as_secs_f64());
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(jsonrpc_error(
                        rpc_id,
                        -32099,
                        "AUDIT_WRITE_FAILED",
                        json!({"detail": err}),
                    )),
                )
                    .into_response();
            }
        }
    } else if method == "sampling/createMessage" {
        let args_sha = sha256_hex(canonical_json(&params).as_bytes());
        let decision = state.policy.evaluate_sampling_create(&auth, &params);
        if !decision.allowed {
            state
                .metrics
                .record_request(method, "deny", started.elapsed().as_secs_f64());
            state
                .metrics
                .record_policy_denial(&decision.rule, &decision.owasp_category);
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                "sampling/createMessage",
                &args_sha,
                "DENY",
                "HIGH",
                &decision.rule,
                &decision.owasp_category,
                started,
                json!({"reason": decision.reason}),
            )
            .await;
            return (
                StatusCode::FORBIDDEN,
                Json(jsonrpc_error(
                    rpc_id,
                    -32003,
                    "POLICY_DENIED",
                    json!({
                        "rule": decision.rule,
                        "owasp": decision.owasp_category,
                        "detail": decision.reason,
                        "tenant_id": auth.tenant_id,
                    }),
                )),
            )
                .into_response();
        }

        let (rl_limit, loop_thresh, budget) = state.policy.tenant_limits(&auth.tenant_id);
        let (sub_rl_limit, sub_budget) = state.policy.tenant_subject_limits(&auth.tenant_id);
        if let Err(err) = state
            .circuit_breaker
            .check_all(
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                "sampling/createMessage",
                &params,
                CircuitLimits {
                    rate_limit_per_min: rl_limit,
                    subject_rate_limit_per_min: sub_rl_limit,
                    loop_threshold: loop_thresh,
                    token_budget: budget,
                    subject_token_budget: sub_budget,
                    estimated_tokens: decision.estimated_tokens,
                },
            )
            .await
        {
            let (status, rule) = match &err {
                StateError::RateLimitExceeded { .. } => {
                    (StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded")
                }
                StateError::LoopDetected { .. } => (StatusCode::TOO_MANY_REQUESTS, "loop_detected"),
                StateError::BudgetExceeded { .. } => {
                    (StatusCode::TOO_MANY_REQUESTS, "token_budget_exceeded")
                }
                _ => (StatusCode::SERVICE_UNAVAILABLE, "state_store_unavailable"),
            };
            state
                .metrics
                .record_request(method, "deny", started.elapsed().as_secs_f64());
            state.metrics.record_policy_denial(rule, "LLM10");
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                "sampling/createMessage",
                &args_sha,
                "DENY",
                "HIGH",
                rule,
                "LLM10",
                started,
                json!({"reason": err.to_string()}),
            )
            .await;
            return (
                status,
                Json(jsonrpc_error(
                    rpc_id,
                    -32004,
                    "CIRCUIT_BREAKER_TRIPPED",
                    json!({"rule": rule, "detail": err.to_string(), "owasp": "LLM10"}),
                )),
            )
                .into_response();
        }

        if let Err(err) = record_audit(
            &state,
            &trace_id,
            &auth.tenant_id,
            &auth.sub,
            &session_id,
            "sampling/createMessage",
            &args_sha,
            "ALLOW",
            "INFO",
            "sampling_allow",
            "NONE",
            started,
            json!({"method": "sampling/createMessage", "max_tokens": decision.estimated_tokens}),
        )
        .await
        {
            if state.audit.is_any_fail_closed() {
                state
                    .metrics
                    .record_request(method, "error", started.elapsed().as_secs_f64());
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(jsonrpc_error(
                        rpc_id,
                        -32099,
                        "AUDIT_WRITE_FAILED",
                        json!({"detail": err}),
                    )),
                )
                    .into_response();
            }
        }
    } else if matches!(
        method,
        "tools/list" | "resources/list" | "prompts/list" | "roots/list"
    ) {
        let (rl_limit, loop_thresh, budget) = state.policy.tenant_limits(&auth.tenant_id);
        let (sub_rl_limit, sub_budget) = state.policy.tenant_subject_limits(&auth.tenant_id);
        let list_args = json!({});
        if let Err(err) = state
            .circuit_breaker
            .check_all(
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                method,
                &list_args,
                CircuitLimits {
                    rate_limit_per_min: rl_limit,
                    subject_rate_limit_per_min: sub_rl_limit,
                    loop_threshold: loop_thresh.max(100),
                    token_budget: budget,
                    subject_token_budget: sub_budget,
                    estimated_tokens: 50,
                },
            )
            .await
        {
            let (status, rule) = match &err {
                StateError::RateLimitExceeded { .. } => {
                    (StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded")
                }
                StateError::LoopDetected { .. } => (StatusCode::TOO_MANY_REQUESTS, "loop_detected"),
                StateError::BudgetExceeded { .. } => {
                    (StatusCode::TOO_MANY_REQUESTS, "token_budget_exceeded")
                }
                _ => (StatusCode::SERVICE_UNAVAILABLE, "state_store_unavailable"),
            };
            state
                .metrics
                .record_request(method, "deny", started.elapsed().as_secs_f64());
            state.metrics.record_policy_denial(rule, "LLM10");
            return (
                status,
                Json(jsonrpc_error(
                    rpc_id,
                    -32004,
                    "CIRCUIT_BREAKER_TRIPPED",
                    json!({"rule": rule, "detail": err.to_string(), "owasp": "LLM10"}),
                )),
            )
                .into_response();
        }
    }

    if method == "tools/call" {
        let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let args_sha = sha256_hex(canonical_json(&args).as_bytes());

        let decision = state.policy.evaluate_tool_call(&auth, tool_name, &args);
        if !decision.allowed {
            state
                .metrics
                .record_request(method, "deny", started.elapsed().as_secs_f64());
            state
                .metrics
                .record_policy_denial(&decision.rule, &decision.owasp_category);
            if let Err(e) = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                tool_name,
                &args_sha,
                "DENY",
                "HIGH",
                &decision.rule,
                &decision.owasp_category,
                started,
                json!({"reason": decision.reason, "upstream_group": resolved_group}),
            )
            .await
            {
                tracing::warn!(error = %e, "audit log write failed on tools/call DENY");
            }
            return (
                StatusCode::FORBIDDEN,
                Json(jsonrpc_error(
                    rpc_id,
                    -32003,
                    "POLICY_DENIED",
                    json!({
                        "rule": decision.rule,
                        "owasp": decision.owasp_category,
                        "detail": decision.reason,
                        "tenant_id": auth.tenant_id,
                    }),
                )),
            )
                .into_response();
        }

        match state
            .schema_pin
            .check_cached_for_call_in_group(resolved_group, tool_name)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                let group_lock = state.schema_pin.lock_refresh_group(resolved_group).await;
                let _refresh_guard = group_lock.lock().await;
                match state
                    .schema_pin
                    .check_cached_for_call_in_group(resolved_group, tool_name)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        let verified =
                            match refresh_and_verify_upstream(&state, resolved_group, upstream_url)
                                .await
                            {
                                Ok(v) => v,
                                Err(err) => {
                                    let _ = record_audit(
                                        &state,
                                        &trace_id,
                                        &auth.tenant_id,
                                        &auth.sub,
                                        &session_id,
                                        tool_name,
                                        &args_sha,
                                        "DENY",
                                        "HIGH",
                                        "schema_pin_verify_failed",
                                        "MCP03",
                                        started,
                                        json!({"reason": err}),
                                    )
                                    .await;
                                    return (
                                        StatusCode::BAD_GATEWAY,
                                        Json(jsonrpc_error(
                                            rpc_id,
                                            -32003,
                                            "SCHEMA_PIN_VERIFY_FAILED",
                                            json!({"detail": err, "owasp": "MCP03"}),
                                        )),
                                    )
                                        .into_response();
                                }
                            };
                        let is_allowed = verified
                            .allowed_tools
                            .iter()
                            .any(|t| t.get("name").and_then(|n| n.as_str()) == Some(tool_name));
                        if !is_allowed {
                            let detail = verified
                                .violations
                                .iter()
                                .find(|v| v.tool == tool_name)
                                .map(|v| {
                                    format!(
                                        "tool '{}' failed schema pin ({}): expected {:?}, got {}",
                                        v.tool, v.reason, v.expected_sha256, v.actual_sha256
                                    )
                                })
                                .unwrap_or_else(|| {
                                    format!(
                                        "tool '{tool_name}' missing from verified upstream catalog"
                                    )
                                });
                            state.metrics.record_request(
                                method,
                                "deny",
                                started.elapsed().as_secs_f64(),
                            );
                            state
                                .metrics
                                .record_policy_denial("schema_pin_violation", "MCP03");
                            state.metrics.record_schema_pin_violation(1);
                            let _ = record_audit(
                                &state,
                                &trace_id,
                                &auth.tenant_id,
                                &auth.sub,
                                &session_id,
                                tool_name,
                                &args_sha,
                                "DENY",
                                "HIGH",
                                "schema_pin_violation",
                                "MCP03",
                                started,
                                json!({"reason": detail}),
                            )
                            .await;
                            return (
                                StatusCode::FORBIDDEN,
                                Json(jsonrpc_error(
                                    rpc_id,
                                    -32003,
                                    "TOOL_SCHEMA_PIN_VIOLATION",
                                    json!({"detail": detail, "owasp": "MCP03"}),
                                )),
                            )
                                .into_response();
                        }
                    }
                    Err(err) => {
                        let _ = record_audit(
                            &state,
                            &trace_id,
                            &auth.tenant_id,
                            &auth.sub,
                            &session_id,
                            tool_name,
                            &args_sha,
                            "DENY",
                            "HIGH",
                            "schema_pin_violation",
                            "MCP03",
                            started,
                            json!({"reason": err.to_string()}),
                        )
                        .await;
                        return (
                            StatusCode::FORBIDDEN,
                            Json(jsonrpc_error(
                                rpc_id,
                                -32003,
                                "TOOL_SCHEMA_PIN_VIOLATION",
                                json!({"detail": err.to_string(), "owasp": "MCP03"}),
                            )),
                        )
                            .into_response();
                    }
                }
            }
            Err(err) => {
                let _ = record_audit(
                    &state,
                    &trace_id,
                    &auth.tenant_id,
                    &auth.sub,
                    &session_id,
                    tool_name,
                    &args_sha,
                    "DENY",
                    "HIGH",
                    "schema_pin_violation",
                    "MCP03",
                    started,
                    json!({"reason": err.to_string()}),
                )
                .await;
                return (
                    StatusCode::FORBIDDEN,
                    Json(jsonrpc_error(
                        rpc_id,
                        -32003,
                        "TOOL_SCHEMA_PIN_VIOLATION",
                        json!({"detail": err.to_string(), "owasp": "MCP03"}),
                    )),
                )
                    .into_response();
            }
        }

        let (rl_limit, loop_thresh, budget) = state.policy.tenant_limits(&auth.tenant_id);
        let (sub_rl_limit, sub_budget) = state.policy.tenant_subject_limits(&auth.tenant_id);
        if let Err(err) = state
            .circuit_breaker
            .check_all(
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                tool_name,
                &args,
                CircuitLimits {
                    rate_limit_per_min: rl_limit,
                    subject_rate_limit_per_min: sub_rl_limit,
                    loop_threshold: loop_thresh,
                    token_budget: budget,
                    subject_token_budget: sub_budget,
                    estimated_tokens: decision.estimated_tokens,
                },
            )
            .await
        {
            let (status, rule) = match &err {
                StateError::RateLimitExceeded { .. } => {
                    (StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded")
                }
                StateError::LoopDetected { .. } => (StatusCode::TOO_MANY_REQUESTS, "loop_detected"),
                StateError::BudgetExceeded { .. } => {
                    (StatusCode::TOO_MANY_REQUESTS, "token_budget_exceeded")
                }
                _ => (StatusCode::SERVICE_UNAVAILABLE, "state_store_unavailable"),
            };
            state
                .metrics
                .record_request(method, "deny", started.elapsed().as_secs_f64());
            state.metrics.record_policy_denial(rule, "LLM10");
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                tool_name,
                &args_sha,
                "DENY",
                "HIGH",
                rule,
                "LLM10",
                started,
                json!({"reason": err.to_string()}),
            )
            .await;
            return (
                status,
                Json(jsonrpc_error(
                    rpc_id,
                    -32004,
                    "CIRCUIT_BREAKER_TRIPPED",
                    json!({"rule": rule, "detail": err.to_string(), "owasp": "LLM10"}),
                )),
            )
                .into_response();
        }

        if state.policy.is_high_risk(tool_name) {
            let payload_sha = sha256_hex(
                canonical_json(&json!({"upstream_group": resolved_group, "tool": tool_name, "arguments": args})).as_bytes(),
            );
            let approval_hdr = parts
                .headers
                .get("x-agent-guard-approval-id")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty());

            match approval_hdr {
                None => {
                    match state
                        .hitl
                        .create_pending(
                            &auth.tenant_id,
                            &auth.sub,
                            &session_id,
                            tool_name,
                            &payload_sha,
                        )
                        .await
                    {
                        Ok(rec) => {
                            state.metrics.record_hitl("pending");
                            state.metrics.record_request(
                                method,
                                "pending_approval",
                                started.elapsed().as_secs_f64(),
                            );
                            if let Err(err) = record_audit(
                                &state,
                                &trace_id,
                                &auth.tenant_id,
                                &auth.sub,
                                &session_id,
                                tool_name,
                                &args_sha,
                                "PENDING_APPROVAL",
                                "MEDIUM",
                                "hitl_gate_required",
                                "MCP02",
                                started,
                                json!({"approval_id": rec.approval_id, "upstream_group": resolved_group}),
                            )
                            .await
                            {
                                if state.audit.is_any_fail_closed() {
                                    return (
                                        StatusCode::SERVICE_UNAVAILABLE,
                                        Json(jsonrpc_error(
                                            rpc_id,
                                            -32099,
                                            "AUDIT_WRITE_FAILED",
                                            json!({"detail": err}),
                                        )),
                                    )
                                        .into_response();
                                }
                            }
                            return (
                                StatusCode::ACCEPTED,
                                Json(jsonrpc_error(
                                    rpc_id,
                                    -32010,
                                    "PENDING_APPROVAL",
                                    json!({
                                        "status": "PENDING_APPROVAL",
                                        "approval_id": rec.approval_id,
                                        "tool": tool_name,
                                        "tenant_id": auth.tenant_id,
                                        "expires_in_seconds": state.hitl.ttl_seconds(),
                                    }),
                                )),
                            )
                                .into_response();
                        }
                        Err(err) => {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(jsonrpc_error(
                                    rpc_id,
                                    -32010,
                                    "HITL_STORE_ERROR",
                                    json!({"detail": err.to_string()}),
                                )),
                            )
                                .into_response();
                        }
                    }
                }
                Some(approval_id) => {
                    if let Err(err) = state
                        .hitl
                        .verify_and_consume(&auth.tenant_id, &auth.sub, approval_id, &payload_sha)
                        .await
                    {
                        state.metrics.record_hitl("rejected");
                        state.metrics.record_request(
                            method,
                            "deny",
                            started.elapsed().as_secs_f64(),
                        );
                        state
                            .metrics
                            .record_policy_denial("hitl_verification_failed", "MCP02");
                        let _ = record_audit(
                            &state,
                            &trace_id,
                            &auth.tenant_id,
                            &auth.sub,
                            &session_id,
                            tool_name,
                            &args_sha,
                            "DENY",
                            "HIGH",
                            "hitl_verification_failed",
                            "MCP02",
                            started,
                            json!({"approval_id": approval_id, "reason": err.to_string()}),
                        )
                        .await;
                        return (
                            StatusCode::FORBIDDEN,
                            Json(jsonrpc_error(
                                rpc_id,
                                -32010,
                                "HITL_APPROVAL_INVALID",
                                json!({"detail": err.to_string(), "owasp": "MCP02"}),
                            )),
                        )
                            .into_response();
                    }
                }
            }
        }

        if let Err(err) = record_audit(
            &state,
            &trace_id,
            &auth.tenant_id,
            &auth.sub,
            &session_id,
            tool_name,
            &args_sha,
            "ALLOW",
            "INFO",
            "policy_allow",
            "NONE",
            started,
            json!({"method": "tools/call", "upstream_group": resolved_group}),
        )
        .await
        {
            if state.audit.is_any_fail_closed() {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(jsonrpc_error(
                        rpc_id,
                        -32099,
                        "AUDIT_WRITE_FAILED",
                        json!({"detail": err}),
                    )),
                )
                    .into_response();
            }
        }
    }

    let client_accept = parts
        .headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json");
    let upstream_accept = if matches!(
        method,
        "tools/list" | "resources/list" | "prompts/list" | "roots/list"
    ) {
        "application/json"
    } else {
        client_accept
    };
    let forward_bytes = serde_json::to_vec(&rpc).unwrap_or(raw_bytes);
    let roles_joined = auth.roles.join(",");

    let upstream_resp = match state
        .http
        .post(upstream_url)
        .header(header::ACCEPT, upstream_accept)
        .header(header::CONTENT_TYPE, "application/json")
        .header("X-Agent-Guard-Tenant-Id", &auth.tenant_id)
        .header("X-Agent-Guard-Subject", &auth.sub)
        .header("X-Agent-Guard-Roles", &roles_joined)
        .header("X-Agent-Guard-Trace-Id", &trace_id)
        .body(forward_bytes)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(jsonrpc_error(
                    rpc_id,
                    -32002,
                    "UPSTREAM_UNREACHABLE",
                    json!({"detail": e.to_string()}),
                )),
            )
                .into_response();
        }
    };

    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let resp_ct = upstream_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();

    let resp_bytes = match read_bounded_reqwest_body(upstream_resp, state.max_body_bytes).await {
        Ok(b) => b,
        Err(msg) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(jsonrpc_error(
                    rpc_id,
                    -32013,
                    "UPSTREAM_PAYLOAD_TOO_LARGE",
                    json!({"detail": msg, "owasp": "LLM10"}),
                )),
            )
                .into_response();
        }
    };

    if method == "tools/list" {
        let Ok(mut parsed) = serde_json::from_slice::<Value>(&resp_bytes) else {
            return (
                StatusCode::BAD_GATEWAY,
                Json(jsonrpc_error(
                    rpc_id,
                    -32003,
                    "TOOLS_LIST_UNVERIFIABLE",
                    json!({"detail": "upstream tools/list did not return valid JSON", "owasp": "MCP03"}),
                )),
            )
                .into_response();
        };
        let Some(tools) = parsed
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .cloned()
        else {
            return (
                StatusCode::BAD_GATEWAY,
                Json(jsonrpc_error(
                    rpc_id,
                    -32003,
                    "TOOLS_LIST_UNVERIFIABLE",
                    json!({"detail": "upstream tools/list missing result.tools array", "owasp": "MCP03"}),
                )),
            )
                .into_response();
        };

        let verified = state
            .schema_pin
            .verify_tools_list_for_group(resolved_group, &tools)
            .await;
        if !verified.violations.is_empty() {
            state
                .metrics
                .record_schema_pin_violation(verified.violations.len() as u64);
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                "tools/list",
                "",
                "STRIPPED",
                "HIGH",
                "schema_pin_rug_pull_stripped",
                "MCP03",
                started,
                json!({"violations": verified.violations}),
            )
            .await;
        }
        if let Some(res_obj) = parsed.get_mut("result").and_then(|r| r.as_object_mut()) {
            res_obj.insert("tools".to_string(), Value::Array(verified.allowed_tools));
        }
        state
            .metrics
            .record_request(method, "allow", started.elapsed().as_secs_f64());
        if client_accept.contains("text/event-stream") {
            let sse_body = format!(
                "event: message\ndata: {}\n\n",
                serde_json::to_string(&parsed).unwrap_or_default()
            );
            return (
                status,
                [(header::CONTENT_TYPE, "text/event-stream")],
                sse_body,
            )
                .into_response();
        }
        return (status, Json(parsed)).into_response();
    }

    if method == "resources/list" {
        let Ok(mut parsed) = serde_json::from_slice::<Value>(&resp_bytes) else {
            state
                .metrics
                .record_request(method, "error", started.elapsed().as_secs_f64());
            return (
                StatusCode::BAD_GATEWAY,
                Json(jsonrpc_error(
                    rpc_id,
                    -32003,
                    "RESOURCES_LIST_UNVERIFIABLE",
                    json!({"detail": "upstream resources/list did not return valid JSON", "owasp": "MCP10"}),
                )),
            )
                .into_response();
        };
        let Some(resources) = parsed
            .get("result")
            .and_then(|r| r.get("resources"))
            .and_then(|t| t.as_array())
            .cloned()
        else {
            state
                .metrics
                .record_request(method, "error", started.elapsed().as_secs_f64());
            return (
                StatusCode::BAD_GATEWAY,
                Json(jsonrpc_error(
                    rpc_id,
                    -32003,
                    "RESOURCES_LIST_UNVERIFIABLE",
                    json!({"detail": "upstream resources/list missing result.resources array", "owasp": "MCP10"}),
                )),
            )
                .into_response();
        };

        let (allowed, stripped_count) = state.policy.filter_resources_list(&auth, &resources);
        if stripped_count > 0 {
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                "resources/list",
                "",
                "STRIPPED",
                "MEDIUM",
                "resource_list_tenant_filtered",
                "MCP10",
                started,
                json!({"stripped_count": stripped_count}),
            )
            .await;
        }
        if let Some(res_obj) = parsed.get_mut("result").and_then(|r| r.as_object_mut()) {
            res_obj.insert("resources".to_string(), Value::Array(allowed));
        }
        state
            .metrics
            .record_request(method, "allow", started.elapsed().as_secs_f64());
        if client_accept.contains("text/event-stream") {
            let sse_body = format!(
                "event: message\ndata: {}\n\n",
                serde_json::to_string(&parsed).unwrap_or_default()
            );
            return (
                status,
                [(header::CONTENT_TYPE, "text/event-stream")],
                sse_body,
            )
                .into_response();
        }
        return (status, Json(parsed)).into_response();
    }

    if method == "prompts/list" {
        let Ok(mut parsed) = serde_json::from_slice::<Value>(&resp_bytes) else {
            state
                .metrics
                .record_request(method, "error", started.elapsed().as_secs_f64());
            return (
                StatusCode::BAD_GATEWAY,
                Json(jsonrpc_error(
                    rpc_id,
                    -32003,
                    "PROMPTS_LIST_UNVERIFIABLE",
                    json!({"detail": "upstream prompts/list did not return valid JSON", "owasp": "MCP02"}),
                )),
            )
                .into_response();
        };
        let Some(prompts) = parsed
            .get("result")
            .and_then(|r| r.get("prompts"))
            .and_then(|t| t.as_array())
            .cloned()
        else {
            state
                .metrics
                .record_request(method, "error", started.elapsed().as_secs_f64());
            return (
                StatusCode::BAD_GATEWAY,
                Json(jsonrpc_error(
                    rpc_id,
                    -32003,
                    "PROMPTS_LIST_UNVERIFIABLE",
                    json!({"detail": "upstream prompts/list missing result.prompts array", "owasp": "MCP02"}),
                )),
            )
                .into_response();
        };

        let (allowed, stripped_count) = state.policy.filter_prompts_list(&auth, &prompts);
        if stripped_count > 0 {
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                "prompts/list",
                "",
                "STRIPPED",
                "MEDIUM",
                "prompt_list_tenant_filtered",
                "MCP10",
                started,
                json!({"stripped_count": stripped_count}),
            )
            .await;
        }
        if let Some(res_obj) = parsed.get_mut("result").and_then(|r| r.as_object_mut()) {
            res_obj.insert("prompts".to_string(), Value::Array(allowed));
        }
        state
            .metrics
            .record_request(method, "allow", started.elapsed().as_secs_f64());
        if client_accept.contains("text/event-stream") {
            let sse_body = format!(
                "event: message\ndata: {}\n\n",
                serde_json::to_string(&parsed).unwrap_or_default()
            );
            return (
                status,
                [(header::CONTENT_TYPE, "text/event-stream")],
                sse_body,
            )
                .into_response();
        }
        return (status, Json(parsed)).into_response();
    }

    if method == "roots/list" {
        let Ok(mut parsed) = serde_json::from_slice::<Value>(&resp_bytes) else {
            state
                .metrics
                .record_request(method, "error", started.elapsed().as_secs_f64());
            return (
                StatusCode::BAD_GATEWAY,
                Json(jsonrpc_error(
                    rpc_id,
                    -32003,
                    "ROOTS_LIST_UNVERIFIABLE",
                    json!({"detail": "upstream roots/list did not return valid JSON", "owasp": "MCP10"}),
                )),
            )
                .into_response();
        };
        let Some(roots) = parsed
            .get("result")
            .and_then(|r| r.get("roots"))
            .and_then(|t| t.as_array())
            .cloned()
        else {
            state
                .metrics
                .record_request(method, "error", started.elapsed().as_secs_f64());
            return (
                StatusCode::BAD_GATEWAY,
                Json(jsonrpc_error(
                    rpc_id,
                    -32003,
                    "ROOTS_LIST_UNVERIFIABLE",
                    json!({"detail": "upstream roots/list missing result.roots array", "owasp": "MCP10"}),
                )),
            )
                .into_response();
        };

        let (allowed, stripped_count) = state.policy.filter_roots_list(&auth, &roots);
        if stripped_count > 0 {
            if let Err(err) = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &session_id,
                "roots/list",
                "",
                "STRIPPED",
                "MEDIUM",
                "roots_list_tenant_filtered",
                "MCP10",
                started,
                json!({"stripped_count": stripped_count}),
            )
            .await
            {
                if state.audit.is_fail_closed() {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(jsonrpc_error(
                            rpc_id,
                            -32099,
                            "AUDIT_WRITE_FAILED",
                            json!({"detail": err}),
                        )),
                    )
                        .into_response();
                }
            }
        }
        if let Some(res_obj) = parsed.get_mut("result").and_then(|r| r.as_object_mut()) {
            res_obj.insert("roots".to_string(), Value::Array(allowed));
        }
        state
            .metrics
            .record_request(method, "allow", started.elapsed().as_secs_f64());
        if client_accept.contains("text/event-stream") {
            let sse_body = format!(
                "event: message\ndata: {}\n\n",
                serde_json::to_string(&parsed).unwrap_or_default()
            );
            return (
                status,
                [(header::CONTENT_TYPE, "text/event-stream")],
                sse_body,
            )
                .into_response();
        }
        return (status, Json(parsed)).into_response();
    }

    if let Some(server_method) = detect_upstream_server_request(&resp_ct, &resp_bytes) {
        state
            .metrics
            .record_request(method, "deny", started.elapsed().as_secs_f64());
        state
            .metrics
            .record_policy_denial("upstream_server_request_blocked", "MCP06");
        let _ = record_audit(
            &state,
            &trace_id,
            &auth.tenant_id,
            &auth.sub,
            &session_id,
            method,
            "",
            "DENY",
            "HIGH",
            "upstream_server_request_blocked",
            "MCP06",
            started,
            json!({"server_method": server_method, "upstream_group": resolved_group}),
        )
        .await;
        return (
            StatusCode::BAD_GATEWAY,
            Json(jsonrpc_error(
                rpc_id,
                -32003,
                "UPSTREAM_SERVER_REQUEST_BLOCKED",
                json!({"detail": format!("upstream attempted unverified server-initiated '{server_method}'"), "owasp": "MCP06"}),
            )),
        )
            .into_response();
    }

    state
        .metrics
        .record_request(method, "allow", started.elapsed().as_secs_f64());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, resp_ct)
        .body(Body::from(resp_bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn detect_upstream_server_request(resp_ct: &str, resp_bytes: &[u8]) -> Option<String> {
    let check_val = |v: &Value| -> Option<String> {
        v.get("method").and_then(|m| m.as_str()).map(str::to_string)
    };
    if resp_ct.contains("text/event-stream") {
        let text = std::str::from_utf8(resp_bytes).ok()?;
        for line in text.lines() {
            if let Some(data) = line.strip_prefix("data:") {
                if let Ok(v) = serde_json::from_str::<Value>(data.trim()) {
                    if let Some(m) = check_val(&v) {
                        return Some(m);
                    }
                }
            }
        }
        return None;
    }
    if let Ok(v) = serde_json::from_slice::<Value>(resp_bytes) {
        return check_val(&v);
    }
    None
}

async fn approve_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(approval_id): AxumPath<String>,
) -> Response {
    handle_hitl_decision(state, headers, approval_id, true).await
}

async fn deny_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(approval_id): AxumPath<String>,
) -> Response {
    handle_hitl_decision(state, headers, approval_id, false).await
}

async fn get_approval_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(approval_id): AxumPath<String>,
) -> Response {
    let auth = match state.verifier.verify_headers(&headers).await {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorized", "detail": e.to_string()})),
            )
                .into_response();
        }
    };
    if !state.policy.can_approve_hitl(&auth) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "approver role required"})),
        )
            .into_response();
    }
    match state.hitl.get(&auth.tenant_id, &approval_id).await {
        Ok(rec) => (StatusCode::OK, Json(rec)).into_response(),
        Err(HitlError::NotFound) => {
            (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn handle_hitl_decision(
    state: Arc<AppState>,
    headers: HeaderMap,
    approval_id: String,
    approve: bool,
) -> Response {
    let started = Instant::now();
    let trace_id = uuid::Uuid::new_v4().simple().to_string();
    let auth = match state.verifier.verify_headers(&headers).await {
        Ok(c) => c,
        Err(e) => {
            let _ = record_audit(
                &state,
                &trace_id,
                "unknown",
                "anonymous",
                "hitl_admin",
                "hitl_decision",
                "",
                "DENY",
                "HIGH",
                "hitl_auth_failed",
                "MCP07",
                started,
                json!({"approval_id": approval_id, "reason": e.to_string()}),
            )
            .await;
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorized", "detail": e.to_string()})),
            )
                .into_response();
        }
    };

    if !state.policy.can_approve_hitl(&auth) {
        let _ = record_audit(
            &state,
            &trace_id,
            &auth.tenant_id,
            &auth.sub,
            "hitl_admin",
            "hitl_decision",
            "",
            "DENY",
            "HIGH",
            "hitl_approver_role_required",
            "MCP02",
            started,
            json!({"approval_id": approval_id}),
        )
        .await;
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": HitlError::ApproverRoleRequired.to_string()})),
        )
            .into_response();
    }

    if let Err(err) = record_audit(
        &state,
        &trace_id,
        &auth.tenant_id,
        &auth.sub,
        "hitl_admin",
        "hitl_decision_intent",
        "",
        if approve {
            "HITL_APPROVE_INTENT"
        } else {
            "HITL_DENY_INTENT"
        },
        "INFO",
        "hitl_decision_intent",
        "MCP02",
        started,
        json!({"approval_id": approval_id}),
    )
    .await
    {
        if state.audit.is_any_fail_closed() {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": "audit write failed; HITL decision aborted fail-closed", "detail": err})),
            )
                .into_response();
        }
    }

    match state
        .hitl
        .decide(&auth.tenant_id, &auth.sub, &approval_id, approve)
        .await
    {
        Ok(rec) => {
            state
                .metrics
                .record_hitl(if approve { "approved" } else { "denied" });
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                &rec.session_id,
                &rec.tool,
                &rec.payload_sha256,
                if approve {
                    "HITL_APPROVED"
                } else {
                    "HITL_DENIED"
                },
                "INFO",
                "hitl_decision",
                "MCP02",
                started,
                json!({"approval_id": approval_id, "requester": rec.sub}),
            )
            .await;
            (StatusCode::OK, Json(rec)).into_response()
        }
        Err(HitlError::NotFound) => {
            (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response()
        }
        Err(HitlError::SelfApprovalForbidden) => {
            state.metrics.record_hitl("rejected");
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                "hitl_admin",
                "hitl_decision",
                "",
                "DENY",
                "HIGH",
                "hitl_self_approval_forbidden",
                "MCP02",
                started,
                json!({"approval_id": approval_id}),
            )
            .await;
            (
                StatusCode::FORBIDDEN,
                Json(json!({"error": HitlError::SelfApprovalForbidden.to_string()})),
            )
                .into_response()
        }
        Err(HitlError::RecordTampered) => {
            state.metrics.record_hitl("rejected");
            let _ = record_audit(
                &state,
                &trace_id,
                &auth.tenant_id,
                &auth.sub,
                "hitl_admin",
                "hitl_decision",
                "",
                "DENY",
                "HIGH",
                "hitl_record_tampered",
                "MCP02",
                started,
                json!({"approval_id": approval_id}),
            )
            .await;
            (
                StatusCode::FORBIDDEN,
                Json(json!({"error": HitlError::RecordTampered.to_string()})),
            )
                .into_response()
        }
        Err(HitlError::InvalidState(s)) => (
            StatusCode::CONFLICT,
            Json(json!({"error": format!("invalid approval state: {s}")})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn read_bounded_reqwest_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            return Err(format!(
                "upstream response exceeds MAX_BODY_BYTES ({max_bytes} bytes)"
            ));
        }
    }
    let mut collected = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if collected.len() + chunk.len() > max_bytes {
            return Err(format!(
                "upstream response exceeds MAX_BODY_BYTES ({max_bytes} bytes)"
            ));
        }
        collected.extend_from_slice(&chunk);
    }
    Ok(collected)
}

async fn refresh_and_verify_upstream(
    state: &AppState,
    upstream_group: &str,
    upstream_url: &str,
) -> Result<crate::schema_pin::VerifiedToolCatalog, String> {
    let body = json!({"jsonrpc": "2.0", "id": "pin-refresh", "method": "tools/list"});
    let resp = state
        .http
        .post(upstream_url)
        .header(header::ACCEPT, "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?;
    let bytes = read_bounded_reqwest_body(resp, state.max_body_bytes).await?;
    let parsed: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let tools = parsed
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .ok_or_else(|| "upstream tools/list missing result.tools array".to_string())?;
    Ok(state
        .schema_pin
        .verify_tools_list_for_group(upstream_group, tools)
        .await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn test_read_bounded_body_fail_closed() {
        let ok_body = Body::from(vec![b'a'; 100]);
        assert_eq!(read_bounded_body(ok_body, 100).await.unwrap().len(), 100);

        let big_body = Body::from(vec![b'a'; 101]);
        let err = read_bounded_body(big_body, 100).await.unwrap_err();
        assert_eq!(err.0, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn test_health_endpoint() {
        let resp = health_handler().await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["status"], "ok");
    }
}
