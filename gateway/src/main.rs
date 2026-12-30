use std::sync::Arc;
use std::time::Duration;

use agent_guard_gateway::audit::{AuditLogger, AuditSinkConfig};
use agent_guard_gateway::auth::JwksVerifier;
use agent_guard_gateway::circuit_breaker::{CircuitBreaker, RedisStateStore};
use agent_guard_gateway::config::GatewayConfig;
use agent_guard_gateway::hitl::HitlGate;
use agent_guard_gateway::metrics::MetricsRegistry;
use agent_guard_gateway::policy::PolicyEngine;
use agent_guard_gateway::proxy::{build_metrics_router, build_router, AppState};
use agent_guard_gateway::router::UpstreamRouter;
use agent_guard_gateway::schema_pin::SchemaPinGuard;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = GatewayConfig::from_env()?;
    let verifier = JwksVerifier::new(
        cfg.oidc_jwks_url.clone(),
        cfg.oidc_issuer.clone(),
        cfg.oidc_audience.clone(),
        cfg.jwks_cache_ttl_secs,
        cfg.jwks_refresh_cooldown_secs,
    );
    if let Err(e) = verifier.refresh_jwks().await {
        tracing::warn!(error = %e, "initial JWKS fetch failed; will retry on first request");
    }

    let schema_pin = SchemaPinGuard::from_file(&cfg.tools_lock_path, cfg.schema_verify_ttl_ms)?;
    let policy = PolicyEngine::from_file(&cfg.policy_path)?;
    for tenant_id in policy.tenants_with_sql_tool_missing_allowed_tables() {
        tracing::warn!(
            tenant_id = %tenant_id,
            "tenant can invoke a sql_readonly tool but has no allowed_sql_tables configured; all table queries will be denied fail-closed"
        );
    }
    for tool_name in policy.tools_with_no_inspector() {
        tracing::warn!(
            tool = %tool_name,
            "tool is configured with inspector: none; tool arguments will not undergo content inspection"
        );
    }
    for tenant_id in policy.tenants_with_prompts_missing_allowed_prompts() {
        tracing::warn!(
            tenant_id = %tenant_id,
            "tenant roles grant allowed_prompts but tenant has no allowed_prompts configured; all prompt requests will be denied fail-closed"
        );
    }
    for tenant_id in policy.tenants_with_resources_missing_allowed_uri_prefixes() {
        tracing::warn!(
            tenant_id = %tenant_id,
            "tenant roles grant allowed_resource_uri_prefixes but tenant has no allowed_resource_uri_prefixes configured; all resource reads will be denied fail-closed"
        );
    }
    let max_body_bytes = cfg.max_body_bytes.min(policy.defaults().max_body_bytes);

    let mut merged_routes = policy.configured_upstreams().clone();
    for (k, v) in &cfg.upstream_mcp_routes {
        merged_routes.insert(k.clone(), v.clone());
    }
    let upstream_router = UpstreamRouter::new(cfg.upstream_mcp_url.clone(), merged_routes);

    let store = Arc::new(RedisStateStore::connect(&cfg.redis_url).await?);
    let circuit_breaker = CircuitBreaker::new(store.clone());
    let hitl = HitlGate::new(
        store,
        cfg.hitl_hmac_secret.clone(),
        policy.defaults().hitl_ttl_seconds,
    );
    let audit = AuditLogger::with_sink(
        &cfg.audit_log_path,
        cfg.audit_hmac_secret.clone(),
        cfg.otlp_http_endpoint.clone(),
        cfg.otlp_stdout,
        cfg.instance_id.clone(),
        cfg.audit_fail_closed,
        AuditSinkConfig {
            url: cfg.audit_sink_url.clone(),
            bearer_token: cfg.audit_sink_bearer_token.clone(),
            fail_closed: cfg.audit_sink_fail_closed,
        },
    )?;

    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(15))
        .pool_max_idle_per_host(64)
        .build()?;

    let state = AppState {
        verifier,
        schema_pin,
        policy,
        circuit_breaker,
        hitl,
        audit,
        http,
        upstream_router,
        max_body_bytes,
        cors_allowed_origins: cfg.cors_allowed_origins.clone(),
        metrics: MetricsRegistry::new(),
        metrics_bearer_token: cfg.metrics_bearer_token.clone(),
        metrics_allow_unauthenticated: cfg.metrics_allow_unauthenticated,
    };

    if let Some(metrics_addr) = &cfg.metrics_bind_addr {
        let metrics_listener = TcpListener::bind(metrics_addr).await?;
        let metrics_app = build_metrics_router(Arc::new(state.clone()));
        tracing::info!(metrics_addr = %metrics_addr, "internal metrics listener bound");
        tokio::spawn(async move {
            if let Err(e) = axum::serve(metrics_listener, metrics_app).await {
                tracing::error!(error = %e, "metrics listener exited");
            }
        });
    }

    let app = build_router(state);
    let listener = TcpListener::bind(&cfg.bind_addr).await?;
    tracing::info!(
        bind_addr = %cfg.bind_addr,
        instance_id = %cfg.instance_id,
        "agent-guard gateway listening"
    );
    axum::serve(listener, app).await?;
    Ok(())
}
