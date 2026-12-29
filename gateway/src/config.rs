use std::env;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing or empty required environment variable: {0}")]
    MissingEnv(&'static str),
    #[error("invalid integer for {0}: {1}")]
    InvalidInt(&'static str, String),
}

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub bind_addr: String,
    pub upstream_mcp_url: String,
    pub oidc_jwks_url: String,
    pub oidc_issuer: String,
    pub oidc_audience: String,
    pub redis_url: String,
    pub policy_path: String,
    pub tools_lock_path: String,
    pub audit_log_path: String,
    pub audit_hmac_secret: String,
    pub hitl_hmac_secret: String,
    pub otlp_http_endpoint: Option<String>,
    pub otlp_stdout: bool,
    pub cors_allowed_origins: Vec<String>,
    pub metrics_bearer_token: Option<String>,
    pub max_body_bytes: usize,
    pub schema_verify_ttl_ms: u64,
    pub jwks_cache_ttl_secs: u64,
    pub jwks_refresh_cooldown_secs: u64,
    pub audit_fail_closed: bool,
    pub instance_id: String,
}

impl GatewayConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let audit_hmac_secret = env::var("AUDIT_HMAC_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or(ConfigError::MissingEnv("AUDIT_HMAC_SECRET"))?;

        let hitl_hmac_secret = env::var("HITL_HMAC_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or(ConfigError::MissingEnv("HITL_HMAC_SECRET"))?;

        let max_body_bytes = parse_u64_env("MAX_BODY_BYTES", 262_144)? as usize;
        let schema_verify_ttl_ms = parse_u64_env("SCHEMA_VERIFY_TTL_MS", 250)?;
        let jwks_cache_ttl_secs = parse_u64_env("JWKS_CACHE_TTL_SECS", 300)?;
        let jwks_refresh_cooldown_secs = parse_u64_env("JWKS_REFRESH_COOLDOWN_SECS", 10)?;

        let audit_fail_closed = env::var("AUDIT_FAIL_CLOSED")
            .ok()
            .map(|s| !matches!(s.trim().to_ascii_lowercase().as_str(), "false" | "0" | "no"))
            .unwrap_or(true);

        let otlp_http_endpoint = env::var("OTLP_HTTP_ENDPOINT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let otlp_stdout = env::var("OTLP_STDOUT")
            .ok()
            .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
            .unwrap_or(false);

        let cors_allowed_origins = env::var("CORS_ALLOWED_ORIGINS")
            .ok()
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|o| !o.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let metrics_bearer_token = env::var("METRICS_BEARER_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let instance_id = env_or(
            "GATEWAY_INSTANCE_ID",
            &uuid::Uuid::new_v4().simple().to_string(),
        );

        Ok(Self {
            bind_addr: env_or("BIND_ADDR", "0.0.0.0:8080"),
            upstream_mcp_url: env_or("UPSTREAM_MCP_URL", "http://127.0.0.1:8082/mcp"),
            oidc_jwks_url: env_or(
                "OIDC_JWKS_URL",
                "http://127.0.0.1:8081/.well-known/jwks.json",
            ),
            oidc_issuer: env_or("OIDC_ISSUER", "http://mock-oidc:8081"),
            oidc_audience: env_or("OIDC_AUDIENCE", "agent-guard-mcp"),
            redis_url: env_or("REDIS_URL", "redis://127.0.0.1:6379"),
            policy_path: env_or("POLICY_PATH", "../policies/default.yaml"),
            tools_lock_path: env_or("TOOLS_LOCK_PATH", "../policies/tools.lock.json"),
            audit_log_path: env_or("AUDIT_LOG_PATH", "./audit-data/audit.jsonl"),
            audit_hmac_secret,
            hitl_hmac_secret,
            otlp_http_endpoint,
            otlp_stdout,
            cors_allowed_origins,
            metrics_bearer_token,
            max_body_bytes,
            schema_verify_ttl_ms,
            jwks_cache_ttl_secs,
            jwks_refresh_cooldown_secs,
            audit_fail_closed,
            instance_id,
        })
    }
}

fn parse_u64_env(key: &'static str, default: u64) -> Result<u64, ConfigError> {
    match env::var(key) {
        Ok(v) if !v.trim().is_empty() => v
            .trim()
            .parse::<u64>()
            .map_err(|_| ConfigError::InvalidInt(key, v)),
        _ => Ok(default),
    }
}

fn env_or(key: &'static str, default: &str) -> String {
    env::var(key)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}
