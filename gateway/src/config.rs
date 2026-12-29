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
    pub otlp_http_endpoint: Option<String>,
    pub max_body_bytes: usize,
    pub schema_verify_ttl_ms: u64,
}

impl GatewayConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let audit_hmac_secret = env::var("AUDIT_HMAC_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or(ConfigError::MissingEnv("AUDIT_HMAC_SECRET"))?;

        let max_body_bytes = match env::var("MAX_BODY_BYTES") {
            Ok(v) if !v.trim().is_empty() => v
                .parse::<usize>()
                .map_err(|_| ConfigError::InvalidInt("MAX_BODY_BYTES", v))?,
            _ => 262_144,
        };

        let schema_verify_ttl_ms = match env::var("SCHEMA_VERIFY_TTL_MS") {
            Ok(v) if !v.trim().is_empty() => v
                .parse::<u64>()
                .map_err(|_| ConfigError::InvalidInt("SCHEMA_VERIFY_TTL_MS", v))?,
            _ => 250,
        };

        let otlp_http_endpoint = env::var("OTLP_HTTP_ENDPOINT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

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
            otlp_http_endpoint,
            max_body_bytes,
            schema_verify_ttl_ms,
        })
    }
}

fn env_or(key: &'static str, default: &str) -> String {
    env::var(key)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}
