use std::collections::HashMap;
use std::env;
use std::fmt;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing or empty required environment variable: {0}")]
    MissingEnv(&'static str),
    #[error("invalid integer for {0}: {1}")]
    InvalidInt(&'static str, String),
    #[error("invalid boolean for {0}: {1}")]
    InvalidBool(&'static str, String),
    #[error("invalid JSON for {0}: {1}")]
    InvalidJson(&'static str, String),
}

#[derive(Clone)]
pub struct GatewayConfig {
    pub bind_addr: String,
    pub upstream_mcp_url: String,
    pub upstream_mcp_routes: HashMap<String, String>,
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
    pub metrics_bind_addr: Option<String>,
    pub metrics_allow_unauthenticated: bool,
    pub audit_sink_url: Option<String>,
    pub audit_sink_bearer_token: Option<String>,
    pub audit_sink_fail_closed: bool,
    pub max_body_bytes: usize,
    pub schema_verify_ttl_ms: u64,
    pub jwks_cache_ttl_secs: u64,
    pub jwks_refresh_cooldown_secs: u64,
    pub audit_fail_closed: bool,
    pub instance_id: String,
}

impl fmt::Debug for GatewayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayConfig")
            .field("bind_addr", &self.bind_addr)
            .field("upstream_mcp_url", &self.upstream_mcp_url)
            .field("upstream_mcp_routes", &self.upstream_mcp_routes)
            .field("oidc_jwks_url", &self.oidc_jwks_url)
            .field("oidc_issuer", &self.oidc_issuer)
            .field("oidc_audience", &self.oidc_audience)
            .field("redis_url", &redact_url_secret(&self.redis_url))
            .field("policy_path", &self.policy_path)
            .field("tools_lock_path", &self.tools_lock_path)
            .field("audit_log_path", &self.audit_log_path)
            .field("audit_hmac_secret", &"[REDACTED]")
            .field("hitl_hmac_secret", &"[REDACTED]")
            .field("otlp_http_endpoint", &self.otlp_http_endpoint)
            .field("otlp_stdout", &self.otlp_stdout)
            .field("cors_allowed_origins", &self.cors_allowed_origins)
            .field(
                "metrics_bearer_token",
                &self.metrics_bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("metrics_bind_addr", &self.metrics_bind_addr)
            .field(
                "metrics_allow_unauthenticated",
                &self.metrics_allow_unauthenticated,
            )
            .field("audit_sink_url", &self.audit_sink_url)
            .field(
                "audit_sink_bearer_token",
                &self.audit_sink_bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("audit_sink_fail_closed", &self.audit_sink_fail_closed)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("schema_verify_ttl_ms", &self.schema_verify_ttl_ms)
            .field("jwks_cache_ttl_secs", &self.jwks_cache_ttl_secs)
            .field(
                "jwks_refresh_cooldown_secs",
                &self.jwks_refresh_cooldown_secs,
            )
            .field("audit_fail_closed", &self.audit_fail_closed)
            .field("instance_id", &self.instance_id)
            .finish()
    }
}

fn redact_url_secret(url: &str) -> String {
    if let Some((scheme_user, rest)) = url.split_once('@') {
        if let Some((scheme, _)) = scheme_user.split_once("://") {
            return format!("{scheme}://[REDACTED]@{rest}");
        }
        return format!("[REDACTED]@{rest}");
    }
    url.to_string()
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

        let audit_fail_closed = parse_bool_env("AUDIT_FAIL_CLOSED", true)?;
        let otlp_stdout = parse_bool_env("OTLP_STDOUT", false)?;
        let metrics_allow_unauthenticated = parse_bool_env("METRICS_ALLOW_UNAUTHENTICATED", false)?;

        let otlp_http_endpoint = opt_env("OTLP_HTTP_ENDPOINT");
        let metrics_bearer_token = opt_env("METRICS_BEARER_TOKEN");
        let metrics_bind_addr = opt_env("METRICS_BIND_ADDR");
        let audit_sink_url = opt_env("AUDIT_SINK_URL");
        let audit_sink_bearer_token = opt_env("AUDIT_SINK_BEARER_TOKEN");
        let audit_sink_fail_closed =
            parse_bool_env("AUDIT_SINK_FAIL_CLOSED", audit_sink_url.is_some())?;
        if audit_sink_fail_closed && audit_sink_url.is_none() {
            return Err(ConfigError::MissingEnv("AUDIT_SINK_URL"));
        }

        let upstream_mcp_routes = match opt_env("UPSTREAM_MCP_ROUTES") {
            Some(raw) => serde_json::from_str::<HashMap<String, String>>(&raw)
                .map_err(|e| ConfigError::InvalidJson("UPSTREAM_MCP_ROUTES", e.to_string()))?,
            None => HashMap::new(),
        };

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

        let instance_id = env_or(
            "GATEWAY_INSTANCE_ID",
            &uuid::Uuid::new_v4().simple().to_string(),
        );

        Ok(Self {
            bind_addr: env_or("BIND_ADDR", "0.0.0.0:8080"),
            upstream_mcp_url: env_or("UPSTREAM_MCP_URL", "http://127.0.0.1:8082/mcp"),
            upstream_mcp_routes,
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
            metrics_bind_addr,
            metrics_allow_unauthenticated,
            audit_sink_url,
            audit_sink_bearer_token,
            audit_sink_fail_closed,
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

fn parse_bool_env(key: &'static str, default: bool) -> Result<bool, ConfigError> {
    match env::var(key) {
        Ok(s) if !s.trim().is_empty() => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            _ => Err(ConfigError::InvalidBool(key, s)),
        },
        _ => Ok(default),
    }
}

fn opt_env(key: &'static str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_or(key: &'static str, default: &str) -> String {
    env::var(key)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}
