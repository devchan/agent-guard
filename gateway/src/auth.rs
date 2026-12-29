use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("missing Authorization Bearer token")]
    MissingToken,
    #[error("invalid Authorization header format")]
    InvalidHeader,
    #[error("invalid or unsupported JWT header: {0}")]
    InvalidJwtHeader(String),
    #[error("unknown key id (kid) in JWKS")]
    UnknownKid,
    #[error("token verification failed: {0}")]
    VerificationFailed(String),
    #[error("missing required tenant, subject, or mcp:tools scope claim")]
    MissingClaims,
    #[error("failed to fetch JWKS: {0}")]
    JwksFetch(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthContext {
    pub sub: String,
    pub tenant_id: String,
    pub roles: Vec<String>,
    pub scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
    tenant_id: String,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    scopes: Vec<String>,
    #[allow(dead_code)]
    exp: usize,
    #[allow(dead_code)]
    iss: String,
    #[allow(dead_code)]
    aud: serde_json::Value,
}

struct JwksCache {
    keys: HashMap<String, DecodingKey>,
    fetched_at: Option<Instant>,
    last_attempt_at: Option<Instant>,
    static_mode: bool,
}

#[derive(Clone)]
pub struct JwksVerifier {
    jwks_url: String,
    issuer: String,
    audience: String,
    http: reqwest::Client,
    cache: Arc<RwLock<JwksCache>>,
    refresh_lock: Arc<Mutex<()>>,
    cache_ttl: Duration,
    refresh_cooldown: Duration,
}

impl JwksVerifier {
    pub fn new(
        jwks_url: String,
        issuer: String,
        audience: String,
        cache_ttl_secs: u64,
        refresh_cooldown_secs: u64,
    ) -> Self {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            jwks_url,
            issuer,
            audience,
            http,
            cache: Arc::new(RwLock::new(JwksCache {
                keys: HashMap::new(),
                fetched_at: None,
                last_attempt_at: None,
                static_mode: false,
            })),
            refresh_lock: Arc::new(Mutex::new(())),
            cache_ttl: Duration::from_secs(cache_ttl_secs),
            refresh_cooldown: Duration::from_secs(refresh_cooldown_secs),
        }
    }

    pub fn from_static_keys(
        issuer: String,
        audience: String,
        keys: HashMap<String, DecodingKey>,
    ) -> Self {
        Self {
            jwks_url: String::new(),
            issuer,
            audience,
            http: reqwest::Client::new(),
            cache: Arc::new(RwLock::new(JwksCache {
                keys,
                fetched_at: Some(Instant::now()),
                last_attempt_at: Some(Instant::now()),
                static_mode: true,
            })),
            refresh_lock: Arc::new(Mutex::new(())),
            cache_ttl: Duration::from_secs(300),
            refresh_cooldown: Duration::from_secs(10),
        }
    }

    pub async fn refresh_jwks(&self) -> Result<(), AuthError> {
        let _single_flight = self.refresh_lock.lock().await;
        self.refresh_jwks_locked(false).await
    }

    async fn refresh_jwks_locked(&self, honor_cooldown: bool) -> Result<(), AuthError> {
        if self.jwks_url.is_empty() {
            return Ok(());
        }
        {
            let guard = self.cache.read().await;
            if guard.static_mode {
                return Ok(());
            }
            if honor_cooldown {
                if let Some(last) = guard.last_attempt_at {
                    if last.elapsed() < self.refresh_cooldown {
                        return Err(AuthError::UnknownKid);
                    }
                }
            }
        }

        {
            let mut guard = self.cache.write().await;
            guard.last_attempt_at = Some(Instant::now());
        }

        let jwk_set: JwkSet = self
            .http
            .get(&self.jwks_url)
            .send()
            .await
            .map_err(|e| AuthError::JwksFetch(e.to_string()))?
            .error_for_status()
            .map_err(|e| AuthError::JwksFetch(e.to_string()))?
            .json()
            .await
            .map_err(|e| AuthError::JwksFetch(e.to_string()))?;

        let mut map = HashMap::new();
        for jwk in jwk_set.keys {
            if let Some(kid) = jwk.common.key_id.clone() {
                let key = DecodingKey::from_jwk(&jwk)
                    .map_err(|e| AuthError::JwksFetch(format!("bad JWK {kid}: {e}")))?;
                map.insert(kid, key);
            }
        }

        let mut guard = self.cache.write().await;
        guard.keys = map;
        guard.fetched_at = Some(Instant::now());
        Ok(())
    }

    async fn get_key(&self, kid: &str) -> Result<DecodingKey, AuthError> {
        let (cached_key, expired, stale_hard, static_mode) = {
            let guard = self.cache.read().await;
            let key = guard.keys.get(kid).cloned();
            let elapsed = guard.fetched_at.map(|t| t.elapsed());
            let expired = elapsed.is_none_or(|d| d > self.cache_ttl);
            let stale_hard = elapsed.is_some_and(|d| d > self.cache_ttl.saturating_mul(2));
            (key, expired, stale_hard, guard.static_mode)
        };

        if !static_mode && (cached_key.is_none() || expired) {
            let _single_flight = self.refresh_lock.lock().await;
            let honor_cooldown = cached_key.is_none() && !expired;
            if let Err(err) = self.refresh_jwks_locked(honor_cooldown).await {
                if cached_key.is_none() || stale_hard {
                    return Err(err);
                }
            }
        }

        let guard = self.cache.read().await;
        guard.keys.get(kid).cloned().ok_or(AuthError::UnknownKid)
    }

    pub async fn verify_headers(&self, headers: &HeaderMap) -> Result<AuthContext, AuthError> {
        let auth_val = headers
            .get(axum::http::header::AUTHORIZATION)
            .ok_or(AuthError::MissingToken)?
            .to_str()
            .map_err(|_| AuthError::InvalidHeader)?;

        let token = auth_val
            .strip_prefix("Bearer ")
            .or_else(|| auth_val.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(AuthError::InvalidHeader)?;

        self.verify_token(token).await
    }

    pub async fn verify_token(&self, token: &str) -> Result<AuthContext, AuthError> {
        let header =
            decode_header(token).map_err(|e| AuthError::InvalidJwtHeader(e.to_string()))?;

        if header.alg != Algorithm::RS256 {
            return Err(AuthError::InvalidJwtHeader(format!(
                "unsupported alg {:?}, only RS256 allowed",
                header.alg
            )));
        }

        let kid = header
            .kid
            .ok_or_else(|| AuthError::InvalidJwtHeader("missing kid".to_string()))?;

        let decoding_key = self.get_key(&kid).await?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

        let token_data = decode::<Claims>(token, &decoding_key, &validation)
            .map_err(|e| AuthError::VerificationFailed(e.to_string()))?;

        let claims = token_data.claims;
        if claims.sub.trim().is_empty()
            || claims.tenant_id.trim().is_empty()
            || !claims.scopes.iter().any(|s| s == "mcp:tools")
        {
            return Err(AuthError::MissingClaims);
        }

        Ok(AuthContext {
            sub: claims.sub,
            tenant_id: claims.tenant_id,
            roles: claims.roles,
            scopes: claims.scopes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::json;
    use std::process::Command;

    fn generate_rsa_pem_pair() -> (String, String) {
        let dir = std::env::temp_dir().join(format!("ag-auth-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let priv_path = dir.join("priv.pem");
        let pub_path = dir.join("pub.pem");

        let status = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
                priv_path.to_str().unwrap(),
            ])
            .status()
            .expect("openssl genpkey");
        assert!(status.success());

        let status2 = Command::new("openssl")
            .args([
                "rsa",
                "-pubout",
                "-in",
                priv_path.to_str().unwrap(),
                "-out",
                pub_path.to_str().unwrap(),
            ])
            .status()
            .expect("openssl rsa -pubout");
        assert!(status2.success());

        let priv_pem = std::fs::read_to_string(&priv_path).unwrap();
        let pub_pem = std::fs::read_to_string(&pub_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        (priv_pem, pub_pem)
    }

    #[tokio::test]
    async fn test_jwt_verification_variants() {
        let (priv_pem, pub_pem) = generate_rsa_pem_pair();
        let mut keys = HashMap::new();
        keys.insert(
            "kid-1".to_string(),
            DecodingKey::from_rsa_pem(pub_pem.as_bytes()).unwrap(),
        );
        let verifier = JwksVerifier::from_static_keys(
            "http://mock-oidc:8081".to_string(),
            "agent-guard-mcp".to_string(),
            keys,
        );

        let now = chrono::Utc::now().timestamp();
        let enc = EncodingKey::from_rsa_pem(priv_pem.as_bytes()).unwrap();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("kid-1".to_string());

        let valid_claims = json!({
            "sub": "alice@acme-a.com",
            "tenant_id": "tenant-a",
            "roles": ["analyst"],
            "scopes": ["mcp:tools"],
            "iss": "http://mock-oidc:8081",
            "aud": "agent-guard-mcp",
            "exp": now + 300
        });
        let valid_tok = encode(&header, &valid_claims, &enc).unwrap();
        let ctx = verifier.verify_token(&valid_tok).await.unwrap();
        assert_eq!(ctx.tenant_id, "tenant-a");
        assert_eq!(ctx.sub, "alice@acme-a.com");

        // Future nbf rejected
        let nbf_claims = json!({
            "sub": "alice@acme-a.com",
            "tenant_id": "tenant-a",
            "scopes": ["mcp:tools"],
            "iss": "http://mock-oidc:8081",
            "aud": "agent-guard-mcp",
            "nbf": now + 120,
            "exp": now + 300
        });
        let nbf_tok = encode(&header, &nbf_claims, &enc).unwrap();
        assert!(verifier.verify_token(&nbf_tok).await.is_err());

        // Missing mcp:tools scope rejected
        let no_scope_claims = json!({
            "sub": "alice@acme-a.com",
            "tenant_id": "tenant-a",
            "scopes": ["read:only"],
            "iss": "http://mock-oidc:8081",
            "aud": "agent-guard-mcp",
            "exp": now + 300
        });
        let no_scope_tok = encode(&header, &no_scope_claims, &enc).unwrap();
        assert!(matches!(
            verifier.verify_token(&no_scope_tok).await,
            Err(AuthError::MissingClaims)
        ));

        let exp_claims = json!({
            "sub": "alice@acme-a.com",
            "tenant_id": "tenant-a",
            "scopes": ["mcp:tools"],
            "iss": "http://mock-oidc:8081",
            "aud": "agent-guard-mcp",
            "exp": now - 10
        });
        let exp_tok = encode(&header, &exp_claims, &enc).unwrap();
        assert!(verifier.verify_token(&exp_tok).await.is_err());

        let bad_aud = json!({
            "sub": "alice@acme-a.com",
            "tenant_id": "tenant-a",
            "scopes": ["mcp:tools"],
            "iss": "http://mock-oidc:8081",
            "aud": "wrong-aud",
            "exp": now + 300
        });
        let bad_aud_tok = encode(&header, &bad_aud, &enc).unwrap();
        assert!(verifier.verify_token(&bad_aud_tok).await.is_err());

        let mut hs_header = Header::new(Algorithm::HS256);
        hs_header.kid = Some("kid-1".to_string());
        let hs_tok = encode(
            &hs_header,
            &valid_claims,
            &EncodingKey::from_secret(b"secret"),
        )
        .unwrap();
        assert!(verifier.verify_token(&hs_tok).await.is_err());

        assert!(matches!(
            verifier.verify_headers(&HeaderMap::new()).await,
            Err(AuthError::MissingToken)
        ));
    }
}
