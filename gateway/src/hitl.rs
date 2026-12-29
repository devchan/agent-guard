use std::sync::Arc;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;

use crate::circuit_breaker::{StateError, StateStore};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum HitlError {
    #[error("state store error: {0}")]
    State(#[from] StateError),
    #[error("approval record not found or expired")]
    NotFound,
    #[error("invalid approval signature")]
    InvalidSignature,
    #[error("approval payload mismatch (approve-and-swap blocked)")]
    PayloadMismatch,
    #[error("approval already consumed or denied")]
    InvalidState(String),
    #[error("self-approval forbidden (four-eyes principle)")]
    SelfApprovalForbidden,
    #[error("insufficient role: approver role required")]
    ApproverRoleRequired,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Consumed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub approval_id: String,
    pub tenant_id: String,
    pub sub: String,
    pub session_id: String,
    pub tool: String,
    pub payload_sha256: String,
    pub status: ApprovalStatus,
    pub created_at: String,
    pub decided_by: Option<String>,
    pub decided_at: Option<String>,
}

#[derive(Clone)]
pub struct HitlGate {
    store: Arc<dyn StateStore>,
    hmac_secret: Vec<u8>,
    ttl_seconds: u64,
}

impl HitlGate {
    pub fn new(store: Arc<dyn StateStore>, hmac_secret: String, ttl_seconds: u64) -> Self {
        Self {
            store,
            hmac_secret: hmac_secret.into_bytes(),
            ttl_seconds,
        }
    }

    pub fn ttl_seconds(&self) -> u64 {
        self.ttl_seconds
    }

    fn sign_id(&self, tenant_id: &str, raw_uuid: &str, payload_sha256: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.hmac_secret).expect("HMAC accepts any key size");
        mac.update(format!("{tenant_id}:{raw_uuid}:{payload_sha256}").as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        format!("{raw_uuid}.{}", &sig[..32])
    }

    fn verify_id_signature(
        &self,
        approval_id: &str,
        tenant_id: &str,
        payload_sha256: &str,
    ) -> Result<(), HitlError> {
        let Some((raw_uuid, _sig)) = approval_id.split_once('.') else {
            return Err(HitlError::InvalidSignature);
        };
        let expected = self.sign_id(tenant_id, raw_uuid, payload_sha256);
        if expected.len() != approval_id.len() {
            return Err(HitlError::InvalidSignature);
        }
        let diff = expected
            .as_bytes()
            .iter()
            .zip(approval_id.as_bytes().iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff != 0 {
            return Err(HitlError::InvalidSignature);
        }
        Ok(())
    }

    fn redis_key(tenant_id: &str, approval_id: &str) -> String {
        format!("ag:{tenant_id}:hitl:{approval_id}")
    }

    pub async fn create_pending(
        &self,
        tenant_id: &str,
        sub: &str,
        session_id: &str,
        tool: &str,
        payload_sha256: &str,
    ) -> Result<ApprovalRecord, HitlError> {
        let raw_uuid = uuid::Uuid::new_v4().to_string();
        let approval_id = self.sign_id(tenant_id, &raw_uuid, payload_sha256);
        let record = ApprovalRecord {
            approval_id: approval_id.clone(),
            tenant_id: tenant_id.to_string(),
            sub: sub.to_string(),
            session_id: session_id.to_string(),
            tool: tool.to_string(),
            payload_sha256: payload_sha256.to_string(),
            status: ApprovalStatus::Pending,
            created_at: chrono::Utc::now().to_rfc3339(),
            decided_by: None,
            decided_at: None,
        };
        let serialized = serde_json::to_string(&record)
            .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;
        self.store
            .set_ex(
                &Self::redis_key(tenant_id, &approval_id),
                &serialized,
                self.ttl_seconds,
            )
            .await?;
        Ok(record)
    }

    pub async fn verify_and_consume(
        &self,
        tenant_id: &str,
        requester_sub: &str,
        approval_id: &str,
        payload_sha256: &str,
    ) -> Result<ApprovalRecord, HitlError> {
        self.verify_id_signature(approval_id, tenant_id, payload_sha256)?;
        let key = Self::redis_key(tenant_id, approval_id);
        let raw = self.store.get_str(&key).await?.ok_or(HitlError::NotFound)?;
        let mut record: ApprovalRecord =
            serde_json::from_str(&raw).map_err(|e| StateError::StoreUnavailable(e.to_string()))?;

        if record.tenant_id != tenant_id || record.sub != requester_sub {
            return Err(HitlError::NotFound);
        }
        if record.payload_sha256 != payload_sha256 {
            return Err(HitlError::PayloadMismatch);
        }
        if record.status != ApprovalStatus::Approved {
            return Err(HitlError::InvalidState(format!("{:?}", record.status)));
        }

        record.status = ApprovalStatus::Consumed;
        let updated = serde_json::to_string(&record)
            .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;
        let swapped = self
            .store
            .compare_and_set_ex(&key, &raw, &updated, 60)
            .await?;
        if !swapped {
            return Err(HitlError::InvalidState(
                "concurrent approval consumption".to_string(),
            ));
        }
        Ok(record)
    }

    pub async fn decide(
        &self,
        tenant_id: &str,
        approver_sub: &str,
        approval_id: &str,
        approve: bool,
    ) -> Result<ApprovalRecord, HitlError> {
        let key = Self::redis_key(tenant_id, approval_id);
        let raw = self.store.get_str(&key).await?.ok_or(HitlError::NotFound)?;
        let mut record: ApprovalRecord =
            serde_json::from_str(&raw).map_err(|e| StateError::StoreUnavailable(e.to_string()))?;

        if record.tenant_id != tenant_id {
            return Err(HitlError::NotFound);
        }
        if approve && record.sub == approver_sub {
            return Err(HitlError::SelfApprovalForbidden);
        }
        if record.status != ApprovalStatus::Pending {
            return Err(HitlError::InvalidState(format!("{:?}", record.status)));
        }

        record.status = if approve {
            ApprovalStatus::Approved
        } else {
            ApprovalStatus::Denied
        };
        record.decided_by = Some(approver_sub.to_string());
        record.decided_at = Some(chrono::Utc::now().to_rfc3339());

        let updated = serde_json::to_string(&record)
            .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;
        self.store.set_ex(&key, &updated, self.ttl_seconds).await?;
        Ok(record)
    }

    pub async fn get(
        &self,
        tenant_id: &str,
        approval_id: &str,
    ) -> Result<ApprovalRecord, HitlError> {
        let key = Self::redis_key(tenant_id, approval_id);
        let raw = self.store.get_str(&key).await?.ok_or(HitlError::NotFound)?;
        Ok(serde_json::from_str(&raw).map_err(|e| StateError::StoreUnavailable(e.to_string()))?)
    }
}
