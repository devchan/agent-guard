use std::sync::Arc;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use thiserror::Error;

use crate::canonical::canonical_json;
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
    #[error("HITL approval record MAC verification failed")]
    RecordTampered,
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
    #[serde(default)]
    pub record_mac: String,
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
        mac.update(format!("hitl-id:{tenant_id}:{raw_uuid}:{payload_sha256}").as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        format!("{raw_uuid}.{}", &sig[..32])
    }

    fn constant_time_eq(a: &str, b: &str) -> bool {
        if a.len() != b.len() {
            return false;
        }
        a.as_bytes()
            .iter()
            .zip(b.as_bytes().iter())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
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
        if !Self::constant_time_eq(&expected, approval_id) {
            return Err(HitlError::InvalidSignature);
        }
        Ok(())
    }

    fn compute_record_mac(&self, rec: &ApprovalRecord) -> String {
        let payload = json!({
            "approval_id": rec.approval_id,
            "tenant_id": rec.tenant_id,
            "sub": rec.sub,
            "session_id": rec.session_id,
            "tool": rec.tool,
            "payload_sha256": rec.payload_sha256,
            "status": rec.status,
            "created_at": rec.created_at,
            "decided_by": rec.decided_by,
            "decided_at": rec.decided_at,
        });
        let canon = canonical_json(&payload);
        let mut mac =
            HmacSha256::new_from_slice(&self.hmac_secret).expect("HMAC accepts any key size");
        mac.update(b"hitl-rec:");
        mac.update(canon.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn sign_record(&self, rec: &mut ApprovalRecord) {
        rec.record_mac = self.compute_record_mac(rec);
    }

    fn verify_record_mac(&self, rec: &ApprovalRecord) -> Result<(), HitlError> {
        if rec.record_mac.is_empty() {
            return Err(HitlError::RecordTampered);
        }
        let expected = self.compute_record_mac(rec);
        if !Self::constant_time_eq(&expected, &rec.record_mac) {
            return Err(HitlError::RecordTampered);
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
        let mut record = ApprovalRecord {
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
            record_mac: String::new(),
        };
        self.sign_record(&mut record);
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
        self.verify_record_mac(&record)?;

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
        self.sign_record(&mut record);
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
        self.verify_record_mac(&record)?;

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
        self.sign_record(&mut record);

        let updated = serde_json::to_string(&record)
            .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;
        let swapped = self
            .store
            .compare_and_set_ex(&key, &raw, &updated, self.ttl_seconds)
            .await?;
        if !swapped {
            return Err(HitlError::InvalidState(
                "concurrent approval decision".to_string(),
            ));
        }
        Ok(record)
    }

    pub async fn get(
        &self,
        tenant_id: &str,
        approval_id: &str,
    ) -> Result<ApprovalRecord, HitlError> {
        let key = Self::redis_key(tenant_id, approval_id);
        let raw = self.store.get_str(&key).await?.ok_or(HitlError::NotFound)?;
        let record: ApprovalRecord =
            serde_json::from_str(&raw).map_err(|e| StateError::StoreUnavailable(e.to_string()))?;
        self.verify_record_mac(&record)?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit_breaker::BoxFuture;
    use std::collections::HashMap;
    use tokio::sync::Mutex;

    #[derive(Default)]
    struct MockStore(Mutex<HashMap<String, String>>);

    impl StateStore for MockStore {
        fn get_str<'a>(
            &'a self,
            key: &'a str,
        ) -> BoxFuture<'a, Result<Option<String>, StateError>> {
            Box::pin(async move { Ok(self.0.lock().await.get(key).cloned()) })
        }
        fn set_ex<'a>(
            &'a self,
            key: &'a str,
            val: &'a str,
            _ttl: u64,
        ) -> BoxFuture<'a, Result<(), StateError>> {
            Box::pin(async move {
                self.0.lock().await.insert(key.to_string(), val.to_string());
                Ok(())
            })
        }
        fn set_nx_ex<'a>(
            &'a self,
            key: &'a str,
            val: &'a str,
            _ttl: u64,
        ) -> BoxFuture<'a, Result<bool, StateError>> {
            Box::pin(async move {
                let mut g = self.0.lock().await;
                if g.contains_key(key) {
                    Ok(false)
                } else {
                    g.insert(key.to_string(), val.to_string());
                    Ok(true)
                }
            })
        }
        fn compare_and_set_ex<'a>(
            &'a self,
            key: &'a str,
            expected_val: &'a str,
            new_val: &'a str,
            _ttl: u64,
        ) -> BoxFuture<'a, Result<bool, StateError>> {
            Box::pin(async move {
                let mut g = self.0.lock().await;
                match g.get(key) {
                    Some(cur) if cur == expected_val => {
                        g.insert(key.to_string(), new_val.to_string());
                        Ok(true)
                    }
                    _ => Ok(false),
                }
            })
        }
        fn check_rate_limit<'a>(
            &'a self,
            _k: &'a str,
            _n: i64,
            _w: i64,
            _l: u64,
            _m: &'a str,
        ) -> BoxFuture<'a, Result<(bool, u64), StateError>> {
            Box::pin(async { Ok((true, 1)) })
        }
        fn check_loop<'a>(
            &'a self,
            _k: &'a str,
            _h: &'a str,
            _t: u64,
            _ttl: u64,
        ) -> BoxFuture<'a, Result<(bool, u64), StateError>> {
            Box::pin(async { Ok((true, 1)) })
        }
        fn check_budget<'a>(
            &'a self,
            _k: &'a str,
            _c: u64,
            _b: u64,
            _ttl: u64,
        ) -> BoxFuture<'a, Result<(bool, u64), StateError>> {
            Box::pin(async { Ok((true, 1)) })
        }
        fn check_all_atomic<'a>(
            &'a self,
            _keys: [&'a str; 5],
            _now_ms: i64,
            _window_ms: i64,
            _limits: crate::circuit_breaker::CircuitLimits,
            _member: &'a str,
            _call_hash: &'a str,
        ) -> BoxFuture<'a, Result<(bool, u8, u64), StateError>> {
            Box::pin(async { Ok((true, 0, 0)) })
        }
    }

    #[tokio::test]
    async fn test_hitl_record_tamper_rejected() {
        let store = Arc::new(MockStore::default());
        let gate = HitlGate::new(store.clone(), "separate-hitl-secret".to_string(), 300);

        let rec = gate
            .create_pending("tenant-a", "alice", "s1", "delete_record", "abc123")
            .await
            .unwrap();

        // Simulate compromised Redis flipping PENDING -> APPROVED without valid MAC
        let key = HitlGate::redis_key("tenant-a", &rec.approval_id);
        let raw = store.get_str(&key).await.unwrap().unwrap();
        let tampered = raw.replace("\"PENDING\"", "\"APPROVED\"");
        store.set_ex(&key, &tampered, 300).await.unwrap();

        let err = gate
            .verify_and_consume("tenant-a", "alice", &rec.approval_id, "abc123")
            .await
            .unwrap_err();
        assert!(matches!(err, HitlError::RecordTampered));
    }
}
