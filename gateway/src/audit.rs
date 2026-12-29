use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use tokio::sync::Mutex;

use crate::canonical::{canonical_json, sha256_hex};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventInput {
    pub trace_id: String,
    pub tenant_id: String,
    pub sub: String,
    pub session_id: String,
    pub tool: String,
    pub args_sha256: String,
    pub decision: String,
    pub severity: String,
    pub policy_rule: String,
    pub owasp_category: String,
    pub latency_us: u64,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub event_id: String,
    pub timestamp: String,
    pub trace_id: String,
    pub tenant_id: String,
    pub sub: String,
    pub session_id: String,
    pub tool: String,
    pub args_sha256: String,
    pub decision: String,
    pub severity: String,
    pub policy_rule: String,
    pub owasp_category: String,
    pub latency_us: u64,
    pub details: Value,
    pub prev_hash: String,
    pub entry_hmac: String,
}

struct AuditState {
    path: PathBuf,
    prev_hash: String,
}

#[derive(Clone)]
pub struct AuditLogger {
    state: Arc<Mutex<AuditState>>,
    hmac_secret: Vec<u8>,
    otlp_endpoint: Option<String>,
    http: reqwest::Client,
}

impl AuditLogger {
    pub fn new(
        path: impl AsRef<Path>,
        hmac_secret: String,
        otlp_endpoint: Option<String>,
    ) -> std::io::Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let prev_hash = resume_prev_hash(&path_buf)?;
        Ok(Self {
            state: Arc::new(Mutex::new(AuditState {
                path: path_buf,
                prev_hash,
            })),
            hmac_secret: hmac_secret.into_bytes(),
            otlp_endpoint,
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(2))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
        })
    }

    pub async fn log_event(&self, input: AuditEventInput) {
        let event_id = uuid::Uuid::new_v4().to_string();
        let timestamp = chrono::Utc::now().to_rfc3339();

        let record = {
            let mut guard = self.state.lock().await;
            let unsigned = json!({
                "event_id": event_id,
                "timestamp": timestamp,
                "trace_id": input.trace_id,
                "tenant_id": input.tenant_id,
                "sub": input.sub,
                "session_id": input.session_id,
                "tool": input.tool,
                "args_sha256": input.args_sha256,
                "decision": input.decision,
                "severity": input.severity,
                "policy_rule": input.policy_rule,
                "owasp_category": input.owasp_category,
                "latency_us": input.latency_us,
                "details": input.details,
                "prev_hash": guard.prev_hash,
            });

            let unsigned_canon = canonical_json(&unsigned);
            let mut mac =
                HmacSha256::new_from_slice(&self.hmac_secret).expect("HMAC accepts any key size");
            mac.update(unsigned_canon.as_bytes());
            let entry_hmac = hex::encode(mac.finalize().into_bytes());

            let full_val = {
                let mut m = unsigned.as_object().cloned().unwrap_or_default();
                m.insert("entry_hmac".to_string(), Value::String(entry_hmac.clone()));
                Value::Object(m)
            };
            let full_canon = canonical_json(&full_val);
            let next_hash = sha256_hex(full_canon.as_bytes());

            match OpenOptions::new()
                .create(true)
                .append(true)
                .open(&guard.path)
            {
                Ok(mut file) => {
                    if let Err(err) = writeln!(file, "{full_canon}") {
                        tracing::error!(
                            error = %err,
                            path = %guard.path.display(),
                            "failed to write audit log entry"
                        );
                    }
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        path = %guard.path.display(),
                        "failed to open audit log file"
                    );
                }
            }
            guard.prev_hash = next_hash;

            serde_json::from_value::<AuditRecord>(full_val).ok()
        };

        if let Some(rec) = record {
            self.emit_otlp(&rec);
        }
    }

    fn emit_otlp(&self, rec: &AuditRecord) {
        let otlp_payload = json!({
            "resourceLogs": [{
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "agent-guard-gateway"}},
                        {"key": "tenant.id", "value": {"stringValue": rec.tenant_id}}
                    ]
                },
                "scopeLogs": [{
                    "logRecords": [{
                        "timeUnixNano": chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0).to_string(),
                        "severityText": rec.severity,
                        "traceId": rec.trace_id,
                        "body": {"stringValue": format!("{} {} {}", rec.decision, rec.tool, rec.policy_rule)},
                        "attributes": [
                            {"key": "enduser.id", "value": {"stringValue": rec.sub}},
                            {"key": "mcp.session_id", "value": {"stringValue": rec.session_id}},
                            {"key": "mcp.tool", "value": {"stringValue": rec.tool}},
                            {"key": "security.owasp", "value": {"stringValue": rec.owasp_category}},
                            {"key": "gateway.latency_us", "value": {"intValue": rec.latency_us}}
                        ]
                    }]
                }]
            }]
        });

        tracing::info!(
            event_id = %rec.event_id,
            tenant_id = %rec.tenant_id,
            sub = %rec.sub,
            tool = %rec.tool,
            decision = %rec.decision,
            owasp = %rec.owasp_category,
            latency_us = rec.latency_us,
            otlp = %otlp_payload,
            "audit_event"
        );

        if let Some(endpoint) = &self.otlp_endpoint {
            let client = self.http.clone();
            let url = endpoint.clone();
            tokio::spawn(async move {
                let _ = client.post(url).json(&otlp_payload).send().await;
            });
        }
    }
}

fn resume_prev_hash(path: &Path) -> std::io::Result<String> {
    if !path.exists() {
        return Ok("0".repeat(64));
    }
    let file = fs::File::open(path)?;
    let reader = BufReader::new(file);
    let mut last_line: Option<String> = None;
    for line in reader.lines() {
        let l = line?;
        if !l.trim().is_empty() {
            last_line = Some(l);
        }
    }
    match last_line {
        None => Ok("0".repeat(64)),
        Some(line) => {
            let val: Value = serde_json::from_str(&line).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("corrupt last audit line: {e}"),
                )
            })?;
            Ok(sha256_hex(canonical_json(&val).as_bytes()))
        }
    }
}
