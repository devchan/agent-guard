use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;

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
    pub seq: u64,
    pub instance_id: String,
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
    writer: Option<BufWriter<File>>,
    prev_hash: String,
    next_seq: u64,
}

#[derive(Clone, Default)]
pub struct AuditSinkConfig {
    pub url: Option<String>,
    pub bearer_token: Option<String>,
    pub fail_closed: bool,
}

#[derive(Clone)]
pub struct AuditLogger {
    state: Arc<Mutex<AuditState>>,
    hmac_secret: Arc<Vec<u8>>,
    instance_id: Arc<String>,
    otlp_endpoint: Option<String>,
    otlp_stdout: bool,
    sink: AuditSinkConfig,
    http: reqwest::Client,
    fail_closed: bool,
}

impl AuditLogger {
    pub fn new(
        path: impl AsRef<Path>,
        hmac_secret: String,
        otlp_endpoint: Option<String>,
        otlp_stdout: bool,
        instance_id: String,
        fail_closed: bool,
    ) -> std::io::Result<Self> {
        Self::with_sink(
            path,
            hmac_secret,
            otlp_endpoint,
            otlp_stdout,
            instance_id,
            fail_closed,
            AuditSinkConfig::default(),
        )
    }

    pub fn with_sink(
        path: impl AsRef<Path>,
        hmac_secret: String,
        otlp_endpoint: Option<String>,
        otlp_stdout: bool,
        instance_id: String,
        fail_closed: bool,
        sink: AuditSinkConfig,
    ) -> std::io::Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let secret_bytes = hmac_secret.into_bytes();
        let (prev_hash, next_seq) = resume_and_verify_tail(&path_buf, &secret_bytes)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path_buf)?;

        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| {
                std::io::Error::other(format!("failed to build audit HTTP client: {e}"))
            })?;

        Ok(Self {
            state: Arc::new(Mutex::new(AuditState {
                path: path_buf,
                writer: Some(BufWriter::new(file)),
                prev_hash,
                next_seq,
            })),
            hmac_secret: Arc::new(secret_bytes),
            instance_id: Arc::new(instance_id),
            otlp_endpoint,
            otlp_stdout,
            sink,
            http,
            fail_closed,
        })
    }

    pub fn is_fail_closed(&self) -> bool {
        self.fail_closed
    }

    pub fn is_any_fail_closed(&self) -> bool {
        self.fail_closed || (self.sink.url.is_some() && self.sink.fail_closed)
    }

    pub async fn log_event(&self, input: AuditEventInput) -> Result<(), String> {
        let event_id = uuid::Uuid::new_v4().to_string();
        let timestamp = chrono::Utc::now().to_rfc3339();
        let state = self.state.clone();
        let secret = self.hmac_secret.clone();
        let instance_id = self.instance_id.clone();

        let (full_canon, rec) = tokio::task::spawn_blocking(
            move || -> Result<(String, Option<AuditRecord>), String> {
                let mut guard = state
                    .lock()
                    .map_err(|_| "audit mutex poisoned".to_string())?;
                let seq = guard.next_seq;
                let unsigned = json!({
                    "seq": seq,
                    "instance_id": instance_id.as_str(),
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
                    HmacSha256::new_from_slice(&secret).expect("HMAC accepts any key size");
                mac.update(unsigned_canon.as_bytes());
                let entry_hmac = hex::encode(mac.finalize().into_bytes());

                let full_val = {
                    let mut m = unsigned.as_object().cloned().unwrap_or_default();
                    m.insert("entry_hmac".to_string(), Value::String(entry_hmac.clone()));
                    Value::Object(m)
                };
                let full_canon = canonical_json(&full_val);
                let next_hash = sha256_hex(full_canon.as_bytes());

                if guard.writer.is_none() {
                    let file = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&guard.path)
                        .map_err(|e| format!("failed to open audit log: {e}"))?;
                    guard.writer = Some(BufWriter::new(file));
                }

                let write_res = (|| -> std::io::Result<()> {
                    let w = guard.writer.as_mut().expect("writer initialized");
                    writeln!(w, "{full_canon}")?;
                    w.flush()?;
                    Ok(())
                })();

                if let Err(err) = write_res {
                    guard.writer = None;
                    return Err(format!("failed to write audit log: {err}"));
                }

                guard.prev_hash = next_hash;
                guard.next_seq = seq + 1;

                Ok((
                    full_canon,
                    serde_json::from_value::<AuditRecord>(full_val).ok(),
                ))
            },
        )
        .await
        .map_err(|e| format!("audit blocking task failed: {e}"))??;

        if let Some(rec) = &rec {
            self.emit_otlp(rec);
            if let Some(sink_url) = &self.sink.url {
                let mut req = self
                    .http
                    .post(sink_url)
                    .header("Content-Type", "application/json")
                    .header("X-Agent-Guard-Instance-Id", &rec.instance_id)
                    .header("X-Agent-Guard-Entry-Seq", rec.seq.to_string())
                    .header("X-Agent-Guard-Entry-HMAC", &rec.entry_hmac)
                    .body(full_canon);
                if let Some(tok) = &self.sink.bearer_token {
                    req = req.bearer_auth(tok);
                }
                if self.sink.fail_closed {
                    let resp = req
                        .send()
                        .await
                        .map_err(|e| format!("WORM audit sink unreachable: {e}"))?;
                    if !resp.status().is_success() {
                        return Err(format!(
                            "WORM audit sink rejected entry with status {}",
                            resp.status()
                        ));
                    }
                } else {
                    tokio::spawn(async move {
                        if let Err(e) = req.send().await {
                            tracing::warn!(error = %e, "async WORM audit sink delivery failed");
                        }
                    });
                }
            }
        }
        Ok(())
    }

    fn emit_otlp(&self, rec: &AuditRecord) {
        if !self.otlp_stdout && self.otlp_endpoint.is_none() {
            tracing::debug!(
                seq = rec.seq,
                tenant_id = %rec.tenant_id,
                tool = %rec.tool,
                decision = %rec.decision,
                owasp = %rec.owasp_category,
                latency_us = rec.latency_us,
                "audit_event"
            );
            return;
        }

        let otlp_payload = json!({
            "resourceLogs": [{
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "agent-guard-gateway"}},
                        {"key": "service.instance.id", "value": {"stringValue": rec.instance_id}},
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
                            {"key": "audit.seq", "value": {"intValue": rec.seq}},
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

        if self.otlp_stdout {
            tracing::info!(
                seq = rec.seq,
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
        }

        if let Some(endpoint) = &self.otlp_endpoint {
            let client = self.http.clone();
            let url = endpoint.clone();
            tokio::spawn(async move {
                let _ = client.post(url).json(&otlp_payload).send().await;
            });
        }
    }
}

fn resume_and_verify_tail(path: &Path, hmac_secret: &[u8]) -> std::io::Result<(String, u64)> {
    if !path.exists() {
        return Ok(("0".repeat(64), 1));
    }
    let file = fs::File::open(path)?;
    let reader = BufReader::new(file);
    let mut last_line: Option<String> = None;
    let mut count: u64 = 0;
    for line in reader.lines() {
        let l = line?;
        if !l.trim().is_empty() {
            last_line = Some(l);
            count += 1;
        }
    }
    match last_line {
        None => Ok(("0".repeat(64), 1)),
        Some(line) => {
            let mut val: Value = serde_json::from_str(&line).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("corrupt last audit line: {e}"),
                )
            })?;
            let obj = val.as_object_mut().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "tail entry not an object")
            })?;
            let actual_hmac = obj
                .remove("entry_hmac")
                .and_then(|v| v.as_str().map(str::to_string))
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "tail audit entry missing entry_hmac",
                    )
                })?;

            let unsigned_canon = canonical_json(&Value::Object(obj.clone()));
            let mut mac =
                HmacSha256::new_from_slice(hmac_secret).expect("HMAC accepts any key size");
            mac.update(unsigned_canon.as_bytes());
            let expected_hmac = hex::encode(mac.finalize().into_bytes());
            if actual_hmac != expected_hmac {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "tail audit entry failed HMAC verification on startup",
                ));
            }
            let seq = obj.get("seq").and_then(|v| v.as_u64()).unwrap_or(count);
            obj.insert("entry_hmac".to_string(), Value::String(actual_hmac));
            Ok((
                sha256_hex(canonical_json(&Value::Object(obj.clone())).as_bytes()),
                seq + 1,
            ))
        }
    }
}
