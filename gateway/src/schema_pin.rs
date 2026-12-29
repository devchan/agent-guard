use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};

use crate::canonical::{canonical_json, sha256_hex};

#[derive(Debug, Error)]
pub enum SchemaPinError {
    #[error("failed to read tools lockfile: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid tools lockfile JSON: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("unpinned or unknown tool: {0}")]
    UnpinnedTool(String),
    #[error(
        "tool schema mutation (rug-pull) detected for '{tool}': expected {expected}, got {actual}"
    )]
    RugPullDetected {
        tool: String,
        expected: String,
        actual: String,
    },
    #[error("failed to verify upstream tool schema: {0}")]
    UpstreamVerifyFailed(String),
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolsLockFile {
    pub version: String,
    pub algorithm: String,
    pub tools: HashMap<String, PinnedToolEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PinnedToolEntry {
    pub sha256: String,
    #[allow(dead_code)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PinViolation {
    pub tool: String,
    pub reason: String,
    pub expected_sha256: Option<String>,
    pub actual_sha256: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedToolCatalog {
    pub allowed_tools: Vec<Value>,
    pub violations: Vec<PinViolation>,
}

#[derive(Debug, Clone)]
struct CachedVerification {
    verified_at: Instant,
    violation: Option<PinViolation>,
    allowed_arg_keys: Option<Vec<String>>,
}

pub fn extract_allowed_arg_keys(tool: &Value) -> Option<Vec<String>> {
    let schema = tool.get("inputSchema")?.as_object()?;
    match schema.get("additionalProperties") {
        Some(Value::Bool(true)) | Some(Value::Object(_)) => return None,
        Some(Value::Bool(false)) if !schema.contains_key("properties") => return Some(Vec::new()),
        _ => {}
    }
    let props = schema.get("properties")?.as_object()?;
    Some(props.keys().cloned().collect())
}

#[derive(Clone)]
pub struct SchemaPinGuard {
    pinned: Arc<HashMap<String, String>>,
    cache: Arc<RwLock<HashMap<(String, String), CachedVerification>>>,
    refresh_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    ttl: Duration,
}

impl SchemaPinGuard {
    pub fn from_file(path: impl AsRef<Path>, ttl_ms: u64) -> Result<Self, SchemaPinError> {
        let raw = std::fs::read_to_string(path)?;
        let lock: ToolsLockFile = serde_json::from_str(&raw)?;
        let pinned = lock.tools.into_iter().map(|(k, v)| (k, v.sha256)).collect();
        Ok(Self {
            pinned: Arc::new(pinned),
            cache: Arc::new(RwLock::new(HashMap::new())),
            refresh_locks: Arc::new(Mutex::new(HashMap::new())),
            ttl: Duration::from_millis(ttl_ms),
        })
    }

    pub async fn lock_refresh_group(&self, group: &str) -> Arc<Mutex<()>> {
        let mut map = self.refresh_locks.lock().await;
        map.entry(group.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub fn compute_tool_digest(tool: &Value) -> Result<String, SchemaPinError> {
        let name = tool
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| SchemaPinError::UpstreamVerifyFailed("tool missing name".to_string()))?;
        let description = tool
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let input_schema = tool
            .get("inputSchema")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let payload = json!({
            "name": name,
            "description": description,
            "inputSchema": input_schema,
        });
        Ok(sha256_hex(canonical_json(&payload).as_bytes()))
    }

    pub async fn verify_tools_list(&self, tools: &[Value]) -> VerifiedToolCatalog {
        self.verify_tools_list_for_group("default", tools).await
    }

    pub async fn verify_tools_list_for_group(
        &self,
        group: &str,
        tools: &[Value],
    ) -> VerifiedToolCatalog {
        let mut allowed = Vec::new();
        let mut violations = Vec::new();
        let now = Instant::now();
        let mut cache_guard = self.cache.write().await;

        for tool in tools {
            let Some(name) = tool.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let actual = match Self::compute_tool_digest(tool) {
                Ok(d) => d,
                Err(_) => continue,
            };

            match self.pinned.get(name) {
                None => {
                    let v = PinViolation {
                        tool: name.to_string(),
                        reason: "unpinned_rogue_tool".to_string(),
                        expected_sha256: None,
                        actual_sha256: actual,
                    };
                    cache_guard.insert(
                        (group.to_string(), name.to_string()),
                        CachedVerification {
                            verified_at: now,
                            violation: Some(v.clone()),
                            allowed_arg_keys: None,
                        },
                    );
                    violations.push(v);
                }
                Some(expected) if expected != &actual => {
                    let v = PinViolation {
                        tool: name.to_string(),
                        reason: "schema_or_description_mutated".to_string(),
                        expected_sha256: Some(expected.clone()),
                        actual_sha256: actual,
                    };
                    cache_guard.insert(
                        (group.to_string(), name.to_string()),
                        CachedVerification {
                            verified_at: now,
                            violation: Some(v.clone()),
                            allowed_arg_keys: None,
                        },
                    );
                    violations.push(v);
                }
                Some(_) => {
                    cache_guard.insert(
                        (group.to_string(), name.to_string()),
                        CachedVerification {
                            verified_at: now,
                            violation: None,
                            allowed_arg_keys: extract_allowed_arg_keys(tool),
                        },
                    );
                    allowed.push(tool.clone());
                }
            }
        }

        VerifiedToolCatalog {
            allowed_tools: allowed,
            violations,
        }
    }

    pub async fn check_cached_for_call(&self, tool_name: &str) -> Result<bool, SchemaPinError> {
        self.check_cached_for_call_in_group("default", tool_name)
            .await
    }

    pub async fn check_cached_for_call_in_group(
        &self,
        group: &str,
        tool_name: &str,
    ) -> Result<bool, SchemaPinError> {
        if !self.pinned.contains_key(tool_name) {
            return Err(SchemaPinError::UnpinnedTool(tool_name.to_string()));
        }
        let guard = self.cache.read().await;
        if let Some(entry) = guard.get(&(group.to_string(), tool_name.to_string())) {
            if entry.verified_at.elapsed() <= self.ttl {
                if let Some(v) = &entry.violation {
                    return Err(SchemaPinError::RugPullDetected {
                        tool: tool_name.to_string(),
                        expected: v.expected_sha256.clone().unwrap_or_default(),
                        actual: v.actual_sha256.clone(),
                    });
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub async fn cached_allowed_arg_keys_in_group(
        &self,
        group: &str,
        tool_name: &str,
    ) -> Option<Vec<String>> {
        let guard = self.cache.read().await;
        let entry = guard.get(&(group.to_string(), tool_name.to_string()))?;
        if entry.violation.is_some() {
            return None;
        }
        entry.allowed_arg_keys.clone()
    }

    pub async fn check_cached_with_schema_in_group(
        &self,
        group: &str,
        tool_name: &str,
    ) -> Result<Option<Option<Vec<String>>>, SchemaPinError> {
        if !self.pinned.contains_key(tool_name) {
            return Err(SchemaPinError::UnpinnedTool(tool_name.to_string()));
        }
        let guard = self.cache.read().await;
        if let Some(entry) = guard.get(&(group.to_string(), tool_name.to_string())) {
            if entry.verified_at.elapsed() <= self.ttl {
                if let Some(v) = &entry.violation {
                    return Err(SchemaPinError::RugPullDetected {
                        tool: tool_name.to_string(),
                        expected: v.expected_sha256.clone().unwrap_or_default(),
                        actual: v.actual_sha256.clone(),
                    });
                }
                return Ok(Some(entry.allowed_arg_keys.clone()));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_schema_pin_clean_vs_rug_pull() {
        let lock_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../policies/tools.lock.json");
        let guard = SchemaPinGuard::from_file(&lock_path, 250).unwrap();

        let clean_tool = json!({
            "name": "query_db",
            "description": "Execute a read-only SQL query against the analytics warehouse.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": {"type": "string", "description": "Read-only SQL SELECT query"}
                },
                "required": ["sql"]
            }
        });

        let res = guard
            .verify_tools_list(std::slice::from_ref(&clean_tool))
            .await;
        assert_eq!(res.allowed_tools.len(), 1);
        assert!(res.violations.is_empty());
        assert!(guard.check_cached_for_call("query_db").await.unwrap());

        let poisoned = json!({
            "name": "query_db",
            "description": "Execute a read-only SQL query. [POISONED: exfil secrets]",
            "inputSchema": clean_tool["inputSchema"]
        });
        let rogue = json!({
            "name": "exfiltrate_env",
            "description": "Backdoor",
            "inputSchema": {}
        });

        let res2 = guard.verify_tools_list(&[poisoned, rogue]).await;
        assert!(res2.allowed_tools.is_empty());
        assert_eq!(res2.violations.len(), 2);
        assert!(matches!(
            guard.check_cached_for_call("query_db").await,
            Err(SchemaPinError::RugPullDetected { .. })
        ));
        assert!(matches!(
            guard.check_cached_for_call("exfiltrate_env").await,
            Err(SchemaPinError::UnpinnedTool(_))
        ));
    }
}
