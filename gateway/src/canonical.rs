use serde_json::Value;
use sha2::{Digest, Sha256};

/// Serialize a `serde_json::Value` deterministically.
pub fn canonical_json(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_canonical_json_matches_python() {
        let v = json!({"b": 1, "a": {"z": true, "y": "hello"}});
        assert_eq!(canonical_json(&v), r#"{"a":{"y":"hello","z":true},"b":1}"#);
        assert_eq!(sha256_hex(canonical_json(&v).as_bytes()).len(), 64);
    }
}
