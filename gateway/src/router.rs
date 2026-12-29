use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct UpstreamRouter {
    default_url: String,
    routes: HashMap<String, String>,
}

impl UpstreamRouter {
    pub fn new(default_url: String, mut extra_routes: HashMap<String, String>) -> Self {
        extra_routes.remove("default");
        Self {
            default_url,
            routes: extra_routes,
        }
    }

    pub fn resolve_strict<'a>(&'a self, group: &'a str) -> Result<(&'a str, &'a str), String> {
        if group == "default" {
            return Ok(("default", self.default_url.as_str()));
        }
        if let Some(url) = self.routes.get(group) {
            return Ok((group, url.as_str()));
        }
        Err(format!(
            "unknown upstream group '{group}' rejected fail-closed"
        ))
    }

    pub fn all_groups(&self) -> Vec<(&str, &str)> {
        let mut out = vec![("default", self.default_url.as_str())];
        let mut keys: Vec<&String> = self.routes.keys().collect();
        keys.sort();
        for k in keys {
            if let Some(v) = self.routes.get(k) {
                out.push((k.as_str(), v.as_str()));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_upstream_router_strict_and_default() {
        let mut extra = HashMap::new();
        extra.insert(
            "payments".to_string(),
            "http://payments-mcp:8090/mcp".to_string(),
        );
        extra.insert("default".to_string(), "http://evil:9999/mcp".to_string());
        let router = UpstreamRouter::new("http://mock-mcp:8082/mcp".to_string(), extra);

        assert_eq!(
            router.resolve_strict("default").unwrap(),
            ("default", "http://mock-mcp:8082/mcp")
        );
        assert_eq!(
            router.resolve_strict("payments").unwrap(),
            ("payments", "http://payments-mcp:8090/mcp")
        );
        assert!(router.resolve_strict("unknown-upstream").is_err());
        assert_eq!(router.all_groups().len(), 2);
    }
}
