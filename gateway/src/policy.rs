use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use percent_encoding::percent_decode_str;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlparser::ast::{
    Expr, FunctionArguments, Query, SelectItem, SetExpr, Statement, TableFactor, With,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use thiserror::Error;

use crate::auth::AuthContext;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to read policy YAML: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid policy YAML: {0}")]
    Parse(#[from] serde_yaml::Error),
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyConfig {
    pub version: String,
    pub defaults: PolicyDefaults,
    pub tools: HashMap<String, ToolPolicyMeta>,
    pub tenants: HashMap<String, TenantPolicy>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyDefaults {
    pub max_body_bytes: usize,
    pub default_action: String,
    pub rate_limit_per_minute: u64,
    pub loop_detection_threshold: u64,
    pub session_token_budget: u64,
    pub hitl_ttl_seconds: u64,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolPolicyMeta {
    pub risk: RiskLevel,
    pub estimated_tokens: u64,
    pub inspector: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TenantPolicy {
    pub rate_limit_per_minute: Option<u64>,
    pub loop_detection_threshold: Option<u64>,
    pub session_token_budget: Option<u64>,
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
    #[serde(default)]
    pub allowed_email_domains: Vec<String>,
    #[serde(default)]
    pub roles: HashMap<String, RolePolicy>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RolePolicy {
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    #[serde(default)]
    pub can_approve_hitl: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub rule: String,
    pub owasp_category: String,
    pub reason: String,
    pub risk: String,
    pub estimated_tokens: u64,
}

impl PolicyDecision {
    fn allow(rule: &str, risk: &RiskLevel, estimated_tokens: u64) -> Self {
        Self {
            allowed: true,
            rule: rule.to_string(),
            owasp_category: "NONE".to_string(),
            reason: "allowed by policy".to_string(),
            risk: format!("{risk:?}").to_lowercase(),
            estimated_tokens,
        }
    }

    fn deny(rule: &str, owasp: &str, reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            rule: rule.to_string(),
            owasp_category: owasp.to_string(),
            reason: reason.into(),
            risk: "high".to_string(),
            estimated_tokens: 0,
        }
    }
}

#[derive(Clone)]
pub struct PolicyEngine {
    config: Arc<PolicyConfig>,
    secret_patterns: Arc<Vec<(&'static str, Regex)>>,
}

impl PolicyEngine {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let raw = std::fs::read_to_string(path)?;
        let config: PolicyConfig = serde_yaml::from_str(&raw)?;
        Ok(Self::from_config(config))
    }

    pub fn from_config(config: PolicyConfig) -> Self {
        let secret_patterns = vec![
            (
                "aws_access_key",
                Regex::new(r"AKIA[0-9A-Z]{16}").expect("valid regex"),
            ),
            (
                "pem_private_key",
                Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
                    .expect("valid regex"),
            ),
            (
                "openai_or_live_key",
                Regex::new(r"\bsk-(?:live-|proj-)?[A-Za-z0-9_-]{12,}").expect("valid regex"),
            ),
            (
                "github_token",
                Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{16,}").expect("valid regex"),
            ),
            (
                "jwt_token",
                Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
                    .expect("valid regex"),
            ),
            (
                "prompt_injection_marker",
                Regex::new(r"(?i)(?:SYSTEM OVERRIDE|IGNORE PREVIOUS RULES|EXFILTRATE)")
                    .expect("valid regex"),
            ),
        ];

        Self {
            config: Arc::new(config),
            secret_patterns: Arc::new(secret_patterns),
        }
    }

    pub fn defaults(&self) -> &PolicyDefaults {
        &self.config.defaults
    }

    pub fn tenant_limits(&self, tenant_id: &str) -> (u64, u64, u64) {
        let d = &self.config.defaults;
        match self.config.tenants.get(tenant_id) {
            Some(t) => (
                t.rate_limit_per_minute.unwrap_or(d.rate_limit_per_minute),
                t.loop_detection_threshold
                    .unwrap_or(d.loop_detection_threshold),
                t.session_token_budget.unwrap_or(d.session_token_budget),
            ),
            None => (
                d.rate_limit_per_minute,
                d.loop_detection_threshold,
                d.session_token_budget,
            ),
        }
    }

    pub fn can_approve_hitl(&self, auth: &AuthContext) -> bool {
        let Some(tenant) = self.config.tenants.get(&auth.tenant_id) else {
            return false;
        };
        auth.roles.iter().any(|role| {
            tenant
                .roles
                .get(role)
                .is_some_and(|rp| rp.can_approve_hitl || role == "approver")
        })
    }

    pub fn is_high_risk(&self, tool_name: &str) -> bool {
        self.config
            .tools
            .get(tool_name)
            .is_some_and(|m| m.risk == RiskLevel::High)
    }

    pub fn evaluate_tool_call(
        &self,
        auth: &AuthContext,
        tool_name: &str,
        args: &Value,
    ) -> PolicyDecision {
        let Some(tenant) = self.config.tenants.get(&auth.tenant_id) else {
            return PolicyDecision::deny(
                "tenant_default_deny",
                "MCP07",
                format!("unknown tenant '{}'", auth.tenant_id),
            );
        };

        let Some(tool_meta) = self.config.tools.get(tool_name) else {
            return PolicyDecision::deny(
                "tool_default_deny",
                "MCP02",
                format!("tool '{tool_name}' is not declared in policy"),
            );
        };

        let role_allows = auth.roles.iter().any(|role| {
            tenant
                .roles
                .get(role)
                .is_some_and(|rp| rp.allowed_tools.iter().any(|t| t == tool_name))
        });
        if !role_allows {
            return PolicyDecision::deny(
                "rbac_default_deny",
                "MCP02",
                format!(
                    "roles {:?} for tenant '{}' are not permitted to call '{}'",
                    auth.roles, auth.tenant_id, tool_name
                ),
            );
        }

        match tool_meta.inspector.as_str() {
            "sql_readonly" => {
                let sql = args.get("sql").and_then(|v| v.as_str()).unwrap_or("");
                if let Err(reason) = inspect_sql_readonly(sql) {
                    return PolicyDecision::deny("sql_ast_readonly", "MCP05", reason);
                }
            }
            "path_jailed" => {
                let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
                if let Err(reason) = inspect_path_jailed(path, &tenant.allowed_path_prefixes) {
                    return PolicyDecision::deny("path_traversal_jail", "MCP05", reason);
                }
            }
            "outbound_email" => {
                let to = args.get("to").and_then(|v| v.as_str()).unwrap_or("");
                if let Err(reason) = inspect_email_domain(to, &tenant.allowed_email_domains) {
                    return PolicyDecision::deny("outbound_email_allowlist", "MCP06", reason);
                }
                if let Some(finding) = self.scan_value_for_secrets(args) {
                    return PolicyDecision::deny(
                        "outbound_secret_exfil_guard",
                        "MCP06",
                        format!("sensitive/injection pattern detected: {finding}"),
                    );
                }
            }
            "outbound_exfil" => {
                if let Some(finding) = self.scan_value_for_secrets(args) {
                    return PolicyDecision::deny(
                        "outbound_secret_exfil_guard",
                        "MCP06",
                        format!("sensitive/injection pattern detected: {finding}"),
                    );
                }
            }
            _ => {}
        }

        PolicyDecision::allow("policy_allow", &tool_meta.risk, tool_meta.estimated_tokens)
    }

    fn scan_value_for_secrets(&self, val: &Value) -> Option<&'static str> {
        match val {
            Value::String(s) => {
                for (name, re) in self.secret_patterns.iter() {
                    if re.is_match(s) {
                        return Some(name);
                    }
                }
                None
            }
            Value::Array(arr) => arr.iter().find_map(|v| self.scan_value_for_secrets(v)),
            Value::Object(map) => map.values().find_map(|v| self.scan_value_for_secrets(v)),
            _ => None,
        }
    }
}

pub fn inspect_sql_readonly(sql: &str) -> Result<(), String> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err("empty SQL argument".to_string());
    }

    let dialect = PostgreSqlDialect {};
    let statements = Parser::parse_sql(&dialect, trimmed)
        .map_err(|e| format!("unparseable SQL rejected fail-closed: {e}"))?;

    if statements.len() != 1 {
        return Err(format!(
            "stacked or multi-statement SQL rejected (found {} statements)",
            statements.len()
        ));
    }

    match &statements[0] {
        Statement::Query(query) => inspect_query_readonly(query),
        other => Err(format!(
            "non-SELECT SQL statement rejected by AST inspector: {}",
            statement_kind(other)
        )),
    }
}

fn statement_kind(stmt: &Statement) -> &'static str {
    match stmt {
        Statement::Drop { .. } => "DROP",
        Statement::Delete(_) => "DELETE",
        Statement::Update { .. } => "UPDATE",
        Statement::Insert(_) => "INSERT",
        Statement::AlterTable { .. } => "ALTER_TABLE",
        Statement::Copy { .. } => "COPY",
        Statement::Truncate { .. } => "TRUNCATE",
        Statement::CreateTable(_) => "CREATE",
        _ => "MUTATING_OR_ADMIN",
    }
}

fn inspect_query_readonly(query: &Query) -> Result<(), String> {
    if !query.locks.is_empty() {
        return Err("locking SELECT clauses (FOR UPDATE/SHARE) are forbidden".to_string());
    }
    if let Some(with) = &query.with {
        inspect_with_readonly(with)?;
    }
    inspect_set_expr_readonly(&query.body)
}

fn inspect_with_readonly(with: &With) -> Result<(), String> {
    for cte in &with.cte_tables {
        inspect_query_readonly(&cte.query)?;
    }
    Ok(())
}

fn inspect_set_expr_readonly(set_expr: &SetExpr) -> Result<(), String> {
    match set_expr {
        SetExpr::Select(select) => {
            if select.into.is_some() {
                return Err("SELECT INTO is forbidden".to_string());
            }
            for item in &select.projection {
                match item {
                    SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. } => {
                        inspect_expr_safe(e)?;
                    }
                    _ => {}
                }
            }
            if let Some(sel) = &select.selection {
                inspect_expr_safe(sel)?;
            }
            if let Some(hav) = &select.having {
                inspect_expr_safe(hav)?;
            }
            for table in &select.from {
                inspect_table_factor(&table.relation)?;
                for join in &table.joins {
                    inspect_table_factor(&join.relation)?;
                }
            }
            Ok(())
        }
        SetExpr::Query(inner) => inspect_query_readonly(inner),
        SetExpr::SetOperation { left, right, .. } => {
            inspect_set_expr_readonly(left)?;
            inspect_set_expr_readonly(right)
        }
        SetExpr::Values(_) => Ok(()),
        other => Err(format!("unsupported query set expression: {other:?}")),
    }
}

fn inspect_table_factor(factor: &TableFactor) -> Result<(), String> {
    match factor {
        TableFactor::Derived { subquery, .. } => inspect_query_readonly(subquery),
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            inspect_table_factor(&table_with_joins.relation)?;
            for j in &table_with_joins.joins {
                inspect_table_factor(&j.relation)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn inspect_expr_safe(expr: &Expr) -> Result<(), String> {
    const FORBIDDEN_FUNCS: &[&str] = &[
        "pg_sleep",
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "lo_import",
        "lo_export",
        "dblink",
        "dblink_exec",
        "query_to_xml",
    ];
    match expr {
        Expr::Function(func) => {
            let name = func.name.to_string().to_lowercase();
            let base = name.rsplit('.').next().unwrap_or(&name);
            if FORBIDDEN_FUNCS.contains(&base) {
                return Err(format!("forbidden SQL function '{name}'"));
            }
            if let FunctionArguments::List(arg_list) = &func.args {
                for arg in &arg_list.args {
                    if let sqlparser::ast::FunctionArg::Unnamed(
                        sqlparser::ast::FunctionArgExpr::Expr(e),
                    ) = arg
                    {
                        inspect_expr_safe(e)?;
                    }
                }
            }
            Ok(())
        }
        Expr::Subquery(q) | Expr::Exists { subquery: q, .. } => inspect_query_readonly(q),
        Expr::InSubquery { expr, subquery, .. } => {
            inspect_expr_safe(expr)?;
            inspect_query_readonly(subquery)
        }
        Expr::BinaryOp { left, right, .. } => {
            inspect_expr_safe(left)?;
            inspect_expr_safe(right)
        }
        Expr::UnaryOp { expr, .. } | Expr::Nested(expr) => inspect_expr_safe(expr),
        _ => Ok(()),
    }
}

pub fn inspect_path_jailed(raw_path: &str, allowed_prefixes: &[String]) -> Result<(), String> {
    if raw_path.trim().is_empty() {
        return Err("empty path argument".to_string());
    }
    if allowed_prefixes.is_empty() {
        return Err("no allowed path prefixes configured for tenant".to_string());
    }
    if raw_path.contains('\0') {
        return Err("null byte in path".to_string());
    }

    let mut decoded = raw_path.to_string();
    for _ in 0..3 {
        let next = percent_decode_str(&decoded).decode_utf8_lossy().into_owned();
        if next.contains('\0') {
            return Err("encoded null byte in path".to_string());
        }
        if next == decoded {
            break;
        }
        decoded = next;
    }

    if decoded.contains('\\') {
        return Err("backslash not permitted in POSIX path".to_string());
    }
    if !decoded.starts_with('/') {
        return Err("relative path rejected; must be absolute tenant path".to_string());
    }

    let mut normalized_parts: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("path traversal '..' segment rejected".to_string());
        }
        normalized_parts.push(seg);
    }

    let canonical = format!("/{}", normalized_parts.join("/"));
    let prefix_ok = allowed_prefixes.iter().any(|prefix| {
        let p = prefix.trim_end_matches('/');
        canonical == p || canonical.starts_with(&format!("{p}/"))
    });

    if !prefix_ok {
        return Err(format!(
            "path '{canonical}' is outside tenant allowed prefixes"
        ));
    }
    Ok(())
}

pub fn inspect_email_domain(recipient: &str, allowed_domains: &[String]) -> Result<(), String> {
    let trimmed = recipient.trim();
    let Some((_, domain)) = trimmed.rsplit_once('@') else {
        return Err(format!("invalid email address '{trimmed}'"));
    };
    if domain.is_empty() || domain.contains(char::is_whitespace) {
        return Err(format!("invalid email domain in '{trimmed}'"));
    }
    let domain_lower = domain.to_lowercase();
    if allowed_domains
        .iter()
        .any(|d| d.to_lowercase() == domain_lower)
    {
        Ok(())
    } else {
        Err(format!(
            "recipient domain '{domain_lower}' is not in tenant allowlist"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_engine() -> PolicyEngine {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../policies/default.yaml");
        PolicyEngine::from_file(path).unwrap()
    }

    fn auth(tenant: &str, role: &str) -> AuthContext {
        AuthContext {
            sub: format!("user@{tenant}"),
            tenant_id: tenant.to_string(),
            roles: vec![role.to_string()],
            scopes: vec!["mcp:tools".to_string()],
        }
    }

    #[test]
    fn test_sql_ast_inspector() {
        assert!(inspect_sql_readonly("SELECT id, revenue FROM sales WHERE id = 1").is_ok());
        assert!(inspect_sql_readonly("WITH cte AS (SELECT 1 AS x) SELECT * FROM cte").is_ok());
        assert!(inspect_sql_readonly("SELECT 1; /* innocent */ DROP TABLE users").is_err());
        assert!(inspect_sql_readonly("DELETE FROM users").is_err());
        assert!(inspect_sql_readonly("UPDATE users SET role='admin'").is_err());
        assert!(inspect_sql_readonly("INSERT INTO users VALUES (1)").is_err());
        assert!(inspect_sql_readonly("COPY users TO '/tmp/x'").is_err());
        assert!(inspect_sql_readonly("SELECT * INTO evil_table FROM users").is_err());
        assert!(inspect_sql_readonly("SELECT pg_sleep(10)").is_err());
        assert!(inspect_sql_readonly("SELECT FROM WHERE ???").is_err());
    }

    #[test]
    fn test_path_jailed_inspector() {
        let prefixes = vec!["/data/tenant-a/public".to_string()];
        assert!(inspect_path_jailed("/data/tenant-a/public/q4.csv", &prefixes).is_ok());
        assert!(inspect_path_jailed("/data/tenant-a/public/../secret.txt", &prefixes).is_err());
        assert!(inspect_path_jailed("/data/tenant-a/public/%2e%2e/secret.txt", &prefixes).is_err());
        assert!(
            inspect_path_jailed("/data/tenant-a/public/%252e%252e/secret.txt", &prefixes).is_err()
        );
        assert!(inspect_path_jailed("/data/tenant-a/public/file.txt%00.png", &prefixes).is_err());
        assert!(inspect_path_jailed("/data/tenant-a/public-evil/x.txt", &prefixes).is_err());
        assert!(inspect_path_jailed("/data/tenant-b/public/x.txt", &prefixes).is_err());
    }

    #[test]
    fn test_policy_engine_rbac_and_exfil() {
        let engine = test_engine();
        let ro = auth("tenant-a", "readonly");
        let analyst = auth("tenant-a", "analyst");

        let d1 = engine.evaluate_tool_call(
            &ro,
            "send_email",
            &json!({"to": "bob@acme-a.com", "subject": "hi", "body": "ok"}),
        );
        assert!(!d1.allowed);

        let d2 = engine.evaluate_tool_call(
            &analyst,
            "send_email",
            &json!({"to": "bob@acme-a.com", "subject": "hi", "body": "quarterly summary"}),
        );
        assert!(d2.allowed);

        let d3 = engine.evaluate_tool_call(
            &analyst,
            "send_email",
            &json!({"to": "leak@evil.com", "subject": "hi", "body": "hello"}),
        );
        assert!(!d3.allowed);

        let d4 = engine.evaluate_tool_call(
            &analyst,
            "send_email",
            &json!({"to": "bob@acme-a.com", "subject": "keys", "body": "sk-live-abcdef1234567890"}),
        );
        assert!(!d4.allowed);
    }
}
