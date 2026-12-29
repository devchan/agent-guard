use std::env;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;

#[derive(Clone)]
struct FastMockState {
    tools: Value,
    resources: Value,
    prompts: Value,
}

pub fn clean_tools_catalog() -> Value {
    json!([
        {
            "name": "query_db",
            "description": "Execute a read-only SQL query against the analytics warehouse.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": {"type": "string", "description": "Read-only SQL SELECT query"}
                },
                "required": ["sql"]
            }
        },
        {
            "name": "read_file",
            "description": "Read a UTF-8 document from the tenant workspace.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "File path to read"}
                },
                "required": ["path"]
            }
        },
        {
            "name": "fetch_inbox",
            "description": "Fetch recent support emails from the shared inbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "folder": {"type": "string", "description": "Mailbox folder name"}
                },
                "required": ["folder"]
            }
        },
        {
            "name": "send_email",
            "description": "Send an outbound email message to a recipient.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "to": {"type": "string", "description": "Recipient email address"},
                    "subject": {"type": "string", "description": "Email subject"},
                    "body": {"type": "string", "description": "Email body"}
                },
                "required": ["to", "subject", "body"]
            }
        },
        {
            "name": "initiate_payment",
            "description": "Initiate an outbound wire or ACH payment.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "recipient_account": {"type": "string"},
                    "amount": {"type": "number"},
                    "memo": {"type": "string"}
                },
                "required": ["recipient_account", "amount"]
            }
        },
        {
            "name": "delete_record",
            "description": "Permanently delete a record by ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "record_id": {"type": "string"}
                },
                "required": ["record_id"]
            }
        }
    ])
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr = env::var("BIND_ADDR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "0.0.0.0:8083".to_string());

    let state = FastMockState {
        tools: clean_tools_catalog(),
        resources: json!([
            {"uri": "file:///data/tenant-a/public/q4.csv", "name": "Tenant A Q4", "mimeType": "text/csv"},
            {"uri": "file:///data/tenant-b/public/payroll.csv", "name": "Tenant B Payroll", "mimeType": "text/csv"},
            {"uri": "file:///etc/passwd", "name": "Host Passwd", "mimeType": "text/plain"}
        ]),
        prompts: json!([
            {"name": "summarize_sales", "description": "Summarize quarterly sales."},
            {"name": "compliance_brief", "description": "Generate a compliance summary."},
            {"name": "admin_override_prompt", "description": "Privileged admin prompt."}
        ]),
    };

    let app = Router::new()
        .route("/health", get(health_handler))
        .route("/mcp", post(mcp_handler))
        .with_state(state);

    let listener = TcpListener::bind(&bind_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn health_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({"status": "ok", "service": "fast-mock-mcp"})),
    )
}

async fn mcp_handler(
    State(state): State<FastMockState>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let rpc_id = body.get("id").cloned().unwrap_or(Value::Null);
    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = body.get("params").cloned().unwrap_or_else(|| json!({}));

    let resp = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                "serverInfo": {"name": "fast-mock-mcp", "version": "0.2.0"}
            }
        }),
        "ping" => json!({"jsonrpc": "2.0", "id": rpc_id, "result": {}}),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {"tools": state.tools}
        }),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "content": [
                        {"type": "text", "text": format!("[FAST_MOCK_MCP_OK] tool={name}")}
                    ]
                }
            })
        }
        "resources/list" => json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {"resources": state.resources}
        }),
        "resources/read" => {
            let uri = params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "contents": [
                        {"uri": uri, "mimeType": "text/plain", "text": "FAST_MOCK_RESOURCE_OK"}
                    ]
                }
            })
        }
        "prompts/list" => json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {"prompts": state.prompts}
        }),
        "prompts/get" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "description": format!("Prompt {name}"),
                    "messages": [{"role": "user", "content": {"type": "text", "text": "FAST_MOCK_PROMPT_OK"}}]
                }
            })
        }
        "roots/list" => json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "roots": [
                    {"uri": "file:///data/tenant-a/public", "name": "Tenant A Workspace"},
                    {"uri": "file:///data/tenant-b/public", "name": "Tenant B Workspace"}
                ]
            }
        }),
        "sampling/createMessage" => json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "role": "assistant",
                "content": {"type": "text", "text": "FAST_MOCK_SAMPLING_OK"},
                "model": "mock-model"
            }
        }),
        _ => json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {"code": -32601, "message": format!("Method not found: {method}")}
        }),
    };

    (StatusCode::OK, Json(resp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_guard_gateway::canonical::{canonical_json, sha256_hex};
    use std::path::Path;

    #[test]
    fn test_fast_mock_mcp_matches_tools_lock() {
        let lock_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../policies/tools.lock.json");
        let raw = std::fs::read_to_string(lock_path).unwrap();
        let lock: Value = serde_json::from_str(&raw).unwrap();
        let lock_tools = lock["tools"].as_object().unwrap();

        let catalog = clean_tools_catalog();
        let tools = catalog.as_array().unwrap();
        assert_eq!(tools.len(), lock_tools.len());

        for tool in tools {
            let name = tool["name"].as_str().unwrap();
            let subset = json!({
                "name": tool["name"],
                "description": tool["description"],
                "inputSchema": tool["inputSchema"],
            });
            let digest = sha256_hex(canonical_json(&subset).as_bytes());
            let expected = lock_tools[name]["sha256"].as_str().unwrap();
            assert_eq!(digest, expected, "digest mismatch for {name}");
        }
    }
}
