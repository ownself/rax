use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::exec::executor::LocalExecutor;

pub const RAX_EXEC_MCP_SERVER: &str = "rax_exec";
pub const MCP_PROTOCOL_VERSIONS: &[&str] = &[
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];
const MAX_BATCH: usize = 32;

#[derive(Clone, Debug)]
pub struct McpHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

fn json_response(status: u16, value: Value) -> McpHttpResponse {
    McpHttpResponse {
        status,
        headers: vec![("content-type".to_string(), "application/json".to_string())],
        body: Some(serde_json::to_vec(&value).unwrap_or_default()),
    }
}

fn rpc_error(id: Option<&Value>, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.cloned().unwrap_or(Value::Null),
        "error": { "code": code, "message": message }
    })
}

async fn handle_one(
    executor: &LocalExecutor,
    req: &Value,
    cancel: CancellationToken,
) -> Option<Value> {
    let obj = req.as_object();
    let id = obj.and_then(|m| m.get("id"));
    let is_notification = id.is_none();

    let jsonrpc = obj.and_then(|m| m.get("jsonrpc")).and_then(|v| v.as_str());
    let method = obj.and_then(|m| m.get("method")).and_then(|v| v.as_str());
    if jsonrpc != Some("2.0") || method.is_none() {
        return if is_notification {
            None
        } else {
            Some(rpc_error(id, -32600, "Invalid Request"))
        };
    }
    if is_notification {
        return None;
    }

    let method = method.unwrap();
    let params = obj.and_then(|m| m.get("params"));

    match method {
        "initialize" => {
            let requested = params
                .and_then(|p| p.get("protocolVersion"))
                .and_then(|v| v.as_str());
            let version = requested
                .filter(|v| MCP_PROTOCOL_VERSIONS.contains(v))
                .unwrap_or(MCP_PROTOCOL_VERSIONS[0]);
            Some(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap(),
                "result": {
                    "protocolVersion": version,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": RAX_EXEC_MCP_SERVER, "version": env!("CARGO_PKG_VERSION") }
                }
            }))
        }
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id.unwrap(),
            "result": {}
        })),
        "tools/list" => {
            let tools: Vec<Value> = executor
                .tool_definitions()
                .into_iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "inputSchema": t.input_schema
                    })
                })
                .collect();
            Some(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap(),
                "result": { "tools": tools }
            }))
        }
        "tools/call" => {
            let Some(name) = params.and_then(|p| p.get("name")).and_then(|v| v.as_str()) else {
                return Some(rpc_error(id, -32602, "tool name is required"));
            };
            let arguments = params
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let result = executor.call_tool(name, arguments, cancel).await;
            Some(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap(),
                "result": result
            }))
        }
        _ => Some(rpc_error(id, -32601, &format!("Method not found: {method}"))),
    }
}

pub async fn handle_exec_mcp_request(
    executor: &LocalExecutor,
    method: &str,
    body: Option<&[u8]>,
    cancel: CancellationToken,
) -> McpHttpResponse {
    if method == "GET" {
        return McpHttpResponse {
            status: 405,
            headers: vec![("allow".to_string(), "POST".to_string())],
            body: None,
        };
    }
    if method == "DELETE" {
        return McpHttpResponse {
            status: 200,
            headers: Vec::new(),
            body: None,
        };
    }
    if method != "POST" {
        return McpHttpResponse {
            status: 405,
            headers: vec![("allow".to_string(), "POST".to_string())],
            body: None,
        };
    }

    let raw = body.unwrap_or(&[]);
    let parsed: Value = match serde_json::from_slice(raw) {
        Ok(v) => v,
        Err(_) => return json_response(400, rpc_error(None, -32700, "Parse error")),
    };

    if let Some(arr) = parsed.as_array() {
        if arr.is_empty() || arr.len() > MAX_BATCH {
            return json_response(400, rpc_error(None, -32600, "Invalid Request"));
        }
        let mut futures = Vec::with_capacity(arr.len());
        for item in arr {
            futures.push(handle_one(executor, item, cancel.clone()));
        }
        let results: Vec<Value> = futures_util::future::join_all(futures)
            .await
            .into_iter()
            .flatten()
            .collect();
        return if results.is_empty() {
            McpHttpResponse {
                status: 202,
                headers: Vec::new(),
                body: None,
            }
        } else {
            json_response(200, Value::Array(results))
        };
    }

    if !parsed.is_object() {
        return json_response(400, rpc_error(None, -32600, "Invalid Request"));
    }

    match handle_one(executor, &parsed, cancel).await {
        Some(resp) => json_response(200, resp),
        None => McpHttpResponse {
            status: 202,
            headers: Vec::new(),
            body: None,
        },
    }
}
