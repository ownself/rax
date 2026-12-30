use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::exec::executor::{LocalExecutor, McpContentItem, ToolCallResult};
use crate::exec::mcp_server::McpHttpResponse;

fn json_res(status: u16, payload: Value) -> McpHttpResponse {
    McpHttpResponse {
        status,
        headers: vec![("content-type".to_string(), "application/json".to_string())],
        body: Some(serde_json::to_vec(&payload).unwrap_or_default()),
    }
}

fn map_tool_result(result: ToolCallResult) -> McpHttpResponse {
    if result.is_error == Some(true) {
        let msg: String = result
            .content
            .iter()
            .filter_map(|c| match c {
                McpContentItem::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        let message = if msg.is_empty() {
            "tool execution failed".to_string()
        } else {
            msg
        };
        return json_res(
            200,
            json!({
                "ok": false,
                "isError": true,
                "content": result.content,
                "error": { "code": "TOOL_ERROR", "message": message }
            }),
        );
    }
    json_res(
        200,
        json!({
            "ok": true,
            "isError": false,
            "content": result.content
        }),
    )
}

pub async fn handle_pi_exec_request(
    executor: &LocalExecutor,
    method: &str,
    request_path: &str,
    body: Option<&[u8]>,
    cancel: CancellationToken,
) -> McpHttpResponse {
    if method != "POST" {
        return McpHttpResponse {
            status: 405,
            headers: vec![("allow".to_string(), "POST".to_string())],
            body: Some(b"Method Not Allowed".to_vec()),
        };
    }

    let pathname = request_path.split('?').next().unwrap_or("");
    let Some(op_raw) = pathname.strip_prefix("/exec/") else {
        return json_res(
            404,
            json!({ "ok": false, "error": { "code": "NOT_FOUND", "message": format!("Unknown exec path: {pathname}") } }),
        );
    };
    if op_raw.is_empty() || op_raw.contains('/') {
        return json_res(
            404,
            json!({ "ok": false, "error": { "code": "NOT_FOUND", "message": format!("Unknown exec path: {pathname}") } }),
        );
    }
    let op = op_raw.to_ascii_lowercase();

    let params: serde_json::Map<String, Value> = match body {
        Some(b) if !b.is_empty() => match serde_json::from_slice::<Value>(b) {
            Ok(Value::Object(map)) => map,
            Ok(_) => {
                return json_res(
                    400,
                    json!({ "ok": false, "error": { "code": "INVALID_BODY", "message": "Request body must be a JSON object" } }),
                );
            }
            Err(_) => {
                return json_res(
                    400,
                    json!({ "ok": false, "error": { "code": "PARSE_ERROR", "message": "Invalid JSON body" } }),
                );
            }
        },
        _ => serde_json::Map::new(),
    };

    let get_opt = |k: &str| params.get(k).cloned().unwrap_or(Value::Null);

    match op.as_str() {
        "read" | "fs.read" => {
            let fp = params
                .get("path")
                .or_else(|| params.get("file_path"))
                .cloned()
                .unwrap_or(Value::Null);
            let res = executor
                .call_tool(
                    "Read",
                    json!({ "file_path": fp, "offset": get_opt("offset"), "limit": get_opt("limit") }),
                    cancel,
                )
                .await;
            map_tool_result(res)
        }
        "write" | "fs.write" => {
            let fp = params
                .get("path")
                .or_else(|| params.get("file_path"))
                .cloned()
                .unwrap_or(Value::Null);
            let res = executor
                .call_tool(
                    "Write",
                    json!({ "file_path": fp, "content": get_opt("content") }),
                    cancel,
                )
                .await;
            map_tool_result(res)
        }
        "edit" | "fs.edit" => {
            let fp = params
                .get("path")
                .or_else(|| params.get("file_path"))
                .cloned()
                .unwrap_or(Value::Null);
            let old_str = params
                .get("oldText")
                .or_else(|| params.get("old_string"))
                .cloned()
                .unwrap_or(Value::Null);
            let new_str = params
                .get("newText")
                .or_else(|| params.get("new_string"))
                .cloned()
                .unwrap_or(Value::Null);
            let replace_all = params
                .get("replaceAll")
                .or_else(|| params.get("replace_all"))
                .cloned()
                .unwrap_or(Value::Null);
            let res = executor
                .call_tool(
                    "Edit",
                    json!({ "file_path": fp, "old_string": old_str, "new_string": new_str, "replace_all": replace_all }),
                    cancel,
                )
                .await;
            map_tool_result(res)
        }
        "ls" | "readdir" | "fs.readdir" => {
            let p = params
                .get("path")
                .cloned()
                .unwrap_or_else(|| Value::String(String::new()));
            let res = executor.call_tool("ReadDir", json!({ "path": p }), cancel).await;
            map_tool_result(res)
        }
        "find" | "glob" | "fs.glob" => {
            let p = params
                .get("path")
                .or_else(|| params.get("cwd"))
                .cloned()
                .unwrap_or(Value::Null);
            let res = executor
                .call_tool(
                    "Glob",
                    json!({ "pattern": get_opt("pattern"), "path": p, "limit": get_opt("limit") }),
                    cancel,
                )
                .await;
            map_tool_result(res)
        }
        "grep" | "pi.grep" => {
            let ci = params
                .get("ignoreCase")
                .or_else(|| params.get("case_insensitive"))
                .cloned()
                .unwrap_or(Value::Null);
            let res = executor
                .call_tool(
                    "Grep",
                    json!({
                        "pattern": get_opt("pattern"),
                        "path": get_opt("path"),
                        "glob": get_opt("glob"),
                        "case_insensitive": ci,
                        "limit": get_opt("limit")
                    }),
                    cancel,
                )
                .await;
            map_tool_result(res)
        }
        "bash" | "exec.run" => {
            let timeout_ms = params
                .get("timeout_ms")
                .and_then(|v| v.as_u64())
                .or_else(|| params.get("timeout").and_then(|v| v.as_u64()).map(|s| s * 1000));
            let res = executor
                .call_tool(
                    "Bash",
                    json!({
                        "command": get_opt("command"),
                        "cwd": get_opt("cwd"),
                        "timeout_ms": timeout_ms
                    }),
                    cancel,
                )
                .await;
            map_tool_result(res)
        }
        _ => json_res(
            404,
            json!({ "ok": false, "error": { "code": "UNKNOWN_OP", "message": format!("Unknown exec op: {op}") } }),
        ),
    }
}
