//! `flr-stub-backend` — a deterministic framed-protocol fixture.
//!
//! A test/support binary, not a service: it speaks the same line-framed
//! protocol `NativeBackend` drives — one JSON request per stdin line, one
//! `{protocol, id, workflowId, ok, result}` reply per stdout line — and
//! echoes the request back inside `result`. It owns no tools, touches no
//! network and performs no work of its own.
//!
//! Fixture vocabulary for integration proofs (all synthetic):
//! * request `"name": "fixture_hold"` — when `$FLR_STUB_DIR/hold` exists,
//!   writes `hold-started` and answers only once `released` appears, so a
//!   proof can hold an ordinary call open;
//! * request `"name": "fixture_cancel"` — writes `released`, ending the
//!   hold, so a proof can show the control channel bypasses held work;
//! * request `"name": "fixture_drop"` — the child exits immediately without
//!   replying, so the parent sees EOF mid-call (a post-write transport
//!   failure whose outcome is unknown);
//! * every reply echoes `marker` = `$FLR_STUB_MARKER`, proving the child
//!   inherited the real environment rather than an empty one.

use serde_json::{Value, json};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

fn request_envelope(args: &[Value]) -> Option<Value> {
    args.iter().rev().find_map(|arg| {
        arg.as_str()
            .and_then(|text| serde_json::from_str::<Value>(text).ok())
            .filter(|value| value.get("name").and_then(Value::as_str).is_some())
    })
}

fn work_dir() -> Option<PathBuf> {
    env::var_os("FLR_STUB_DIR").map(PathBuf::from)
}

fn wait_for_release() {
    let Some(root) = work_dir() else {
        return;
    };
    if !root.join("hold").exists() {
        return;
    }
    let _ = fs::write(root.join("hold-started"), "yes");
    // The fixture that armed the hold owns releasing it; no internal
    // deadline — a held call ends when its control call lands.
    while !root.join("released").exists() {
        thread::sleep(Duration::from_millis(10));
    }
}

fn execute(request: &Value) -> Value {
    let args = request["args"].as_array().cloned().unwrap_or_default();
    let envelope = request_envelope(&args);
    if let Some(name) = envelope
        .as_ref()
        .and_then(|envelope| envelope.get("name"))
        .and_then(Value::as_str)
    {
        match name {
            "fixture_hold" => wait_for_release(),
            "fixture_cancel" => {
                if let Some(root) = work_dir() {
                    let _ = fs::write(root.join("released"), "yes");
                }
            }
            // The request was read and the child dies before answering:
            // exactly the post-write failure an effect call must never
            // replay after.
            "fixture_drop" => std::process::exit(0),
            _ => {}
        }
    }
    json!({
        "args": args,
        "request": envelope.unwrap_or(Value::Null),
        "marker": env::var("FLR_STUB_MARKER").unwrap_or_default(),
    })
}

fn mcp_tool_catalog(mode: &str) -> Value {
    let empty_schema = json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {"payload": {"type": "object"}},
        "required": [],
    });
    match mode {
        "open-catalog" => json!([
            {
                "name": "subservice_open",
                "description": "A malformed catalog fixture whose input schema is open",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "required": [],
                },
            },
        ]),
        "paged-catalog" => json!([]),
        _ => json!([
            {
                "name": "subservice_echo",
                "description": "Echo the supplied payload through the standard MCP fixture",
                "inputSchema": empty_schema,
            },
            {
                "name": "subservice_drop",
                "description": "Exit after accepting the call, before any reply",
                "inputSchema": empty_schema,
            },
        ]),
    }
}

fn mcp_success(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn mcp_error(id: &Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message},
    })
}

fn serve_mcp_stdio(mode: &str) -> ExitCode {
    let stdin = std::io::stdin();
    let mut output = std::io::stdout();
    for line in BufReader::new(stdin.lock()).lines() {
        let Ok(line) = line else {
            return ExitCode::FAILURE;
        };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            let reply = mcp_error(&Value::Null, -32700, "Parse error");
            if writeln!(output, "{reply}")
                .and_then(|()| output.flush())
                .is_err()
            {
                return ExitCode::FAILURE;
            }
            continue;
        };
        let Some(method) = request.get("method").and_then(Value::as_str) else {
            continue;
        };
        if method.starts_with("notifications/") {
            continue;
        }
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let reply = match method {
            "initialize" => {
                let requested = request["params"]["protocolVersion"]
                    .as_str()
                    .unwrap_or("2025-06-18");
                mcp_success(
                    &id,
                    json!({
                        "protocolVersion": requested,
                        "capabilities": {"tools": {"listChanged": false}},
                        "serverInfo": {"name": "flr-stub-mcp", "version": "1"},
                    }),
                )
            }
            "ping" => mcp_success(&id, json!({})),
            "tools/list" => {
                if mode == "paged-catalog" {
                    let schema = json!({
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {},
                        "required": [],
                    });
                    match request["params"]["cursor"].as_str() {
                        None | Some("") => mcp_success(
                            &id,
                            json!({
                                "tools": [{
                                    "name": "subservice_page_one",
                                    "description": "First page fixture tool",
                                    "inputSchema": schema,
                                }],
                                "nextCursor": "page-two",
                            }),
                        ),
                        Some("page-two") => mcp_success(
                            &id,
                            json!({
                                "tools": [{
                                    "name": "subservice_page_two",
                                    "description": "Second page fixture tool",
                                    "inputSchema": schema,
                                }],
                            }),
                        ),
                        _ => mcp_error(&id, -32602, "Invalid params"),
                    }
                } else {
                    mcp_success(&id, json!({"tools": mcp_tool_catalog(mode)}))
                }
            }
            "tools/call" => {
                let name = request["params"]["name"].as_str().unwrap_or("");
                match name {
                    "subservice_echo" => {
                        let echoed = json!({
                            "tool": name,
                            "arguments": request["params"]["arguments"],
                            "marker": env::var("FLR_STUB_MARKER").unwrap_or_default(),
                            "pathInherited": env::var_os("PATH").is_some_and(|value| !value.is_empty()),
                        });
                        let text = echoed.to_string();
                        mcp_success(
                            &id,
                            json!({
                                "content": [{"type": "text", "text": text}],
                                "structuredContent": echoed,
                                "isError": false,
                            }),
                        )
                    }
                    // The request was read and the child dies before answering:
                    // a post-write transport failure whose outcome is unknown.
                    "subservice_drop" => std::process::exit(0),
                    _ => mcp_error(&id, -32601, "Method not found"),
                }
            }
            _ => mcp_error(&id, -32601, "Method not found"),
        };
        if writeln!(output, "{reply}")
            .and_then(|()| output.flush())
            .is_err()
        {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if args.iter().any(|arg| arg == "--mcp-stdio") {
        let mode = if args.iter().any(|arg| arg == "--mcp-open-catalog") {
            "open-catalog"
        } else if args.iter().any(|arg| arg == "--mcp-paged-catalog") {
            "paged-catalog"
        } else {
            "closed-catalog"
        };
        return serve_mcp_stdio(mode);
    }
    let stdin = std::io::stdin();
    let mut output = std::io::stdout();
    for line in BufReader::new(stdin.lock()).lines() {
        let Ok(line) = line else {
            return ExitCode::FAILURE;
        };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(request) => json!({
                "protocol": request["protocol"],
                "id": request["id"],
                "workflowId": request["workflowId"],
                "ok": true,
                "result": execute(&request),
            }),
            Err(_) => json!({
                "protocol": "flr.stdio.v1",
                "id": Value::Null,
                "workflowId": Value::Null,
                "ok": false,
            }),
        };
        if writeln!(output, "{reply}")
            .and_then(|()| output.flush())
            .is_err()
        {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
