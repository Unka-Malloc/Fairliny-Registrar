//! End-to-end conversion proofs: internal Rust handlers, a standard MCP
//! stdio subservice and A4MC-shaped channel primitives all become one
//! controlled MCP boundary.

use fairliny_registrar::{
    COMPATIBLE_PROTOCOL_REVISIONS, CallerContext, Dispatcher, MAX_MCP_FRAME_BYTES,
    McpServerDefinition, McpServerEngine, McpStdioBackend, McpStdioSpec, PROTOCOL_REVISION,
    ToolSpec, channel_primitive_registration, in_process_registration, serve_stdio,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

const STUB: &str = env!("CARGO_BIN_EXE_flr-stub-backend");

fn closed_schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": properties,
        "required": required,
    })
}

fn tool(name: &str, description: &str, schema: Value, effect: bool) -> ToolSpec {
    ToolSpec::declared(name, Some(description), schema, false, effect).unwrap()
}

fn frame(id: i64, method: &str, params: Value) -> Vec<u8> {
    let mut encoded = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
    .to_string()
    .into_bytes();
    encoded.push(b'\n');
    encoded
}

fn initialize_frame() -> Vec<u8> {
    frame(
        1,
        "initialize",
        json!({
            "protocolVersion": PROTOCOL_REVISION,
            "capabilities": {},
            "clientInfo": {"name": "conversion-proof", "version": "1"},
        }),
    )
}

fn run_session(
    dispatcher: Dispatcher,
    provider: &str,
    authenticated: bool,
    frames: Vec<Vec<u8>>,
) -> Vec<Value> {
    let engine = McpServerEngine::new(
        McpServerDefinition {
            protocol_revision: PROTOCOL_REVISION,
            compatible_protocol_revisions: COMPATIBLE_PROTOCOL_REVISIONS,
            server_name: "conversion-proof",
            server_version: "1",
            max_message_bytes: MAX_MCP_FRAME_BYTES,
        },
        dispatcher,
    )
    .unwrap();
    let caller = CallerContext {
        provider_id: provider.to_owned(),
        attributes: Default::default(),
        authenticated,
    };
    let input = frames.concat();
    let output = serve_stdio(&engine, &caller, Cursor::new(input), Vec::new()).unwrap();
    String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn response(responses: &[Value], id: i64) -> &Value {
    responses
        .iter()
        .find(|response| response["id"].as_i64() == Some(id))
        .expect("response id exists")
}

#[derive(Default)]
struct MockChannelState {
    sent_keys: BTreeSet<String>,
    updates: Vec<Value>,
}

fn union_dispatcher() -> (Dispatcher, Arc<Mutex<MockChannelState>>) {
    let rust = in_process_registration(
        "rust-internal",
        "1",
        vec![tool(
            "rust_ping",
            "Ping the in-process Rust capability",
            closed_schema(json!({"payload": {"type": "object"}}), &[]),
            false,
        )],
        // `caller-b` is a real service caller because this registration
        // admits it, but it remains outside the subservice/channel owner
        // allowlists: the fail-closed proof below exercises the strict
        // per-registration boundary rather than mere transport rejection.
        vec!["caller-a".to_owned(), "caller-b".to_owned()],
        |request| {
            Ok(json!({"source": "rust", "tool": request.tool, "arguments": request.arguments}))
        },
    )
    .unwrap();

    let mut spec = McpStdioSpec::new(STUB, vec!["--mcp-stdio".to_owned()]).unwrap();
    spec.env
        .insert("FLR_STUB_MARKER".to_owned(), "mcp-child".to_owned());
    let subservice = McpStdioBackend::discover_registration(
        "standard-subservice",
        "1",
        vec!["caller-a".to_owned()],
        spec,
        &[],
        &["subservice_drop"],
    )
    .unwrap();

    let received = Arc::new(Mutex::new(MockChannelState::default()));
    let send_state = Arc::clone(&received);
    let receive_state = Arc::clone(&received);
    let send_schema = closed_schema(
        json!({
            "chatId": {"type": "string", "minLength": 1},
            "text": {"type": "string", "minLength": 1},
            "idempotencyKey": {"type": "string", "minLength": 1},
        }),
        &["chatId", "text", "idempotencyKey"],
    );
    let receive_schema = closed_schema(
        json!({"limit": {"type": "integer", "minimum": 1, "maximum": 16}}),
        &[],
    );
    let channel = channel_primitive_registration(
        "mock-a4mc-channel",
        "1",
        vec!["caller-a".to_owned()],
        tool(
            "a4mc_send",
            "Send a normalized channel message with an idempotency key",
            send_schema,
            true,
        ),
        tool(
            "a4mc_receive",
            "Receive normalized channel updates",
            receive_schema,
            false,
        ),
        move |request| {
            let arguments = request.arguments;
            let key = arguments["idempotencyKey"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            let update = json!({
                "kind": "message",
                "chatId": arguments["chatId"],
                "text": arguments["text"],
            });
            let mut state = send_state.lock().unwrap();
            let duplicate = !state.sent_keys.insert(key.clone());
            if !duplicate {
                state.updates.push(update);
            }
            Ok(json!({
                "receipt": {
                    "messageId": "mock-message-1",
                    "idempotencyKey": key,
                },
                "sent": !duplicate,
                "deduplicated": duplicate,
            }))
        },
        move |request| {
            let limit = request
                .arguments
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(16) as usize;
            let mut state = receive_state.lock().unwrap();
            let count = state.updates.len().min(limit);
            let page = state.updates.drain(..count).collect::<Vec<_>>();
            Ok(json!({"updates": page, "remaining": state.updates.len()}))
        },
    )
    .unwrap();

    (
        Dispatcher::from_registrations(vec![rust, subservice, channel]).unwrap(),
        received,
    )
}

#[test]
fn converted_internal_capabilities_serve_list_search_and_call() {
    let (dispatcher, _) = union_dispatcher();
    let observing = dispatcher.clone();
    let serving = dispatcher.clone();
    let responses = run_session(
        dispatcher,
        "caller-a",
        true,
        vec![
            initialize_frame(),
            frame(2, "tools/list", json!({})),
            frame(
                3,
                "tools/search",
                json!({"query": "send normalized channel message", "limit": 3}),
            ),
            frame(
                4,
                "tools/call",
                json!({
                    "name": "rust_ping",
                    "arguments": {"payload": {"probe": true}},
                }),
            ),
            frame(
                5,
                "tools/call",
                json!({
                    "name": "subservice_echo",
                    "arguments": {"payload": {"probe": "mcp"}},
                }),
            ),
            frame(
                6,
                "tools/call",
                json!({
                    "name": "a4mc_send",
                    "arguments": {
                        "chatId": "chat-1",
                        "text": "hello channel",
                        "idempotencyKey": "send-1",
                    },
                }),
            ),
        ],
    );

    let tools = response(&responses, 2)["result"]["tools"]
        .as_array()
        .unwrap();
    let names = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        vec![
            "rust_ping",
            "subservice_echo",
            "subservice_drop",
            "a4mc_send",
            "a4mc_receive",
        ]
    );
    // The generic document-retrieval tools are no longer part of the MCP
    // catalog boundary.
    assert!(!names.contains(&"text_search"));
    assert!(!names.contains(&"text_similarity"));

    let search = &response(&responses, 3)["result"];
    assert_eq!(search["tools"][0]["name"], "a4mc_send");
    assert_eq!(search["matches"][0]["name"], "a4mc_send");

    assert_eq!(
        response(&responses, 4)["result"]["structuredContent"]["source"],
        "rust"
    );
    let subservice = &response(&responses, 5)["result"]["structuredContent"];
    assert_eq!(subservice["tool"], "subservice_echo");
    assert_eq!(subservice["arguments"]["payload"]["probe"], "mcp");
    assert_eq!(subservice["marker"], "mcp-child");
    assert_eq!(subservice["pathInherited"], true);

    let sent = &response(&responses, 6)["result"]["structuredContent"];
    assert_eq!(sent["sent"], true);
    assert_eq!(sent["receipt"]["idempotencyKey"], "send-1");
    // `tools/call` frames execute on parallel worker slots by design, so the
    // idempotent retry and receive half of the primitive pair are driven in
    // later sessions after the first send has observably settled.
    let retry_responses = run_session(
        serving.clone(),
        "caller-a",
        true,
        vec![
            initialize_frame(),
            frame(
                2,
                "tools/call",
                json!({
                    "name": "a4mc_send",
                    "arguments": {
                        "chatId": "chat-1",
                        "text": "hello channel",
                        "idempotencyKey": "send-1",
                    },
                }),
            ),
        ],
    );
    let retry = &response(&retry_responses, 2)["result"]["structuredContent"];
    assert_eq!(retry["sent"], false);
    assert_eq!(retry["deduplicated"], true);
    assert_eq!(retry["receipt"]["idempotencyKey"], "send-1");

    let receive_responses = run_session(
        serving,
        "caller-a",
        true,
        vec![
            initialize_frame(),
            frame(
                2,
                "tools/call",
                json!({
                    "name": "a4mc_receive",
                    "arguments": {"limit": 4},
                }),
            ),
        ],
    );
    let received = &response(&receive_responses, 2)["result"]["structuredContent"];
    assert_eq!(received["updates"][0]["kind"], "message");
    assert_eq!(received["updates"][0]["text"], "hello channel");
    assert_eq!(received["remaining"], 0);

    let stats = observing.stats_snapshot();
    assert_eq!(stats.totals.registration_count, 3);
    assert_eq!(stats.totals.tool_count, 5);
    assert_eq!(stats.totals.invocations.total, 5);
    assert_eq!(stats.totals.invocations.admitted, 5);
    assert_eq!(stats.totals.invocations.succeeded, 5);
    assert_eq!(stats.totals.invocations.refused, 0);
    assert_eq!(stats.registrations[0].tools[0].invocations.succeeded, 1);
    assert_eq!(stats.registrations[1].tools[0].invocations.succeeded, 1);
    assert_eq!(stats.registrations[2].tools[0].invocations.succeeded, 2);
    assert_eq!(stats.registrations[2].tools[1].invocations.succeeded, 1);
}

#[test]
fn an_unadmitted_caller_is_fail_closed_before_any_converted_handler() {
    let (dispatcher, received) = union_dispatcher();
    let observing = dispatcher.clone();
    let responses = run_session(
        dispatcher,
        "caller-b",
        true,
        vec![
            initialize_frame(),
            frame(
                2,
                "tools/call",
                json!({
                    "name": "a4mc_send",
                    "arguments": {
                        "chatId": "chat-1",
                        "text": "must never send",
                        "idempotencyKey": "forbidden-1",
                    },
                }),
            ),
            frame(
                3,
                "tools/call",
                json!({
                    "name": "subservice_echo",
                    "arguments": {"payload": {"probe": "forbidden"}},
                }),
            ),
        ],
    );
    for id in [2, 3] {
        let result = &response(&responses, id)["result"];
        assert_eq!(result["isError"], true);
        assert_eq!(
            result["structuredContent"]["reasonCode"],
            "remote_operation_not_allowed"
        );
        assert_eq!(result["structuredContent"]["retryable"], false);
    }
    assert!(received.lock().unwrap().updates.is_empty());
    let stats = observing.stats_snapshot();
    assert_eq!(stats.totals.invocations.admitted, 0);
    assert_eq!(stats.totals.invocations.refused, 2);
    assert_eq!(stats.totals.invocations.succeeded, 0);
}

#[test]
fn a_lost_effect_call_in_a_standard_mcp_subservice_reports_outcome_unknown() {
    let (dispatcher, _) = union_dispatcher();
    let responses = run_session(
        dispatcher,
        "caller-a",
        true,
        vec![
            initialize_frame(),
            frame(
                2,
                "tools/call",
                json!({
                    "name": "subservice_drop",
                    "arguments": {},
                }),
            ),
        ],
    );
    let result = &response(&responses, 2)["result"];
    assert_eq!(result["isError"], true);
    assert_eq!(
        result["structuredContent"]["reasonCode"],
        "mcp_outcome_unknown"
    );
    assert_eq!(result["structuredContent"]["requestMayHaveExecuted"], true);
    assert_eq!(result["structuredContent"]["retryable"], false);
}

#[test]
fn standard_mcp_discovery_preserves_paginated_catalog_order() {
    let spec = McpStdioSpec::new(
        STUB,
        vec!["--mcp-stdio".to_owned(), "--mcp-paged-catalog".to_owned()],
    )
    .unwrap();
    let registration = McpStdioBackend::discover_registration(
        "paged-subservice",
        "1",
        vec!["caller-a".to_owned()],
        spec,
        &[],
        &[],
    )
    .unwrap();
    let dispatcher = Dispatcher::from_registrations(vec![registration]).unwrap();
    assert_eq!(
        dispatcher.catalog_names(),
        vec!["subservice_page_one", "subservice_page_two"]
    );
}

#[test]
fn an_open_standard_mcp_catalog_schema_fails_before_serving() {
    let spec = McpStdioSpec::new(
        STUB,
        vec!["--mcp-stdio".to_owned(), "--mcp-open-catalog".to_owned()],
    )
    .unwrap();
    let error = McpStdioBackend::discover_registration(
        "open-subservice",
        "1",
        vec!["caller-a".to_owned()],
        spec,
        &[],
        &[],
    )
    .err()
    .expect("an open discovered schema must fail closed");
    assert_eq!(error.to_string(), "flr_tool_spec_invalid");
}
