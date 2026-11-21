use super::*;
use std::io::Cursor;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

struct FixtureApp;

impl McpApplication for FixtureApp {
    type CallerContext = String;

    fn tool_catalog(&self) -> Vec<Value> {
        vec![serde_json::json!({
            "name":"fixture_tool",
            "inputSchema":{"type":"object","additionalProperties":false}
        })]
    }

    // `has_tool` is deliberately not overridden: the fixture exercises the
    // trait's catalog-walking default on every `tools/call` below.

    fn validate_tool_arguments(&self, name: &str, arguments: &Map<String, Value>) -> bool {
        name == "fixture_tool" && arguments.is_empty()
    }

    fn call_tool(
        &self,
        context: McpToolCallContext<'_, Self::CallerContext>,
        _: &str,
        _: &Map<String, Value>,
    ) -> std::result::Result<Value, McpApplicationError> {
        assert!(!context.cancelled.load(Ordering::Acquire));
        Ok(serde_json::json!({"caller": context.caller}))
    }
}

fn engine(name: &'static str, revision: &'static str) -> McpServerEngine<FixtureApp> {
    engine_with_compatible_revisions(name, revision, &[])
}

fn engine_with_compatible_revisions(
    name: &'static str,
    revision: &'static str,
    compatible_protocol_revisions: &'static [&'static str],
) -> McpServerEngine<FixtureApp> {
    McpServerEngine::new(
        McpServerDefinition {
            protocol_revision: revision,
            compatible_protocol_revisions,
            server_name: name,
            server_version: "1.0.0",
            max_message_bytes: 4096,
        },
        FixtureApp,
    )
    .unwrap()
}

#[test]
fn initialize_negotiates_an_explicit_compatible_revision() {
    let engine = engine_with_compatible_revisions("fixture", "2025-06-18", &["2025-11-25"]);
    let session = McpSessionState::default();
    let response = engine
        .handle(
            &session,
            &"caller:fixture".to_owned(),
            McpMessage::request(
                1_i64,
                "initialize",
                Some(object(serde_json::json!({
                    "protocolVersion":"2025-11-25",
                    "capabilities":{},
                    "clientInfo":{"name":"fixture","version":"1"}
                }))),
            )
            .unwrap(),
        )
        .unwrap()
        .to_value();

    assert_eq!(response["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(session.protocol_revision(), Some("2025-11-25"));
    assert!(session.initialized());
}

#[test]
fn engine_is_parameterized_without_outbound_revision_aliasing() {
    let subagent = engine("subagent", "2025-06-18");
    let outbound = engine("outbound", "2025-11-25");
    assert_eq!(subagent.definition().protocol_revision, "2025-06-18");
    assert_eq!(outbound.definition().protocol_revision, "2025-11-25");
    assert_ne!(
        subagent.definition().protocol_revision,
        outbound.definition().protocol_revision
    );
}

#[test]
fn initialize_list_and_call_share_the_closed_engine() {
    let engine = engine("fixture", "2025-06-18");
    let session = McpSessionState::default();
    let caller = "caller:fixture".to_owned();
    let initialize = McpMessage::request(
        1_i64,
        "initialize",
        Some(object(serde_json::json!({
            "protocolVersion":"2025-06-18",
            "capabilities":{},
            "clientInfo":{"name":"fixture","version":"1"},
            "_meta":{"client":"fixture"}
        }))),
    )
    .unwrap();
    let initialized = engine
        .handle(&session, &caller, initialize)
        .unwrap()
        .to_value();
    assert_eq!(initialized["result"]["serverInfo"]["name"], "fixture");
    assert!(session.initialized());

    let list = engine
        .handle(
            &session,
            &caller,
            McpMessage::request(
                2_i64,
                "tools/list",
                Some(object(serde_json::json!({"_meta":{"progressToken":2}}))),
            )
            .unwrap(),
        )
        .unwrap()
        .to_value();
    assert_eq!(list["result"]["tools"][0]["name"], "fixture_tool");
    let called = engine
        .handle(
            &session,
            &caller,
            McpMessage::request(
                3_i64,
                "tools/call",
                Some(object(serde_json::json!({
                    "name":"fixture_tool",
                    "arguments":{},
                    "_meta":{"progressToken":3}
                }))),
            )
            .unwrap(),
        )
        .unwrap()
        .to_value();
    assert_eq!(
        called["result"]["structuredContent"]["caller"],
        "caller:fixture"
    );
}

#[test]
fn standard_metadata_does_not_admit_unknown_or_malformed_params() {
    let engine = engine("fixture", "2025-06-18");
    let session = McpSessionState::default();
    let caller = "caller:fixture".to_owned();
    let initialize = McpMessage::request(
        1_i64,
        "initialize",
        Some(object(serde_json::json!({
            "protocolVersion":"2025-06-18",
            "capabilities":{},
            "clientInfo":{"name":"fixture","version":"1"}
        }))),
    )
    .unwrap();
    engine.handle(&session, &caller, initialize).unwrap();

    for params in [
        serde_json::json!({"_meta":"invalid"}),
        serde_json::json!({"unexpected":true}),
        serde_json::json!({"cursor":false}),
    ] {
        let response = engine
            .handle(
                &session,
                &caller,
                McpMessage::request(2_i64, "tools/list", Some(object(params))).unwrap(),
            )
            .unwrap()
            .to_value();
        assert_eq!(response["error"]["code"], -32602);
    }
}

struct SearchApp {
    projection: ToolProjection,
}

fn search_catalog() -> Vec<Value> {
    vec![
        serde_json::json!({
            "name":"conversation_delete",
            "description":"Delete a conversation and all of its messages",
            "inputSchema":{"type":"object","additionalProperties":false,"properties":{},"required":[]}
        }),
        serde_json::json!({
            "name":"conversation_list",
            "description":"List every conversation in the workspace",
            "inputSchema":{"type":"object","additionalProperties":false,"properties":{},"required":[]}
        }),
        serde_json::json!({
            "name":"email_send",
            "description":"Send an email message to a recipient",
            "inputSchema":{"type":"object","additionalProperties":false,"properties":{},"required":[]}
        }),
        serde_json::json!({
            "name":"file_read",
            "description":"Read a local file from disk",
            "inputSchema":{"type":"object","additionalProperties":false,"properties":{},"required":[]}
        }),
    ]
}

impl McpApplication for SearchApp {
    type CallerContext = String;

    fn tool_catalog(&self) -> Vec<Value> {
        search_catalog()
    }

    fn tool_projection(&self) -> ToolProjection {
        self.projection
    }

    fn validate_tool_arguments(&self, name: &str, arguments: &Map<String, Value>) -> bool {
        arguments.is_empty()
            && search_catalog()
                .iter()
                .any(|tool| tool.get("name").and_then(Value::as_str) == Some(name))
    }

    fn call_tool(
        &self,
        context: McpToolCallContext<'_, Self::CallerContext>,
        name: &str,
        _: &Map<String, Value>,
    ) -> std::result::Result<Value, McpApplicationError> {
        Ok(serde_json::json!({"tool": name, "caller": context.caller}))
    }
}

fn search_engine() -> McpServerEngine<SearchApp> {
    search_engine_with(ToolProjection::Full)
}

fn search_engine_with(projection: ToolProjection) -> McpServerEngine<SearchApp> {
    McpServerEngine::new(
        McpServerDefinition {
            protocol_revision: "2025-06-18",
            compatible_protocol_revisions: &[],
            server_name: "search-fixture",
            server_version: "1.0.0",
            max_message_bytes: MAX_MCP_FRAME_BYTES,
        },
        SearchApp { projection },
    )
    .unwrap()
}

fn initialize_search_session(
    engine: &McpServerEngine<SearchApp>,
    session: &McpSessionState,
) -> String {
    let caller = "caller:search".to_owned();
    let initialized = engine
        .handle(
            session,
            &caller,
            McpMessage::request(
                1_i64,
                "initialize",
                Some(object(serde_json::json!({
                    "protocolVersion":"2025-06-18",
                    "capabilities":{},
                    "clientInfo":{"name":"search-fixture","version":"1"}
                }))),
            )
            .unwrap(),
        )
        .unwrap()
        .to_value();
    assert_eq!(
        initialized["result"]["serverInfo"]["name"],
        "search-fixture"
    );
    caller
}

#[test]
fn tools_search_returns_a_ranked_callable_subset_after_initialize() {
    let engine = search_engine();
    let session = McpSessionState::default();
    let caller = "caller:search".to_owned();

    // The endpoint is session-gated exactly like tools/list.
    let before = engine
        .handle(
            &session,
            &caller,
            McpMessage::request(
                1_i64,
                "tools/search",
                Some(object(serde_json::json!({"query":"delete a conversation"}))),
            )
            .unwrap(),
        )
        .unwrap()
        .to_value();
    assert_eq!(before["error"]["code"], -32002);

    let caller = initialize_search_session(&engine, &session);
    let found = engine
        .handle(
            &session,
            &caller,
            McpMessage::request(
                2_i64,
                "tools/search",
                Some(object(serde_json::json!({
                    "query":"delete a conversation",
                    "limit":2
                }))),
            )
            .unwrap(),
        )
        .unwrap()
        .to_value();
    assert_eq!(found["result"]["query"], "delete a conversation");
    assert_eq!(found["result"]["limit"], 2);
    assert_eq!(found["result"]["semanticRerank"], true);
    assert_eq!(found["result"]["tools"][0]["name"], "conversation_delete");
    assert_eq!(found["result"]["matches"][0]["name"], "conversation_delete");
    assert!(found["result"]["matches"][0]["score"].as_f64().unwrap() > 0.0);
    assert!(found["result"]["total"].as_u64().unwrap() >= 2);
    let tools = found["result"]["tools"].as_array().unwrap();
    assert!(tools.len() <= 2);
    assert!(
        tools.iter().all(|tool| tool["name"] != "email_send"),
        "the unrelated tool must not enter the projected subset"
    );

    // The complete catalog is still served by tools/list.
    let list = engine
        .handle(
            &session,
            &caller,
            McpMessage::request(3_i64, "tools/list", Some(Map::new())).unwrap(),
        )
        .unwrap()
        .to_value();
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 4);

    // A search result is a complete catalog entry: it is callable as-is.
    let called = engine
        .handle(
            &session,
            &caller,
            McpMessage::request(
                4_i64,
                "tools/call",
                Some(object(serde_json::json!({
                    "name":"conversation_delete",
                    "arguments":{}
                }))),
            )
            .unwrap(),
        )
        .unwrap()
        .to_value();
    assert_eq!(
        called["result"]["structuredContent"]["tool"],
        "conversation_delete"
    );
}

#[test]
fn tools_search_rejects_malformed_params() {
    let engine = search_engine();
    let session = McpSessionState::default();
    let caller = initialize_search_session(&engine, &session);
    let over_long = "x".repeat(MAX_SEARCH_QUERY_BYTES + 1);
    for (offset, params) in [
        serde_json::json!({}),
        serde_json::json!({"query":""}),
        serde_json::json!({"query":"   "}),
        serde_json::json!({"query":7}),
        serde_json::json!({"query":"file","limit":0}),
        serde_json::json!({"query":"file","limit":101}),
        serde_json::json!({"query":"file","limit":1.5}),
        serde_json::json!({"query":"file","unexpected":true}),
        serde_json::json!({"query":"file","_meta":"no"}),
        serde_json::json!({"query":over_long}),
    ]
    .into_iter()
    .enumerate()
    {
        let response = engine
            .handle(
                &session,
                &caller,
                McpMessage::request(
                    10_i64 + offset as i64,
                    "tools/search",
                    Some(object(params.clone())),
                )
                .unwrap(),
            )
            .unwrap()
            .to_value();
        assert_eq!(
            response["error"]["code"], -32602,
            "malformed tools/search params must be refused: {params}"
        );
    }

    // A query with no indexed term is a valid empty answer, not an error.
    let empty = engine
        .handle(
            &session,
            &caller,
            McpMessage::request(
                30_i64,
                "tools/search",
                Some(object(serde_json::json!({"query":"zzzznotatool"}))),
            )
            .unwrap(),
        )
        .unwrap()
        .to_value();
    assert_eq!(empty["result"]["total"], 0);
    assert!(empty["result"]["tools"].as_array().unwrap().is_empty());

    // Unknown methods remain method-not-found, not a search fallthrough.
    let unknown = engine
        .handle(
            &session,
            &caller,
            McpMessage::request(31_i64, "tools/unknown", Some(Map::new())).unwrap(),
        )
        .unwrap()
        .to_value();
    assert_eq!(unknown["error"]["code"], -32601);
}

#[test]
fn top_k_tools_list_projection_is_opt_in_and_keeps_the_full_list_available() {
    // The traditional deployment advertises no projection and refuses a
    // query-bearing list instead of silently ignoring it.
    let full = search_engine();
    let full_session = McpSessionState::default();
    let caller = "caller:search".to_owned();
    let initialized = full
        .handle(
            &full_session,
            &caller,
            McpMessage::request(
                1_i64,
                "initialize",
                Some(object(serde_json::json!({
                    "protocolVersion":"2025-06-18",
                    "capabilities":{},
                    "clientInfo":{"name":"search-fixture","version":"1"}
                }))),
            )
            .unwrap(),
        )
        .unwrap()
        .to_value();
    assert!(
        initialized["result"]["capabilities"]["tools"]
            .get("projection")
            .is_none(),
        "a full-list deployment must not advertise projection"
    );
    let refused = full
        .handle(
            &full_session,
            &caller,
            McpMessage::request(
                2_i64,
                "tools/list",
                Some(object(serde_json::json!({"query":"delete a conversation"}))),
            )
            .unwrap(),
        )
        .unwrap()
        .to_value();
    assert_eq!(refused["error"]["code"], -32602);

    // A Top-K deployment advertises the mode; a query projects the ranked
    // subset while a query-less list still returns every catalog entry.
    let projected = search_engine_with(ToolProjection::TopK { limit: 2 });
    let session = McpSessionState::default();
    let caller = initialize_search_session(&projected, &session);
    let initialized = projected
        .handle(
            &session,
            &caller,
            McpMessage::request(
                2_i64,
                "initialize",
                Some(object(serde_json::json!({
                    "protocolVersion":"2025-06-18",
                    "capabilities":{},
                    "clientInfo":{"name":"search-fixture","version":"1"}
                }))),
            )
            .unwrap(),
        )
        .unwrap()
        .to_value();
    assert_eq!(
        initialized["result"]["capabilities"]["tools"]["projection"]["mode"],
        "top_k"
    );
    assert_eq!(
        initialized["result"]["capabilities"]["tools"]["projection"]["limit"],
        2
    );

    let list = projected
        .handle(
            &session,
            &caller,
            McpMessage::request(
                3_i64,
                "tools/list",
                Some(object(serde_json::json!({
                    "query":"delete a conversation",
                    "limit":1
                }))),
            )
            .unwrap(),
        )
        .unwrap()
        .to_value();
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 1);
    assert_eq!(list["result"]["tools"][0]["name"], "conversation_delete");
    assert_eq!(list["result"]["projection"]["mode"], "top_k");
    assert_eq!(
        list["result"]["projection"]["query"],
        "delete a conversation"
    );
    assert_eq!(list["result"]["projection"]["limit"], 1);
    assert_eq!(list["result"]["projection"]["catalogSize"], 4);
    assert_eq!(list["result"]["projection"]["semanticRerank"], true);
    assert!(list["result"]["projection"]["total"].as_u64().unwrap() >= 2);

    // The same request without a query is the compatibility switch: the
    // caller gets the traditional full catalog.
    let full_list = projected
        .handle(
            &session,
            &caller,
            McpMessage::request(4_i64, "tools/list", Some(Map::new())).unwrap(),
        )
        .unwrap()
        .to_value();
    assert_eq!(full_list["result"]["tools"].as_array().unwrap().len(), 4);
    assert!(full_list["result"].get("projection").is_none());

    // A projected entry is complete and callable, and an unprojected entry
    // is still callable because projection only shapes tools/list.
    for (id, name) in [(5_i64, "conversation_delete"), (6_i64, "email_send")] {
        let called = projected
            .handle(
                &session,
                &caller,
                McpMessage::request(
                    id,
                    "tools/call",
                    Some(object(serde_json::json!({
                        "name":name,
                        "arguments":{}
                    }))),
                )
                .unwrap(),
            )
            .unwrap()
            .to_value();
        assert_eq!(called["result"]["structuredContent"]["tool"], name);
    }
}

#[test]
fn top_k_projection_rejects_malformed_and_oversized_requests() {
    let engine = search_engine_with(ToolProjection::TopK { limit: 3 });
    let session = McpSessionState::default();
    let caller = initialize_search_session(&engine, &session);
    let over_long = "x".repeat(MAX_SEARCH_QUERY_BYTES + 1);
    for (offset, params) in [
        serde_json::json!({"query":""}),
        serde_json::json!({"query":"   "}),
        serde_json::json!({"query":7}),
        serde_json::json!({"query":"file","limit":0}),
        serde_json::json!({"query":"file","limit":4}),
        serde_json::json!({"query":"file","limit":1.5}),
        serde_json::json!({"limit":2}),
        serde_json::json!({"query":"file","cursor":"next"}),
        serde_json::json!({"query":"file","unexpected":true}),
        serde_json::json!({"query":"file","_meta":"no"}),
        serde_json::json!({"query":over_long}),
    ]
    .into_iter()
    .enumerate()
    {
        let response = engine
            .handle(
                &session,
                &caller,
                McpMessage::request(
                    10_i64 + offset as i64,
                    "tools/list",
                    Some(object(params.clone())),
                )
                .unwrap(),
            )
            .unwrap()
            .to_value();
        assert_eq!(
            response["error"]["code"], -32602,
            "malformed projected tools/list params must be refused: {params}"
        );
    }
}

#[test]
fn an_invalid_top_k_bound_refuses_engine_construction() {
    for limit in [0, MAX_SEARCH_LIMIT + 1] {
        let error = McpServerEngine::new(
            McpServerDefinition {
                protocol_revision: "2025-06-18",
                compatible_protocol_revisions: &[],
                server_name: "search-fixture",
                server_version: "1.0.0",
                max_message_bytes: MAX_MCP_FRAME_BYTES,
            },
            SearchApp {
                projection: ToolProjection::TopK { limit },
            },
        )
        .map(|_| ())
        .expect_err("an out-of-range projection must not serve");
        assert_eq!(error.to_string(), "mcp_tool_projection_invalid");
    }
}
/// An application whose catalog entries and tool results are deliberately
/// larger than the negotiated frame bound.
struct LoudApp;

impl McpApplication for LoudApp {
    type CallerContext = String;

    fn tool_catalog(&self) -> Vec<Value> {
        vec![serde_json::json!({
            "name":"loud_tool",
            "description":"x".repeat(6000),
            "inputSchema":{"type":"object","additionalProperties":false,"properties":{},"required":[]}
        })]
    }

    fn validate_tool_arguments(&self, name: &str, arguments: &Map<String, Value>) -> bool {
        name == "loud_tool" && arguments.is_empty()
    }

    fn call_tool(
        &self,
        _: McpToolCallContext<'_, Self::CallerContext>,
        _: &str,
        _: &Map<String, Value>,
    ) -> std::result::Result<Value, McpApplicationError> {
        Ok(serde_json::json!({"payload": "y".repeat(6000)}))
    }
}

fn loud_engine() -> McpServerEngine<LoudApp> {
    McpServerEngine::new(
        McpServerDefinition {
            protocol_revision: "2025-06-18",
            compatible_protocol_revisions: &[],
            server_name: "loud-fixture",
            server_version: "1.0.0",
            max_message_bytes: 4096,
        },
        LoudApp,
    )
    .unwrap()
}

#[test]
fn an_oversized_answer_becomes_an_explicit_protocol_error() {
    let engine = loud_engine();
    let session = McpSessionState::default();
    let caller = "caller:loud".to_owned();
    engine
        .handle(
            &session,
            &caller,
            McpMessage::request(
                1_i64,
                "initialize",
                Some(object(serde_json::json!({
                    "protocolVersion":"2025-06-18",
                    "capabilities":{},
                    "clientInfo":{"name":"fixture","version":"1"}
                }))),
            )
            .unwrap(),
        )
        .unwrap();

    // Every response-producing tool method reports the same explicit error
    // under the caller's own request id instead of dying in the transport.
    for (id, method, params) in [
        (2_i64, "tools/list", serde_json::json!({})),
        (3_i64, "tools/search", serde_json::json!({"query":"loud"})),
        (
            4_i64,
            "tools/call",
            serde_json::json!({"name":"loud_tool","arguments":{}}),
        ),
    ] {
        let response = engine
            .handle(
                &session,
                &caller,
                McpMessage::request(id, method, Some(object(params))).unwrap(),
            )
            .unwrap()
            .to_value();
        assert_eq!(response["id"], id, "the error keeps the request id");
        assert_eq!(response["error"]["code"], -32000);
        assert_eq!(
            response["error"]["data"]["reasonCode"], "mcp_result_too_large",
            "{method} must report a bounded-result error"
        );
    }
}

/// A tool call that returns only once its own cancellation flag was raised
/// — the proof that the session's input and cancellation handling runs
/// independently of executing calls.
struct GateApp;

impl McpApplication for GateApp {
    type CallerContext = String;

    fn tool_catalog(&self) -> Vec<Value> {
        vec![serde_json::json!({
            "name":"gate_tool",
            "inputSchema":{"type":"object","additionalProperties":false,"properties":{},"required":[]}
        })]
    }

    fn validate_tool_arguments(&self, name: &str, arguments: &Map<String, Value>) -> bool {
        name == "gate_tool" && arguments.is_empty()
    }

    fn call_tool(
        &self,
        context: McpToolCallContext<'_, Self::CallerContext>,
        name: &str,
        _: &Map<String, Value>,
    ) -> std::result::Result<Value, McpApplicationError> {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !context.cancelled.load(Ordering::Acquire) {
            assert!(
                Instant::now() < deadline,
                "the cancellation never reached the executing call"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(serde_json::json!({"tool": name}))
    }
}

fn gate_engine() -> McpServerEngine<GateApp> {
    McpServerEngine::new(
        McpServerDefinition {
            protocol_revision: "2025-06-18",
            compatible_protocol_revisions: &[],
            server_name: "gate-fixture",
            server_version: "1.0.0",
            max_message_bytes: MAX_MCP_FRAME_BYTES,
        },
        GateApp,
    )
    .unwrap()
}

fn stdio_frame(value: Value) -> Vec<u8> {
    let mut frame = value.to_string().into_bytes();
    frame.push(b'\n');
    frame
}

fn responses_by_id(output: &[u8]) -> std::collections::HashMap<i64, Value> {
    output
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice::<Value>(line).unwrap())
        .map(|response| (response["id"].as_i64().unwrap(), response))
        .collect()
}

#[test]
fn stdio_cancellation_is_processed_while_a_call_still_executes() {
    let engine = gate_engine();
    let caller = "caller:gate".to_owned();
    let mut input = Vec::new();
    input.extend(stdio_frame(serde_json::json!({
        "jsonrpc":"2.0","id":1,"method":"initialize",
        "params":{"protocolVersion":"2025-06-18","capabilities":{},
                  "clientInfo":{"name":"fixture","version":"1"}}
    })));
    input.extend(stdio_frame(serde_json::json!({
        "jsonrpc":"2.0","id":2,"method":"tools/call",
        "params":{"name":"gate_tool","arguments":{}}
    })));
    // The cancellation arrives while the call is still executing: input
    // processing must not wait on the call to settle.
    input.extend(stdio_frame(serde_json::json!({
        "jsonrpc":"2.0","method":"notifications/cancelled",
        "params":{"requestId":2}
    })));
    // Another request settles normally while the cancelled call drains.
    input.extend(stdio_frame(serde_json::json!({
        "jsonrpc":"2.0","id":3,"method":"tools/list","params":{}
    })));
    let output = serve_stdio(&engine, &caller, Cursor::new(input), Vec::new()).unwrap();
    let responses = responses_by_id(&output);
    assert_eq!(
        responses[&1]["result"]["serverInfo"]["name"],
        "gate-fixture"
    );
    assert_eq!(
        responses[&2]["error"]["code"], -32800,
        "the executing call settles as cancelled, not as a lost worker"
    );
    assert_eq!(
        responses[&3]["result"]["tools"][0]["name"], "gate_tool",
        "a parallel request is served while the cancelled call drains"
    );
}

#[test]
fn stdio_overload_refuses_the_extra_call_with_its_request_id() {
    let engine = gate_engine();
    let caller = "caller:gate".to_owned();
    let mut input = Vec::new();
    input.extend(stdio_frame(serde_json::json!({
        "jsonrpc":"2.0","id":1,"method":"initialize",
        "params":{"protocolVersion":"2025-06-18","capabilities":{},
                  "clientInfo":{"name":"fixture","version":"1"}}
    })));
    // Every execution slot holds a gated call: each blocks until its own
    // cancellation arrives, so the slots stay occupied deterministically.
    for id in 2..(2 + MAX_STDIO_TOOL_SLOTS as i64) {
        input.extend(stdio_frame(serde_json::json!({
            "jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":"gate_tool","arguments":{}}
        })));
    }
    let refused_id = 2 + MAX_STDIO_TOOL_SLOTS as i64;
    input.extend(stdio_frame(serde_json::json!({
        "jsonrpc":"2.0","id":refused_id,"method":"tools/call",
        "params":{"name":"gate_tool","arguments":{}}
    })));
    // Control traffic is never saturated: each held call is cancelled and
    // settles as such, then the loop drains.
    for id in 2..refused_id {
        input.extend(stdio_frame(serde_json::json!({
            "jsonrpc":"2.0","method":"notifications/cancelled",
            "params":{"requestId":id}
        })));
    }
    let output = serve_stdio(&engine, &caller, Cursor::new(input), Vec::new()).unwrap();
    let responses = responses_by_id(&output);
    let refused = &responses[&refused_id];
    assert_eq!(refused["error"]["code"], -32000);
    assert_eq!(refused["error"]["data"]["reasonCode"], "mcp_overloaded");
    assert_eq!(refused["error"]["data"]["requestMayHaveExecuted"], false);
    assert_eq!(refused["error"]["data"]["retryable"], true);
    for id in 2..refused_id {
        assert_eq!(
            responses[&id]["error"]["code"], -32800,
            "admitted call {id} settles as cancelled"
        );
    }
}

/// The loop registers a cancellation flag at admission so a cancel racing
/// the dispatch is not lost; the worker must release that registration on
/// every exit — calls the engine refuses before dispatch would otherwise
/// pin an entry forever.
#[test]
fn stdio_rejected_calls_release_their_cancellation_registration() {
    let engine = gate_engine();
    let caller = "caller:gate".to_owned();
    let mut input = Vec::new();
    // A call before initialize: refused without ever dispatching. Its
    // worker races the loop's inline initialize — if it runs first the
    // uninitialized guard refuses it (-32002); if initialize landed
    // meanwhile the argument check refuses it instead (-32602). Either
    // way it never reaches the handler, so the admission registration is
    // released on both exits.
    input.extend(stdio_frame(serde_json::json!({
        "jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"gate_tool","arguments":{"foreign":true}}
    })));
    input.extend(stdio_frame(serde_json::json!({
        "jsonrpc":"2.0","id":2,"method":"initialize",
        "params":{"protocolVersion":"2025-06-18","capabilities":{},
                  "clientInfo":{"name":"fixture","version":"1"}}
    })));
    // Invalid arguments, then an unknown tool: both refused before the
    // handler runs.
    input.extend(stdio_frame(serde_json::json!({
        "jsonrpc":"2.0","id":3,"method":"tools/call",
        "params":{"name":"gate_tool","arguments":{"foreign":true}}
    })));
    input.extend(stdio_frame(serde_json::json!({
        "jsonrpc":"2.0","id":4,"method":"tools/call",
        "params":{"name":"missing_tool","arguments":{}}
    })));
    // A valid call cancelled mid-flight still settles through the same
    // admission path: its registration is spent, not abandoned.
    input.extend(stdio_frame(serde_json::json!({
        "jsonrpc":"2.0","id":5,"method":"tools/call",
        "params":{"name":"gate_tool","arguments":{}}
    })));
    input.extend(stdio_frame(serde_json::json!({
        "jsonrpc":"2.0","method":"notifications/cancelled",
        "params":{"requestId":5}
    })));
    let session = McpSessionState::default();
    let output = crate::server::serve_stdio_with_session(
        &engine,
        &caller,
        Cursor::new(input),
        Vec::new(),
        &session,
    )
    .unwrap();
    let responses = responses_by_id(&output);
    assert!(
        matches!(
            responses[&1]["error"]["code"].as_i64(),
            Some(-32002) | Some(-32602)
        ),
        "the call is refused whether the worker ran before or after initialize"
    );
    assert_eq!(responses[&3]["error"]["code"], -32602);
    assert_eq!(responses[&4]["error"]["code"], -32601);
    assert_eq!(
        responses[&5]["error"]["code"], -32800,
        "the cancelled call settles as cancelled, not as a lost worker"
    );
    assert_eq!(
        session.pending_cancellations(),
        0,
        "every admitted call released its registration on exit"
    );
}
