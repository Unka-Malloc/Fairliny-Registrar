use super::{McpMessage, McpRequestId, decode_stdio_line, encode_http_body, encode_stdio_line};
use crate::search::{
    DEFAULT_SEARCH_LIMIT, MAX_SEARCH_LIMIT, MAX_SEARCH_QUERY_BYTES, ToolProjection,
    ToolSearchIndex, rounded_score,
};
use anyhow::{Result, anyhow};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Clone, Debug)]
pub struct McpServerDefinition {
    pub protocol_revision: &'static str,
    pub compatible_protocol_revisions: &'static [&'static str],
    pub server_name: &'static str,
    pub server_version: &'static str,
    pub max_message_bytes: usize,
}

impl McpServerDefinition {
    pub fn supports_protocol_revision(&self, revision: &str) -> bool {
        revision == self.protocol_revision || self.compatible_protocol_revisions.contains(&revision)
    }

    fn negotiated_protocol_revision(&self, requested: &str) -> Option<&'static str> {
        if requested == self.protocol_revision {
            return Some(self.protocol_revision);
        }
        self.compatible_protocol_revisions
            .iter()
            .copied()
            .find(|revision| *revision == requested)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpApplicationError {
    pub code: &'static str,
    pub stage: &'static str,
    pub retryable: bool,
    pub recovery: &'static str,
    /// Whether the failed request may already have executed at the backend —
    /// the verdict a caller needs before it may safely replay an effect call.
    pub request_may_have_executed: bool,
}

impl McpApplicationError {
    pub const fn permanent(code: &'static str, stage: &'static str) -> Self {
        Self {
            code,
            stage,
            retryable: false,
            recovery: "correct_request_and_retry",
            request_may_have_executed: false,
        }
    }

    pub const fn retryable(code: &'static str, stage: &'static str) -> Self {
        Self {
            code,
            stage,
            retryable: true,
            recovery: "retry_after_recovery",
            request_may_have_executed: false,
        }
    }

    /// The request left the boundary and its answer was lost: whether the
    /// call executed is unknown, so an effect-bearing call must never be
    /// replayed blindly — the caller reconciles before deciding.
    pub const fn outcome_unknown(stage: &'static str) -> Self {
        Self {
            code: "mcp_outcome_unknown",
            stage,
            retryable: false,
            recovery: "reconcile_before_retry",
            request_may_have_executed: true,
        }
    }
}

pub struct McpToolCallContext<'a, C> {
    pub caller: &'a C,
    pub cancelled: Arc<AtomicBool>,
}

pub trait McpApplication: Send + Sync {
    type CallerContext: Send + Sync;

    /// The union catalog served by `tools/list`. The engine builds its
    /// local `tools/search` BM25 index from this one snapshot, matching
    /// MCP's `listChanged: false` promise: a catalog this application
    /// serves must not change underneath a live engine.
    fn tool_catalog(&self) -> Vec<Value>;
    /// Whether the union catalog routes `name` — the membership check
    /// `tools/call` needs before validation. The default walks the served
    /// catalog, so an application needs no extra surface to be correct; an
    /// application holding a routing table (the `Dispatcher`) overrides it
    /// so the hot path never clones the catalog.
    fn has_tool(&self, name: &str) -> bool {
        self.tool_catalog()
            .iter()
            .any(|tool| tool.get("name").and_then(Value::as_str) == Some(name))
    }
    /// How `tools/list` projects the catalog. The default is the traditional
    /// full list; a deployment opts into Top-K projection explicitly, and
    /// even then a query-less `tools/list` still returns every entry while
    /// every omitted entry remains callable.
    fn tool_projection(&self) -> ToolProjection {
        ToolProjection::Full
    }
    fn validate_tool_arguments(&self, name: &str, arguments: &Map<String, Value>) -> bool;
    fn call_tool(
        &self,
        context: McpToolCallContext<'_, Self::CallerContext>,
        name: &str,
        arguments: &Map<String, Value>,
    ) -> std::result::Result<Value, McpApplicationError>;
}

#[derive(Default)]
pub struct McpSessionState {
    initialized: AtomicBool,
    protocol_revision: Mutex<Option<&'static str>>,
    cancellations: Mutex<HashMap<McpRequestId, Arc<AtomicBool>>>,
}

impl McpSessionState {
    pub fn initialized(&self) -> bool {
        self.initialized.load(Ordering::Acquire)
    }

    pub fn protocol_revision(&self) -> Option<&'static str> {
        *self
            .protocol_revision
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn initialize(&self, protocol_revision: &'static str) {
        *self
            .protocol_revision
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(protocol_revision);
        self.initialized.store(true, Ordering::Release);
    }

    /// The flag one request's cancellation writes to — the same flag the
    /// admitted call observes. Registration is idempotent: a caller that
    /// pre-registers at admission (so a cancellation arriving before the
    /// worker starts is not lost) and the executing call itself share the
    /// entry rather than overwriting each other.
    fn cancellation(&self, id: &McpRequestId) -> Arc<AtomicBool> {
        Arc::clone(
            self.cancellations
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .entry(id.clone())
                .or_insert_with(|| Arc::new(AtomicBool::new(false))),
        )
    }

    fn finish(&self, id: &McpRequestId) {
        self.cancellations
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .remove(id);
    }

    fn cancel(&self, id: &McpRequestId) {
        if let Some(flag) = self
            .cancellations
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(id)
        {
            flag.store(true, Ordering::Release);
        }
    }

    /// Test-only count of the live cancellation registrations: a drained
    /// session must hold none — every admission releases its entry.
    #[cfg(test)]
    pub(crate) fn pending_cancellations(&self) -> usize {
        self.cancellations
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .len()
    }
}

pub struct McpServerEngine<A> {
    definition: McpServerDefinition,
    application: A,
    /// The catalog snapshot `tools/list` serves and `tools/search` indexes.
    catalog: Vec<Value>,
    search: ToolSearchIndex,
    projection: ToolProjection,
}

impl<A> McpServerEngine<A>
where
    A: McpApplication,
{
    pub fn new(definition: McpServerDefinition, application: A) -> Result<Self> {
        if definition.protocol_revision.len() != 10
            || definition
                .compatible_protocol_revisions
                .iter()
                .enumerate()
                .any(|(index, revision)| {
                    revision.len() != 10
                        || *revision == definition.protocol_revision
                        || definition.compatible_protocol_revisions[index + 1..].contains(revision)
                })
            || definition.server_name.is_empty()
            || definition.server_version.is_empty()
            || definition.max_message_bytes == 0
        {
            return Err(anyhow!("mcp_server_definition_invalid"));
        }
        let catalog = application.tool_catalog();
        let projection = application.tool_projection();
        if let ToolProjection::TopK { limit } = projection
            && !(1..=MAX_SEARCH_LIMIT).contains(&limit)
        {
            return Err(anyhow!("mcp_tool_projection_invalid"));
        }
        let search = ToolSearchIndex::build(&catalog);
        Ok(Self {
            definition,
            application,
            catalog,
            search,
            projection,
        })
    }

    pub fn definition(&self) -> &McpServerDefinition {
        &self.definition
    }

    pub(crate) fn catalog(&self) -> &[Value] {
        &self.catalog
    }

    pub fn handle(
        &self,
        session: &McpSessionState,
        caller: &A::CallerContext,
        message: McpMessage,
    ) -> Option<McpMessage> {
        match message {
            McpMessage::Notification { method, params } => {
                if method == "notifications/cancelled"
                    && let Some(id) = params
                        .as_ref()
                        .and_then(|params| params.get("requestId"))
                        .and_then(request_id_from_value)
                {
                    session.cancel(&id);
                }
                None
            }
            McpMessage::Request { id, method, params } => {
                let response = self.handle_request(session, caller, id, &method, params);
                Some(self.bounded(response))
            }
            McpMessage::Response { id, .. } => Some(rpc_error(
                id,
                -32600,
                "Invalid Request",
                Some(json!({"reasonCode": "mcp_response_not_accepted"})),
            )),
        }
    }

    /// A response the negotiated frame bound cannot carry becomes an
    /// explicit protocol error, never an implicit transport failure: a
    /// caller whose `tools/call`, `tools/list` or `tools/search` answer did
    /// not fit sees `mcp_result_too_large` under its request id instead of
    /// a connection that silently dies mid-write.
    fn bounded(&self, response: McpMessage) -> McpMessage {
        match encode_http_body(&response, self.definition.max_message_bytes) {
            Ok(_) => response,
            Err(_) => rpc_error(
                response.request_id().cloned(),
                -32000,
                "Result too large",
                Some(json!({"reasonCode": "mcp_result_too_large"})),
            ),
        }
    }

    fn handle_request(
        &self,
        session: &McpSessionState,
        caller: &A::CallerContext,
        id: McpRequestId,
        method: &str,
        params: Option<Map<String, Value>>,
    ) -> McpMessage {
        match method {
            "initialize" => self.initialize(session, id, params),
            "ping" if session.initialized() && params.as_ref().is_none_or(metadata_only_params) => {
                McpMessage::success(id, Map::new())
            }
            "tools/list" if !session.initialized() => {
                rpc_error(Some(id), -32002, "Server not initialized", None)
            }
            "tools/list" => self.list_tools(id, params),
            "tools/search" if !session.initialized() => {
                rpc_error(Some(id), -32002, "Server not initialized", None)
            }
            "tools/search" => self.search_tools(id, params),
            "tools/call" if !session.initialized() => {
                rpc_error(Some(id), -32002, "Server not initialized", None)
            }
            "tools/call" => self.call_tool(session, caller, id, params),
            "ping" => rpc_error(Some(id), -32602, "Invalid params", None),
            _ => rpc_error(Some(id), -32601, "Method not found", None),
        }
    }

    fn initialize(
        &self,
        session: &McpSessionState,
        id: McpRequestId,
        params: Option<Map<String, Value>>,
    ) -> McpMessage {
        let negotiated_revision = params
            .as_ref()
            .and_then(|params| params.get("protocolVersion"))
            .and_then(Value::as_str)
            .and_then(|revision| self.definition.negotiated_protocol_revision(revision));
        let valid = params.as_ref().is_some_and(|params| {
            negotiated_revision.is_some()
                && params.get("capabilities").is_some_and(Value::is_object)
                && params.get("clientInfo").is_some_and(Value::is_object)
                && params.keys().all(|key| {
                    matches!(
                        key.as_str(),
                        "protocolVersion" | "capabilities" | "clientInfo" | "_meta"
                    )
                })
                && valid_metadata(params)
        });
        if !valid {
            return rpc_error(Some(id), -32602, "Invalid params", None);
        }
        let negotiated_revision = negotiated_revision.expect("validated protocol revision");
        session.initialize(negotiated_revision);
        let tools_capability = match self.projection {
            ToolProjection::Full => json!({"listChanged": false}),
            ToolProjection::TopK { limit } => json!({
                "listChanged": false,
                "projection": {
                    "mode": "top_k",
                    "limit": limit,
                    "semanticRerank": true,
                }
            }),
        };
        let result = json!({
            "protocolVersion": negotiated_revision,
            "capabilities": {"tools": tools_capability},
            "serverInfo": {
                "name": self.definition.server_name,
                "version": self.definition.server_version,
            }
        });
        McpMessage::success(id, result.as_object().cloned().unwrap_or_default())
    }

    /// `tools/list` — the full catalog by default. When the deployment opted
    /// into Top-K projection, a request that carries an intent `query`
    /// returns only the ranked subset (complete entries, callable as-is) and
    /// reports the projection metadata alongside it. A query-less request
    /// still returns the traditional full list, so a client that does not
    /// know the extension keeps working.
    fn list_tools(&self, id: McpRequestId, params: Option<Map<String, Value>>) -> McpMessage {
        let params = params.unwrap_or_default();
        let projection = match self.projection {
            ToolProjection::Full => None,
            ToolProjection::TopK { limit } => params
                .get("query")
                .and_then(Value::as_str)
                .map(|query| (query.to_owned(), limit)),
        };
        let Some((query, cap)) = projection else {
            if !list_tools_params(&params) {
                return rpc_error(Some(id), -32602, "Invalid params", None);
            }
            let mut result = Map::new();
            result.insert("tools".to_owned(), Value::Array(self.catalog.clone()));
            return McpMessage::success(id, result);
        };
        if !projected_list_params(&params, cap) {
            return rpc_error(Some(id), -32602, "Invalid params", None);
        }
        let limit = params
            .get("limit")
            .and_then(Value::as_u64)
            .map_or(cap, |limit| limit as usize);
        let found = self.search.search_reranked(&query, limit);
        let tools = found
            .matches
            .iter()
            .filter_map(|hit| self.catalog.get(hit.index).cloned())
            .collect::<Vec<_>>();
        let result = json!({
            "tools": tools,
            "projection": {
                "mode": "top_k",
                "query": query,
                "limit": limit,
                "total": found.total,
                "catalogSize": self.catalog.len(),
                "semanticRerank": true,
            }
        });
        McpMessage::success(id, result.as_object().cloned().unwrap_or_default())
    }

    /// `tools/search` — a local lookup over the same catalog snapshot
    /// `tools/list` serves. BM25 candidates are reranked by the lightweight
    /// semantic pass, then returned as complete tool entries, so a caller can
    /// call a match directly without ever listing the whole catalog first.
    /// `matches` exposes the final blended ranking.
    fn search_tools(&self, id: McpRequestId, params: Option<Map<String, Value>>) -> McpMessage {
        let Some(params) = params.filter(search_tools_params) else {
            return rpc_error(Some(id), -32602, "Invalid params", None);
        };
        let query = params
            .get("query")
            .and_then(Value::as_str)
            .expect("validated query");
        let limit = params
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_SEARCH_LIMIT as u64) as usize;
        let found = self.search.search_reranked(query, limit);
        let tools = found
            .matches
            .iter()
            .filter_map(|hit| self.catalog.get(hit.index).cloned())
            .collect::<Vec<_>>();
        let matches = found
            .matches
            .iter()
            .filter_map(|hit| {
                let name = self.catalog.get(hit.index)?.get("name")?.as_str()?;
                Some(json!({"name": name, "score": rounded_score(hit.score)}))
            })
            .collect::<Vec<_>>();
        let result = json!({
            "query": query,
            "limit": limit,
            "total": found.total,
            "semanticRerank": true,
            "tools": tools,
            "matches": matches,
        });
        McpMessage::success(id, result.as_object().cloned().unwrap_or_default())
    }

    fn call_tool(
        &self,
        session: &McpSessionState,
        caller: &A::CallerContext,
        id: McpRequestId,
        params: Option<Map<String, Value>>,
    ) -> McpMessage {
        let Some(params) = params else {
            return rpc_error(Some(id), -32602, "Invalid params", None);
        };
        if !(2..=3).contains(&params.len())
            || !params
                .keys()
                .all(|key| matches!(key.as_str(), "name" | "arguments" | "_meta"))
            || !valid_metadata(&params)
        {
            return rpc_error(Some(id), -32602, "Invalid params", None);
        }
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return rpc_error(Some(id), -32602, "Invalid params", None);
        };
        let Some(arguments) = params.get("arguments").and_then(Value::as_object) else {
            return rpc_error(Some(id), -32602, "Invalid params", None);
        };
        if !self.application.has_tool(name) {
            return rpc_error(Some(id), -32601, "Method not found", None);
        }
        if !self.application.validate_tool_arguments(name, arguments) {
            return rpc_error(Some(id), -32602, "Invalid params", None);
        }

        let cancelled = session.cancellation(&id);
        let result = self.application.call_tool(
            McpToolCallContext {
                caller,
                cancelled: Arc::clone(&cancelled),
            },
            name,
            arguments,
        );
        session.finish(&id);
        if cancelled.load(Ordering::Acquire) {
            return rpc_error(Some(id), -32800, "Request cancelled", None);
        }
        let payload = match result {
            Ok(value) => {
                let is_error = value.get("isError").and_then(Value::as_bool) == Some(true);
                tool_result(value, is_error)
            }
            Err(error) => tool_result(
                json!({
                    "schemaVersion": "flr.error.v1",
                    "reasonCode": error.code,
                    "stage": error.stage,
                    "retryable": error.retryable,
                    "recovery": error.recovery,
                    "requestMayHaveExecuted": error.request_may_have_executed,
                }),
                true,
            ),
        };
        McpMessage::success(id, payload.as_object().cloned().unwrap_or_default())
    }
}

fn valid_metadata(params: &Map<String, Value>) -> bool {
    params.get("_meta").is_none_or(Value::is_object)
}

fn metadata_only_params(params: &Map<String, Value>) -> bool {
    params.keys().all(|key| key == "_meta") && valid_metadata(params)
}

fn list_tools_params(params: &Map<String, Value>) -> bool {
    params
        .keys()
        .all(|key| matches!(key.as_str(), "cursor" | "_meta"))
        && params
            .get("cursor")
            .is_none_or(|cursor| cursor.is_null() || cursor.is_string())
        && valid_metadata(params)
}

/// `tools/search` takes a required non-blank intent, an optional bounded
/// integer `limit`, and only the standard `_meta` envelope. A query over the
/// byte bound is refused rather than silently truncated: the caller asked
/// something the index cannot faithfully answer.
fn search_tools_params(params: &Map<String, Value>) -> bool {
    params
        .keys()
        .all(|key| matches!(key.as_str(), "query" | "limit" | "_meta"))
        && params
            .get("query")
            .and_then(Value::as_str)
            .is_some_and(|query| !query.trim().is_empty() && query.len() <= MAX_SEARCH_QUERY_BYTES)
        && params.get("limit").is_none_or(|limit| {
            limit
                .as_u64()
                .is_some_and(|limit| (1..=MAX_SEARCH_LIMIT as u64).contains(&limit))
        })
        && valid_metadata(params)
}

/// A projected `tools/list`: the intent query plus an optional bound no larger
/// than the deployment's configured Top-K. Cursor paging belongs to the full
/// catalog — a projection is recomputed per intent, so a cursor would name a
/// row the caller never asked to page.
fn projected_list_params(params: &Map<String, Value>, cap: usize) -> bool {
    params
        .keys()
        .all(|key| matches!(key.as_str(), "query" | "limit" | "_meta"))
        && params
            .get("query")
            .and_then(Value::as_str)
            .is_some_and(|query| !query.trim().is_empty() && query.len() <= MAX_SEARCH_QUERY_BYTES)
        && params.get("limit").is_none_or(|limit| {
            limit
                .as_u64()
                .is_some_and(|limit| (1..=cap as u64).contains(&limit))
        })
        && valid_metadata(params)
}

fn tool_result(value: Value, is_error: bool) -> Value {
    let text = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": value,
        "isError": is_error,
    })
}

fn request_id_from_value(value: &Value) -> Option<McpRequestId> {
    match value {
        Value::String(value) => Some(McpRequestId::from(value.clone())),
        Value::Number(value) => value.as_i64().map(McpRequestId::from),
        _ => None,
    }
}

fn rpc_error(
    id: Option<McpRequestId>,
    code: i64,
    message: &'static str,
    data: Option<Value>,
) -> McpMessage {
    McpMessage::error(id, code, message, data).expect("static MCP error is valid")
}

pub enum McpStdioFrame {
    Eof,
    Message(McpMessage),
    Invalid(McpMessage),
}

pub fn read_stdio_frame(reader: &mut impl BufRead, max_bytes: usize) -> McpStdioFrame {
    let mut bytes = Vec::with_capacity(1024);
    let mut oversized = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(value) => value,
            Err(_) => return McpStdioFrame::Eof,
        };
        if available.is_empty() {
            if bytes.is_empty() && !oversized {
                return McpStdioFrame::Eof;
            }
            break;
        }
        let consumed = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |index| index + 1);
        let slice = &available[..consumed];
        if !oversized {
            let remaining = max_bytes.saturating_add(1).saturating_sub(bytes.len());
            bytes.extend_from_slice(&slice[..slice.len().min(remaining)]);
            oversized = bytes.len() > max_bytes || slice.len() > remaining;
        }
        let newline = slice.last() == Some(&b'\n');
        reader.consume(consumed);
        if newline {
            break;
        }
    }
    if oversized {
        return McpStdioFrame::Invalid(rpc_error(None, -32600, "Invalid Request", None));
    }
    match decode_stdio_line(&bytes, max_bytes) {
        Ok(message) => McpStdioFrame::Message(message),
        Err(_) => McpStdioFrame::Invalid(rpc_error(None, -32700, "Parse error", None)),
    }
}

/// The bounded execution slots one stdio session admits for `tools/call`:
/// input reading and cancellation handling stay on the serve loop while at
/// most this many calls execute, so a handler consuming CPU or upstream
/// resources never blocks the frames behind it — including its own
/// cancellation.
pub(crate) const MAX_STDIO_TOOL_SLOTS: usize = 8;

/// Write one response frame whole: stdout is a serialized channel, so every
/// producer — the serve loop and every tool worker — completes its frame
/// under one lock rather than interleaving bytes.
fn write_stdio_frame<W: Write>(
    writer: &Mutex<W>,
    response: &McpMessage,
    max_bytes: usize,
) -> Result<()> {
    let encoded = encode_stdio_line(response, max_bytes)?;
    let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
    writer.write_all(&encoded)?;
    writer.flush()?;
    Ok(())
}

/// One stdio session: reads frames without interruption, settles
/// notifications and cheap requests inline, and runs `tools/call` on
/// bounded worker slots so explicit cancellation is processed independently
/// of tool execution. Responses are matched by request id, authorization
/// and session state stay on the engine's single `McpSessionState`, and
/// every admitted call settles — writes its complete answer — before the
/// loop's writer returns.
pub fn serve_stdio<A, R, W>(
    engine: &McpServerEngine<A>,
    caller: &A::CallerContext,
    reader: R,
    writer: W,
) -> Result<W>
where
    A: McpApplication,
    R: BufRead,
    W: Write + Send,
{
    serve_stdio_with_session(engine, caller, reader, writer, &McpSessionState::default())
}

/// `serve_stdio` on a session the caller supplies: tests drive this to
/// inspect session admission state — the pending cancellation registry —
/// after the loop drains.
pub(crate) fn serve_stdio_with_session<A, R, W>(
    engine: &McpServerEngine<A>,
    caller: &A::CallerContext,
    mut reader: R,
    writer: W,
    session: &McpSessionState,
) -> Result<W>
where
    A: McpApplication,
    R: BufRead,
    W: Write + Send,
{
    let writer = Arc::new(Mutex::new(writer));
    let max_bytes = engine.definition.max_message_bytes;
    thread::scope(|scope| -> Result<()> {
        let mut workers = Vec::<thread::ScopedJoinHandle<'_, Result<()>>>::new();
        let mut failure = None;
        loop {
            // Reap finished workers so their write failures surface and the
            // slot count reflects work still running.
            let mut retained = Vec::with_capacity(workers.len());
            for worker in workers.drain(..) {
                if worker.is_finished() {
                    match worker.join() {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            failure.get_or_insert(error);
                        }
                        Err(_) => {
                            failure.get_or_insert(anyhow!("mcp_worker_failed"));
                        }
                    }
                } else {
                    retained.push(worker);
                }
            }
            workers = retained;
            let message = match read_stdio_frame(&mut reader, max_bytes) {
                McpStdioFrame::Eof => break,
                McpStdioFrame::Invalid(response) => {
                    write_stdio_frame(&writer, &response, max_bytes)?;
                    continue;
                }
                McpStdioFrame::Message(message) => message,
            };
            // Only tools/call can block: it takes an execution slot. Every
            // other frame — cancellation above all — is settled inline, so
            // a saturated slot set can never starve control traffic.
            if let McpMessage::Request {
                ref id, ref method, ..
            } = message
                && method == "tools/call"
            {
                if workers.len() >= MAX_STDIO_TOOL_SLOTS {
                    let refused = rpc_error(
                        Some(id.clone()),
                        -32000,
                        "Server overloaded",
                        Some(json!({
                            "reasonCode": "mcp_overloaded",
                            "requestMayHaveExecuted": false,
                            "retryable": true,
                            "recovery": "retry_after_recovery",
                        })),
                    );
                    write_stdio_frame(&writer, &refused, max_bytes)?;
                    continue;
                }
                // Register the cancellation flag at admission: a cancel
                // notification arriving before the worker starts still
                // marks the same flag the executing call observes.
                session.cancellation(id);
                let id = id.clone();
                let writer = Arc::clone(&writer);
                workers.push(scope.spawn(move || -> Result<()> {
                    let response = engine.handle(session, caller, message);
                    // Release the admission-time registration on every exit
                    // path: calls the engine refuses before dispatch never
                    // reach its own release, and a settled call's flag is
                    // already spent.
                    session.finish(&id);
                    if let Some(response) = response {
                        write_stdio_frame(&writer, &response, max_bytes)?;
                    }
                    Ok(())
                }));
                continue;
            }
            if let Some(response) = engine.handle(session, caller, message) {
                write_stdio_frame(&writer, &response, max_bytes)?;
            }
        }
        // Settle admitted work before releasing the writer: a closing stdin
        // never detaches or abandons a call that was accepted.
        for worker in workers {
            match worker.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    failure.get_or_insert(error);
                }
                Err(_) => {
                    failure.get_or_insert(anyhow!("mcp_worker_failed"));
                }
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    })?;
    // Every worker is joined, so the writer's only owner is this call.
    let writer = Arc::try_unwrap(writer)
        .map_err(|_| anyhow!("mcp_writer_still_shared"))?
        .into_inner()
        .unwrap_or_else(|poison| poison.into_inner());
    Ok(writer)
}
