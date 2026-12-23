//! Independently owned authenticated loopback Streamable HTTP MCP service.
//!
//! Admission happens before any effect: exact numeric-loopback Host, no
//! browser Origin, then the bearer client identity. Per-caller ephemeral
//! tokens live only in the owner-only discovery document; sessions, tool
//! workers and control calls are all bounded.

use crate::private_state;
use crate::registry::{
    CallerContext, ContextField, closed_input_schema, valid_caller_id, valid_tool_name,
};
use crate::{
    Dispatcher, McpApplication, McpMessage, McpRequestId, McpServerDefinition, McpServerEngine,
    McpSessionState, decode_http_body, encode_http_body,
};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const DISCOVERY_SCHEMA: &str = "flr.discovery.v1";
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_CONNECTIONS: usize = 32;
const MAX_SESSIONS: usize = 64;
const MAX_TOOL_WORKERS: usize = 8;
const MAX_CONTEXT_FIELDS: usize = 16;
const MAX_PUBLISHED_TOOLS: usize = 256;
/// The whole peer-proof exchange is tiny and strictly bounded. The limit
/// lives on the proof itself, not on the caller's exchange deadlines: a
/// squatter that accepts the abandoned port but never answers must not
/// suspend a caller inside the challenge — no matter how long that
/// caller's own exchange is allowed to run.
const PEER_PROOF_TIMEOUT: Duration = Duration::from_secs(3);
/// A session no request has touched within this TTL is reaped on the next
/// table access: a crashed connector cannot hold its slot forever. The TTL
/// bounds only how long a *dead* session keeps its slot — a live connector
/// whose session was reaped mints a replacement by replaying its stored
/// handshake, so a connector process may idle far longer than this (an
/// overnight caller is the normal case, not an anomaly). A session with an
/// in-flight request is never reaped: its answer must reach the caller.
const SESSION_IDLE_TTL: Duration = Duration::from_secs(60 * 60);

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DiscoveryDocument {
    pub(crate) schema_version: String,
    pub(crate) endpoint: String,
    pub(crate) generation: String,
    pub(crate) tokens: HashMap<String, String>,
    pub(crate) control_token: String,
    /// The declared caller-context mapping; the connector learns which
    /// environment variables become which loopback headers from here, never
    /// from a compiled-in list.
    pub(crate) context_headers: Vec<ContextField>,
    /// Effect-bearing tool names: a call to one whose transport failed
    /// mid-flight has an uncertain outcome and must never be replayed.
    pub(crate) effect_tools: Vec<String>,
    /// Control-channel tool names: the connector reserves admission
    /// capacity for this path so a cancellation is never shed with
    /// saturated ordinary work.
    pub(crate) control_tools: Vec<String>,
    /// The per-generation peer key. The owning service proves itself on
    /// each connection by answering a fresh challenge HMACed with it; a
    /// substituted listener holding only the abandoned port cannot, so
    /// stale discovery fails closed before any Bearer or payload crosses.
    pub(crate) peer_key: String,
}

/// One caller's authenticated loopback identity. `PartialEq` compares only
/// the endpoint and token — a redeployed service mints both fresh, so that is
/// also the connector's "the service changed" signal; the riding context
/// fields never decide identity on their own.
#[derive(Clone)]
pub struct ConnectorDiscovery {
    pub(crate) endpoint: String,
    bearer_token: String,
    pub(crate) context_headers: Vec<ContextField>,
    pub(crate) effect_tools: Vec<String>,
    pub(crate) control_tools: Vec<String>,
    pub(crate) peer_key: String,
}

impl PartialEq for ConnectorDiscovery {
    fn eq(&self, other: &Self) -> bool {
        self.endpoint == other.endpoint && self.bearer_token == other.bearer_token
    }
}

impl ConnectorDiscovery {
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
    pub fn context_headers(&self) -> &[ContextField] {
        &self.context_headers
    }
    pub fn effect_tools(&self) -> &[String] {
        &self.effect_tools
    }
    pub fn control_tools(&self) -> &[String] {
        &self.control_tools
    }
}

/// One host-owned application and its explicit transport policy. A custom
/// application receives the authenticated `CallerContext`, directly or via
/// its own context type's `From<CallerContext>` implementation. It remains
/// responsible for any finer-grained, per-tool authorization.
pub struct EmbeddedServiceSpec<A> {
    pub application: A,
    pub definition: McpServerDefinition,
    pub callers: Vec<String>,
    pub context_headers: Vec<ContextField>,
    pub effect_tools: Vec<String>,
    pub control_tools: Vec<String>,
    control_limit: usize,
}

impl<A> EmbeddedServiceSpec<A> {
    pub fn new(application: A, definition: McpServerDefinition, callers: Vec<String>) -> Self {
        Self {
            application,
            definition,
            callers,
            context_headers: vec![],
            effect_tools: vec![],
            control_tools: vec![],
            control_limit: 1,
        }
    }
}

impl EmbeddedServiceSpec<Dispatcher> {
    /// Preserve all registration-derived admission, effect and lane metadata.
    pub fn from_dispatcher(
        application: Dispatcher,
        definition: McpServerDefinition,
        context_headers: Vec<ContextField>,
    ) -> Self {
        Self {
            callers: application.caller_providers(),
            effect_tools: application.effect_tools(),
            control_tools: application.control_tools(),
            control_limit: application.control_limit(),
            application,
            definition,
            context_headers,
        }
    }
}

/// The supervised loopback service: owns the listener thread, the published
/// discovery document and the stop flag. Dropping it stops the listener,
/// drains in-flight connections and removes only the discovery generation it
/// itself published.
pub struct HttpService {
    signals: Arc<ServiceSignals>,
    thread: Option<JoinHandle<()>>,
    discovery_path: PathBuf,
    pub(crate) generation: String,
    address: SocketAddr,
    probe_identity: ConnectorDiscovery,
    probe_definition: McpServerDefinition,
    probe_catalog: Vec<String>,
    /// Test-only handle on the reaper's TTL so a test can expire a session
    /// without waiting out the production idle window.
    #[cfg(test)]
    session_idle_ttl: Arc<AtomicU64>,
}

impl HttpService {
    /// Bind the numeric-loopback listener, publish discovery, and start
    /// serving the dispatcher's union catalog.
    pub fn start(
        application: Dispatcher,
        definition: McpServerDefinition,
        context_fields: Vec<ContextField>,
    ) -> Result<Self> {
        Self::start_embedded(EmbeddedServiceSpec::from_dispatcher(
            application,
            definition,
            context_fields,
        ))
    }

    /// Start the authenticated listener without launching a separate process.
    pub fn start_embedded<A>(spec: EmbeddedServiceSpec<A>) -> Result<Self>
    where
        A: McpApplication + 'static,
        A::CallerContext: From<CallerContext>,
    {
        Self::start_declared(spec, |_, _| Ok(()))
    }

    /// `start` with the caller's holder declaration completed inside the
    /// startup window: `declare` runs once the endpoint exists but
    /// before discovery is written or the listener answers, so a
    /// declaration that fails is a startup failure — never a service
    /// that already published and answered and then tore itself down.
    pub(crate) fn start_declared<A>(
        spec: EmbeddedServiceSpec<A>,
        declare: impl FnOnce(&str, &str) -> Result<()>,
    ) -> Result<Self>
    where
        A: McpApplication + 'static,
        A::CallerContext: From<CallerContext>,
    {
        let EmbeddedServiceSpec {
            application,
            definition,
            callers,
            context_headers: context_fields,
            effect_tools,
            control_tools,
            control_limit,
        } = spec;
        let probe_definition = definition.clone();
        let engine = McpServerEngine::new(definition, application)?;
        let mut names = BTreeSet::new();
        let mut probe_catalog = Vec::new();
        for entry in engine.catalog() {
            let name = entry["name"]
                .as_str()
                .filter(|s| valid_tool_name(s))
                .ok_or_else(|| anyhow!("flr_tool_spec_invalid"))?;
            ensure!(
                closed_input_schema(&entry["inputSchema"]),
                "flr_tool_spec_invalid"
            );
            ensure!(names.insert(name), "flr_tool_name_collision");
            probe_catalog.push(name.to_owned());
        }
        for tools in [&effect_tools, &control_tools] {
            let mut unique = BTreeSet::new();
            ensure!(
                tools.len() <= MAX_PUBLISHED_TOOLS
                    && tools
                        .iter()
                        .all(|tool| names.contains(tool.as_str()) && unique.insert(tool)),
                "flr_tool_policy_invalid"
            );
        }
        let mut admitted = BTreeSet::new();
        ensure!(
            !callers.is_empty()
                && callers
                    .iter()
                    .all(|id| valid_caller_id(id) && admitted.insert(id)),
            "flr_caller_policy_invalid"
        );
        ensure!(
            valid_context_fields(&context_fields),
            "flr_context_field_invalid"
        );
        // The listener blocks in accept: an idle service spends nothing on
        // wakeups. Stopping injects one wake connection, and the drain is
        // signalled by the last connection permit dropping.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        if !address.ip().is_loopback() {
            return Err(anyhow!("flr_loopback_required"));
        }
        // Complete every fallible in-process construction before publishing
        // discovery. After publication, the only fallible step is thread
        // creation, whose error path performs generation-bound cleanup.
        let generation = uuid::Uuid::new_v4().simple().to_string();
        let endpoint = format!("http://{address}/mcp");
        // The token map is the capability set made concrete: exactly the
        // callers the registry admits. Publishing it here also lets the
        // connector distinguish "this caller has no seat" from "the service
        // is unreachable", without consulting a list of its own.
        let control_token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        // The peer key the service alone holds: proof of it gates every
        // connection before Bearer material crosses the wire.
        let peer_key = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let tokens = callers
            .into_iter()
            .map(|provider| {
                (
                    provider,
                    format!(
                        "{}{}",
                        uuid::Uuid::new_v4().simple(),
                        uuid::Uuid::new_v4().simple()
                    ),
                )
            })
            .collect::<HashMap<_, _>>();
        let discovery_path = discovery_path()?;
        // The last fallible step before publication: the caller's
        // declaration must land while neither a document nor an answer
        // can name this generation.
        declare(&generation, &endpoint)?;
        write_discovery(
            &discovery_path,
            &DiscoveryDocument {
                schema_version: DISCOVERY_SCHEMA.to_owned(),
                endpoint: endpoint.clone(),
                generation: generation.clone(),
                tokens: tokens.clone(),
                control_token: control_token.clone(),
                context_headers: context_fields.clone(),
                effect_tools,
                control_tools: control_tools.clone(),
                peer_key: peer_key.clone(),
            },
        )?;
        let probe_identity = ConnectorDiscovery {
            endpoint,
            bearer_token: tokens
                .keys()
                .min()
                .and_then(|provider| tokens.get(provider))
                .cloned()
                .ok_or_else(|| anyhow!("flr_unavailable"))?,
            context_headers: Vec::new(),
            effect_tools: Vec::new(),
            control_tools: Vec::new(),
            peer_key: peer_key.clone(),
        };
        let signals = Arc::new(ServiceSignals::default());
        let session_idle_ttl = Arc::new(AtomicU64::new(SESSION_IDLE_TTL.as_millis() as u64));
        let service = Arc::new(ServiceState {
            control_tools: control_tools.into_iter().collect(),
            control_limit,
            engine,
            tokens,
            control_token,
            peer_key,
            context_fields,
            signals: Arc::clone(&signals),
            sessions: Mutex::new(HashMap::new()),
            session_idle_ttl: Arc::clone(&session_idle_ttl),
            connections: ConnectionCounter::default(),
            active_tool_calls: AtomicUsize::new(0),
            active_control_calls: AtomicUsize::new(0),
            address,
        });
        let thread = match thread::Builder::new()
            .name("flr-http".to_owned())
            .spawn(move || serve(listener, service))
        {
            Ok(thread) => thread,
            Err(error) => {
                cleanup_discovery_generation(&discovery_path, &generation);
                return Err(error.into());
            }
        };
        Ok(Self {
            signals,
            thread: Some(thread),
            discovery_path,
            generation,
            address,
            probe_identity,
            probe_definition,
            probe_catalog,
            #[cfg(test)]
            session_idle_ttl,
        })
    }

    /// The endpoint this generation published — what the service lease
    /// record binds the holder to.
    pub fn endpoint(&self) -> &str {
        &self.probe_identity.endpoint
    }

    /// Test-only lever: shrink the reaper's TTL so a test can expire a live
    /// session on demand instead of waiting out the production idle window.
    #[cfg(test)]
    pub(crate) fn set_session_idle_ttl(&self, ttl: Duration) {
        self.session_idle_ttl
            .store(ttl.as_millis() as u64, Ordering::Release);
    }

    pub fn stopped(&self) -> bool {
        self.signals.stop_requested()
    }

    /// Wait until the service is asked to stop or the listener thread ends —
    /// the two exits `flr serve` watches for, with no poll interval: the
    /// signal fires exactly when the accept loop's drain completes.
    pub fn wait_exit(&self) {
        self.signals.wait_exit();
    }

    pub fn healthy(&self) -> bool {
        self.thread
            .as_ref()
            .is_some_and(|thread| !thread.is_finished())
            && self.address.ip().is_loopback()
    }

    /// Health is the real contract, not thread liveness: one authenticated
    /// initialize plus the exact ordered union catalog. The probe identity
    /// never leaves the process and the probe session is closed afterwards.
    /// The probe speaks the served definition's own revision and frame
    /// bound, so a host-built definition is probed on its own terms.
    pub fn health_probe(&self) -> bool {
        let definition = &self.probe_definition;
        let initialize = McpMessage::request(
            McpRequestId::from(1_i64),
            "initialize",
            Some(
                serde_json::json!({
                    "protocolVersion": definition.protocol_revision,
                    "capabilities": {},
                    "clientInfo": {"name": "flr-supervisor-health", "version": "1"}
                })
                .as_object()
                .cloned()
                .unwrap_or_default(),
            ),
        );
        let Ok(initialize) = initialize else {
            return false;
        };
        let Ok(body) = encode_http_body(&initialize, definition.max_message_bytes) else {
            return false;
        };
        let Ok((status, session, response)) =
            health_exchange(&self.probe_identity, None, &body, definition)
        else {
            return false;
        };
        let session = session.filter(|session| !session.is_empty());
        if status != 200 {
            if let Some(session) = session.as_deref() {
                let _ = connector_close_session(
                    &self.probe_identity,
                    session,
                    definition.protocol_revision,
                );
            }
            return false;
        }
        let Some(session) = session else {
            return false;
        };
        let healthy = (|| {
            let negotiated = decode_http_body(&response, definition.max_message_bytes)
                .ok()
                .map(|message| message.to_value());
            let valid_initialize = negotiated.as_ref().is_some_and(|value| {
                value
                    .pointer("/result/protocolVersion")
                    .and_then(Value::as_str)
                    == Some(definition.protocol_revision)
                    && value
                        .pointer("/result/serverInfo/name")
                        .and_then(Value::as_str)
                        == Some(definition.server_name)
                    && value
                        .pointer("/result/serverInfo/version")
                        .and_then(Value::as_str)
                        == Some(definition.server_version)
            });
            if !valid_initialize {
                return false;
            }
            let Ok(list) = McpMessage::request(2_i64, "tools/list", Some(Map::new())) else {
                return false;
            };
            let Ok(body) = encode_http_body(&list, definition.max_message_bytes) else {
                return false;
            };
            let listed = health_exchange(&self.probe_identity, Some(&session), &body, definition)
                .ok()
                .and_then(|(status, returned, response)| {
                    (status == 200 && returned.as_deref() == Some(session.as_str()))
                        .then(|| decode_http_body(&response, definition.max_message_bytes).ok())
                        .flatten()
                })
                .map(|message| message.to_value());
            let expected = self
                .probe_catalog
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            listed.is_some_and(|value| {
                value
                    .pointer("/result/tools")
                    .and_then(Value::as_array)
                    .map(|tools| {
                        tools
                            .iter()
                            .filter_map(|tool| tool.get("name").and_then(Value::as_str))
                            .collect::<Vec<_>>()
                    })
                    .as_deref()
                    == Some(expected.as_slice())
            })
        })();
        let closed =
            connector_close_session(&self.probe_identity, &session, definition.protocol_revision)
                .is_ok();
        healthy && closed
    }
}

impl Drop for HttpService {
    fn drop(&mut self) {
        self.signals.request_stop();
        // Wake the blocking accept so the listener notices the request: a
        // fresh connection is the only portable unblock, so send it a few
        // times rather than betting a drop on one SYN reaching the backlog.
        for _ in 0..4 {
            wake_listener(self.address);
            if self
                .thread
                .as_ref()
                .is_some_and(|thread| thread.is_finished())
            {
                break;
            }
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        cleanup_discovery_generation(&self.discovery_path, &self.generation);
    }
}

struct ServiceState<A> {
    control_tools: BTreeSet<String>,
    control_limit: usize,
    engine: McpServerEngine<A>,
    control_token: String,
    /// The per-generation key the `/control/peer` challenge answers with.
    peer_key: String,
    tokens: HashMap<String, String>,
    context_fields: Vec<ContextField>,
    signals: Arc<ServiceSignals>,
    sessions: Mutex<HashMap<String, ServerSession>>,
    /// The idle TTL the reaper enforces, in milliseconds. A field rather
    /// than the bare constant so a test can shrink it without an hour of
    /// wall-clock idle; production only ever stores `SESSION_IDLE_TTL`.
    session_idle_ttl: Arc<AtomicU64>,
    connections: ConnectionCounter,
    active_tool_calls: AtomicUsize,
    active_control_calls: AtomicUsize,
    address: SocketAddr,
}

/// Lifecycle signals the listener thread and its supervisor share: a stop
/// request every loop checks, and listener completion once the accept loop
/// exited and every admitted connection settled. Both are edges on a
/// condvar — nobody pays a poll interval to notice them.
#[derive(Default)]
struct ServiceSignals {
    flags: Mutex<SignalFlags>,
    changed: Condvar,
}

#[derive(Default)]
struct SignalFlags {
    stop: bool,
    listener_done: bool,
}

impl ServiceSignals {
    fn stop_requested(&self) -> bool {
        self.flags
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .stop
    }

    fn request_stop(&self) {
        self.flags
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .stop = true;
        self.changed.notify_all();
    }

    /// The listener calls this exactly once, after its drain completed.
    fn listener_done(&self) {
        self.flags
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .listener_done = true;
        self.changed.notify_all();
    }

    /// `flr serve` parks here: a stop request or the listener ending are
    /// the only exits, and both are signalled rather than observed.
    fn wait_exit(&self) {
        let mut flags = self
            .flags
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        while !flags.stop && !flags.listener_done {
            flags = self
                .changed
                .wait(flags)
                .unwrap_or_else(|poison| poison.into_inner());
        }
    }

    /// The control-stop exchange parks here until the accept loop exited
    /// and the drain settled — its 202 is then the generation's completion
    /// signal, not a poll's guess.
    fn wait_listener_done(&self) {
        let mut flags = self
            .flags
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        while !flags.listener_done {
            flags = self
                .changed
                .wait(flags)
                .unwrap_or_else(|poison| poison.into_inner());
        }
    }
}

/// The accepted-connection count plus its drain signal. Shutdown advances
/// on the last permit dropping, never on a timed sweep.
#[derive(Default)]
struct ConnectionCounter {
    count: Mutex<usize>,
    drained: Condvar,
}

impl ConnectionCounter {
    /// Take a slot, or refuse: the caller sheds a connection the bound
    /// cannot hold.
    fn acquire(&self, limit: usize) -> bool {
        let mut count = self
            .count
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if *count >= limit {
            return false;
        }
        *count += 1;
        true
    }

    fn release(&self) {
        let mut count = self
            .count
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.drained.notify_all();
        }
    }

    /// The listener's drain: blocks until every accepted permit dropped.
    fn wait_drained(&self) {
        let mut count = self
            .count
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        while *count != 0 {
            count = self
                .drained
                .wait(count)
                .unwrap_or_else(|poison| poison.into_inner());
        }
    }
}

/// Wake a blocking accept: one short connection the loop discards on its
/// stop check. Callers retry it — a dropped wake cannot strand the loop.
fn wake_listener(address: SocketAddr) {
    let _ = TcpStream::connect_timeout(&address, Duration::from_millis(100));
}

/// The session-bound caller attributes, keyed by declared attribute name.
/// Values merge forward: a header the caller omits later keeps its earlier
/// session value, a header it resends replaces it.
type SessionCallerBinding = BTreeMap<String, String>;

struct ServerSession {
    provider: String,
    state: Arc<McpSessionState>,
    caller: Mutex<SessionCallerBinding>,
    /// The last time a request touched this session — the idle clock the
    /// table reaper reads.
    last_seen: Instant,
    /// Requests admitted against this session that have not yet answered.
    /// Outstanding work pins the row: the reaper never collects a session
    /// whose answer the caller is still owed.
    in_flight: usize,
}

impl<A> ServiceState<A> {
    fn session_idle_ttl(&self) -> Duration {
        Duration::from_millis(self.session_idle_ttl.load(Ordering::Acquire))
    }
}

/// Reap sessions idle past `ttl`, evaluated against `now` — both injected
/// so the predicate is decidable in a unit test. Runs under the table lock
/// on every acquisition — the table is bounded (`MAX_SESSIONS`), so the
/// sweep is cheap and needs no separate reaper thread. A session with an
/// in-flight request is never reaped: an answer owed to a caller must not
/// lose its row mid-flight.
fn reap_idle_sessions(sessions: &mut HashMap<String, ServerSession>, now: Instant, ttl: Duration) {
    sessions.retain(|_, session| {
        session.in_flight > 0 || now.saturating_duration_since(session.last_seen) < ttl
    });
}

/// Pins a session row while its request executes; dropping the guard
/// releases the pin whether the answer left cleanly or the handler bailed.
struct SessionInFlight<'a> {
    sessions: &'a Mutex<HashMap<String, ServerSession>>,
    id: String,
}

impl Drop for SessionInFlight<'_> {
    fn drop(&mut self) {
        if let Some(session) = self
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .get_mut(&self.id)
        {
            session.in_flight = session.in_flight.saturating_sub(1);
            // Finishing a request is the latest touch too: the idle clock
            // restarts here, so a session busy a moment ago is not reaped.
            session.last_seen = Instant::now();
        }
    }
}

fn merge_session_caller_binding(
    existing: &SessionCallerBinding,
    headers: &HashMap<String, String>,
    context_fields: &[ContextField],
) -> SessionCallerBinding {
    let mut merged = existing.clone();
    for field in context_fields {
        if let Some(value) = headers.get(field.header.as_str()) {
            merged.insert(field.attribute.clone(), value.clone());
        }
    }
    merged
}

fn serve<A>(listener: TcpListener, service: Arc<ServiceState<A>>)
where
    A: McpApplication + 'static,
    A::CallerContext: From<CallerContext>,
{
    loop {
        if service.signals.stop_requested() {
            break;
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                // A wake connection lands only after the flag was set:
                // noticing it here ends the loop without spending a permit.
                if service.signals.stop_requested() {
                    break;
                }
                if !peer.ip().is_loopback() || !service.connections.acquire(MAX_HTTP_CONNECTIONS) {
                    continue;
                }
                let request_service = Arc::clone(&service);
                if thread::Builder::new()
                    .name("flr-request".to_owned())
                    .spawn(move || {
                        let permit = ConnectionPermit::new(&request_service.connections);
                        let _ = handle_connection(stream, &request_service, permit);
                    })
                    .is_err()
                {
                    service.connections.release();
                }
            }
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
    // Admitted work settles before the listener reports completion: the
    // drain advances on the last permit dropping, never on a timed sweep.
    service.connections.wait_drained();
    service.signals.listener_done();
}

/// One accepted connection's slot in the drain accounting. Dropping it
/// releases the slot; `release` gives it back early for the control-stop
/// path, whose own answer must outlive the drain it waits on.
struct ConnectionPermit<'a> {
    counter: &'a ConnectionCounter,
    released: bool,
}

impl<'a> ConnectionPermit<'a> {
    fn new(counter: &'a ConnectionCounter) -> Self {
        Self {
            counter,
            released: false,
        }
    }

    fn release(mut self) {
        self.counter.release();
        self.released = true;
    }
}

impl Drop for ConnectionPermit<'_> {
    fn drop(&mut self) {
        if !self.released {
            self.counter.release();
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn handle_connection<A: McpApplication>(
    mut stream: TcpStream,
    service: &ServiceState<A>,
    permit: ConnectionPermit<'_>,
) -> Result<()>
where
    A::CallerContext: From<CallerContext>,
{
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    // The served definition is the single frame-bound source: what the
    // transport admits is exactly what the engine negotiated to serve.
    let max_frame_bytes = service.engine.definition().max_message_bytes;
    // The peer proof is the only request that may hold its connection for
    // exactly one follow-up: a bound exchange sends its credential over
    // the same socket the proof pinned, so no unproven window sits
    // between proof and payload. Every other request is answered and the
    // socket closes.
    let mut keep_alive_open = true;
    loop {
        let request = match read_http_request(&mut stream, max_frame_bytes) {
            Ok(request) => request,
            Err(_) => return write_http(&mut stream, 400, &[], b""),
        };
        // Admission happens before any effect: exact numeric loopback Host,
        // no browser Origin. A browser-origin or misdirected request never
        // reaches token comparison or session state.
        let expected_host = service.address.to_string();
        if request.headers.get("host").map(String::as_str) != Some(expected_host.as_str()) {
            return write_http(&mut stream, 400, &[], b"");
        }
        if request.headers.contains_key("origin") {
            return write_http(&mut stream, 400, &[], b"");
        }
        // The unauthenticated pre-flight a client runs before trusting the
        // endpoint: only the genuine generation can answer a fresh challenge
        // with the owner-only peer key. The proof itself reveals nothing — a
        // challenge/HMAC pair is a random oracle against a 256-bit key.
        if request.method == "GET" && request.path == "/control/peer" {
            let Some(challenge) = request.headers.get("x-flr-peer-challenge") else {
                return write_http(&mut stream, 400, &[], b"");
            };
            if !lowercase_hex(challenge, 32) {
                return write_http(&mut stream, 400, &[], b"");
            }
            let proof = peer_proof(&service.peer_key, challenge);
            let hold = keep_alive_open
                && request
                    .headers
                    .get("connection")
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case("keep-alive"));
            if hold {
                keep_alive_open = false;
                write_http_keep_alive(
                    &mut stream,
                    200,
                    &[("content-type", "text/plain")],
                    proof.as_bytes(),
                )?;
                continue;
            }
            return write_http(
                &mut stream,
                200,
                &[("content-type", "text/plain")],
                proof.as_bytes(),
            );
        }
        return dispatch_authenticated(&mut stream, request, service, permit, max_frame_bytes);
    }
}

/// Dispatch a fully admitted request past the unauthenticated control
/// path: the bearer client identity, the control stop, session close and
/// the MCP exchange itself. The connection always closes after this one
/// answer — the only request that may hold its socket is the peer proof
/// the caller handles.
fn dispatch_authenticated<A: McpApplication>(
    stream: &mut TcpStream,
    request: HttpRequest,
    service: &ServiceState<A>,
    permit: ConnectionPermit<'_>,
    max_frame_bytes: usize,
) -> Result<()>
where
    A::CallerContext: From<CallerContext>,
{
    let Some(token) = request
        .headers
        .get("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return write_http(stream, 401, &[], b"");
    };
    if request.path == "/control/stop" {
        if request.method != "POST" || !request.body.is_empty() {
            return write_http(stream, 400, &[], b"");
        }
        if !constant_time_eq(token, &service.control_token) {
            return write_http(stream, 401, &[], b"");
        }
        service.signals.request_stop();
        wake_listener(service.address);
        // This connection's own permit would deadlock the drain it waits
        // for: hand the slot back, then answer only once the generation
        // finished draining — the 202 is the caller's completion signal.
        permit.release();
        service.signals.wait_listener_done();
        return write_http(stream, 202, &[], b"");
    }
    if service.context_fields.iter().any(|field| {
        request
            .headers
            .get(field.header.as_str())
            .is_some_and(|value| !valid_context_header(value))
    }) {
        return write_http(stream, 400, &[], b"");
    }
    let Some(provider) = service
        .tokens
        .iter()
        .find_map(|(provider, expected)| (constant_time_eq(token, expected)).then_some(provider))
    else {
        return write_http(stream, 401, &[], b"");
    };
    if request.method == "GET" && request.path == "/health" {
        return write_http(stream, 204, &[], b"");
    }
    if request.method == "DELETE" && request.path == "/mcp" {
        // Session close is a session-bound request: it carries the
        // session id and the revision negotiated for that session, under
        // the same admission the POST path enforces — a present revision
        // must be served, and it must be the session's own.
        let Some(session_id) = request.headers.get("mcp-session-id") else {
            return write_http(stream, 400, &[], b"");
        };
        let Some(revision) = request.headers.get("mcp-protocol-version") else {
            return write_http(stream, 400, &[], b"");
        };
        if !service
            .engine
            .definition()
            .supports_protocol_revision(revision)
        {
            return write_http(stream, 400, &[], b"");
        }
        let mut sessions = service
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        reap_idle_sessions(&mut sessions, Instant::now(), service.session_idle_ttl());
        let Some(stored) = sessions
            .get(session_id)
            .filter(|session| session.provider == *provider)
        else {
            return write_http(stream, 404, &[], b"");
        };
        if stored.state.protocol_revision() != Some(revision.as_str()) {
            return write_http(stream, 400, &[], b"");
        }
        sessions.remove(session_id);
        return write_http(stream, 204, &[], b"");
    }
    if request.method != "POST" || request.path != "/mcp" {
        return write_http(stream, 404, &[], b"");
    }
    if request.headers.get("content-type").map(String::as_str) != Some("application/json") {
        return write_http(stream, 415, &[], b"");
    }
    let message = match decode_http_body(&request.body, max_frame_bytes) {
        Ok(message) => message,
        Err(_) => return write_http(stream, 400, &[], b""),
    };
    let initialize =
        matches!(&message, McpMessage::Request { method, .. } if method == "initialize");
    // The protocol revision is admitted before effects: a present header must
    // be one of the server's explicit revisions, and every post-initialize
    // request must carry the revision negotiated for that session.
    let request_protocol_revision = request
        .headers
        .get("mcp-protocol-version")
        .map(String::as_str);
    match request_protocol_revision {
        Some(revision)
            if service
                .engine
                .definition()
                .supports_protocol_revision(revision) => {}
        Some(_) => return write_http(stream, 400, &[], b""),
        None if initialize => {}
        None => return write_http(stream, 400, &[], b""),
    }
    let requested_session = request.headers.get("mcp-session-id").cloned();
    let fresh_session = initialize && requested_session.is_none();
    let (session_id, session, binding) = if fresh_session {
        let mut sessions = service
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        reap_idle_sessions(&mut sessions, Instant::now(), service.session_idle_ttl());
        if sessions.len() >= MAX_SESSIONS {
            return write_http(stream, 503, &[], b"");
        }
        let id = uuid::Uuid::new_v4().simple().to_string();
        let session = Arc::new(McpSessionState::default());
        let binding = merge_session_caller_binding(
            &SessionCallerBinding::default(),
            &request.headers,
            &service.context_fields,
        );
        sessions.insert(
            id.clone(),
            ServerSession {
                provider: provider.clone(),
                state: Arc::clone(&session),
                caller: Mutex::new(binding.clone()),
                last_seen: Instant::now(),
                in_flight: 1,
            },
        );
        (id, session, binding)
    } else {
        let Some(id) = requested_session else {
            return write_http(stream, 400, &[], b"");
        };
        let mut sessions = service
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        reap_idle_sessions(&mut sessions, Instant::now(), service.session_idle_ttl());
        let Some(stored) = sessions
            .get_mut(&id)
            .filter(|session| session.provider == *provider)
        else {
            return write_http(stream, 404, &[], b"");
        };
        stored.last_seen = Instant::now();
        stored.in_flight += 1;
        let session = Arc::clone(&stored.state);
        let binding = {
            let mut guard = stored
                .caller
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            *guard =
                merge_session_caller_binding(&guard, &request.headers, &service.context_fields);
            guard.clone()
        };
        (id, session, binding)
    };
    // The admitted request pins its session row until the answer leaves:
    // the reaper keeps any session whose work is still outstanding.
    let _in_flight = SessionInFlight {
        sessions: &service.sessions,
        id: session_id.clone(),
    };
    if !initialize && session.protocol_revision() != request_protocol_revision {
        return write_http(stream, 400, &[], b"");
    }
    // The bounded tool-effect permit is claimed only after the request has
    // proven its identity, revision, and session, so invalid calls can never
    // occupy an effect slot.
    let _tool_permit = if matches!(&message, McpMessage::Request { method, .. } if method == "tools/call")
    {
        let control = matches!(&message, McpMessage::Request { params: Some(params), .. }
            if params
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| service.control_tools.contains(name)));
        let (counter, limit) = if control {
            (&service.active_control_calls, service.control_limit)
        } else {
            (&service.active_tool_calls, MAX_TOOL_WORKERS)
        };
        match ToolPermit::acquire(counter, limit) {
            Some(permit) => Some(permit),
            None => return write_http(stream, 503, &[], b""),
        }
    } else {
        None
    };
    let caller = CallerContext {
        provider_id: provider.clone(),
        attributes: binding,
        authenticated: true,
    };
    match service.engine.handle(&session, &caller.into(), message) {
        Some(response) => {
            let body = encode_http_body(&response, max_frame_bytes)?;
            // A session minted for this handshake lives only while
            // initialize succeeded: a refused handshake frees its slot at
            // once, so retrying bad handshakes can never exhaust the table
            // and a crashed connector cannot leak a usable id.
            let mut session_live = true;
            if fresh_session && !session.initialized() {
                service
                    .sessions
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .remove(&session_id);
                session_live = false;
            }
            let response_protocol_revision = session
                .protocol_revision()
                .unwrap_or(service.engine.definition().protocol_revision);
            if session_live {
                write_http(
                    stream,
                    200,
                    &[
                        ("content-type", "application/json"),
                        ("mcp-session-id", session_id.as_str()),
                        ("mcp-protocol-version", response_protocol_revision),
                    ],
                    &body,
                )
            } else {
                write_http(stream, 200, &[("content-type", "application/json")], &body)
            }
        }
        None => write_http(stream, 202, &[("mcp-session-id", session_id.as_str())], b""),
    }
}

struct ToolPermit<'a>(&'a AtomicUsize);

impl<'a> ToolPermit<'a> {
    fn acquire(counter: &'a AtomicUsize, limit: usize) -> Option<Self> {
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < limit).then_some(count + 1)
            })
            .ok()
            .map(|_| Self(counter))
    }
}

impl Drop for ToolPermit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn read_http_request(stream: &mut TcpStream, max_body_bytes: usize) -> Result<HttpRequest> {
    let mut bytes = Vec::with_capacity(1024);
    let header_end = loop {
        if bytes.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(anyhow!("http_headers_too_large"));
        }
        let mut buffer = [0u8; 1024];
        let count = stream.read(&mut buffer)?;
        if count == 0 {
            return Err(anyhow!("http_request_incomplete"));
        }
        bytes.extend_from_slice(&buffer[..count]);
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let header_end = index + 4;
            if header_end > MAX_HTTP_HEADER_BYTES {
                return Err(anyhow!("http_headers_too_large"));
            }
            break header_end;
        }
    };
    let head = std::str::from_utf8(&bytes[..header_end - 4])?;
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| anyhow!("http_request_invalid"))?;
    let mut request_parts = request_line.split(' ');
    let method = request_parts.next().unwrap_or_default().to_owned();
    let path = request_parts.next().unwrap_or_default().to_owned();
    if request_parts.next() != Some("HTTP/1.1") || request_parts.next().is_some() {
        return Err(anyhow!("http_request_invalid"));
    }
    let mut headers = HashMap::new();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| anyhow!("http_header_invalid"))?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() || headers.insert(name, value.trim().to_owned()).is_some() {
            return Err(anyhow!("http_header_invalid"));
        }
    }
    if headers.contains_key("transfer-encoding") {
        return Err(anyhow!("http_chunked_unsupported"));
    }
    let content_length = headers
        .get("content-length")
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(0);
    if content_length > max_body_bytes {
        return Err(anyhow!("http_body_too_large"));
    }
    let mut body = bytes[header_end..].to_vec();
    while body.len() < content_length {
        let mut buffer = [0u8; 4096];
        let count = stream.read(&mut buffer)?;
        if count == 0 {
            return Err(anyhow!("http_body_incomplete"));
        }
        body.extend_from_slice(&buffer[..count]);
        if body.len() > content_length {
            return Err(anyhow!("http_body_overrun"));
        }
    }
    if body.len() != content_length {
        return Err(anyhow!("http_body_invalid"));
    }
    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn write_http(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<()> {
    write_http_connection(stream, status, headers, body, "close")
}

/// The peer-proof answer that holds its socket: a bound exchange sends
/// exactly one follow-up request over the connection the proof pinned.
fn write_http_keep_alive(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<()> {
    write_http_connection(stream, status, headers, body, "keep-alive")
}

fn write_http_connection(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
    connection: &str,
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        415 => "Unsupported Media Type",
        503 => "Service Unavailable",
        _ => "Error",
    };
    write!(stream, "HTTP/1.1 {status} {reason}\r\n")?;
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n")?;
    }
    write!(
        stream,
        "content-length: {}\r\nconnection: {connection}\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}

fn hex_decode(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .filter_map(|pair| {
            let high = (pair[0] as char).to_digit(16)?;
            let low = (pair[1] as char).to_digit(16)?;
            Some(((high << 4) | low) as u8)
        })
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// RFC 2104 HMAC-SHA256 — the peer proof's only primitive, built on the
/// digest the crate already carries.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut padded = [0u8; BLOCK];
    if key.len() > BLOCK {
        padded[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(padded.map(|byte| byte ^ 0x36));
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(padded.map(|byte| byte ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// The HMAC a peer must answer for a fresh challenge: `peer_key` and
/// `challenge` are the lowercase-hex forms the discovery document and the
/// request header carry. Only a holder of the owner-only key can produce
/// it, and each challenge is minted per exchange so a recorded proof is
/// worthless against the next connection.
pub(crate) fn peer_proof(peer_key: &str, challenge: &str) -> String {
    hex_encode(&hmac_sha256(&hex_decode(peer_key), &hex_decode(challenge)))
}

/// The numeric-loopback port a published endpoint names, or none when the
/// endpoint is not the loopback shape the service publishes.
pub(crate) fn control_port(endpoint: &str) -> Option<u16> {
    endpoint
        .strip_suffix("/mcp")?
        .strip_prefix("http://127.0.0.1:")?
        .parse()
        .ok()
}

/// The cadence a cancel watch wakes a reply wait to re-check its
/// predicate — a wake interval, never a deadline on the exchange itself:
/// a peer entitled to a long answer keeps every woken wait it still owns.
const CANCEL_WATCH_POLL: Duration = Duration::from_millis(50);

/// One bare-socket connection plus the bytes already read past the last
/// parsed reply — kept across replies so a proven connection can carry
/// the request it was proven for. Exchanges never pool connections: a
/// one-shot call carries no idle-connection bookkeeping between the
/// peer's answer and the code waiting on it, and a bare socket is direct
/// by construction so no environment proxy can ever interpose on a
/// credential crossing it.
struct BareConnection {
    stream: TcpStream,
    received: Vec<u8>,
}

/// A fully parsed reply: status, lowercased-name headers and exactly the
/// declared body. The socket is never waited on past a complete reply.
struct BareReply {
    status: u16,
    headers: ReplyHeaders,
    body: Vec<u8>,
}

impl BareReply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// The result of reading one reply off a bare connection. `Cancelled`
/// means the caller's own watch ended the wait — a dead transport, an
/// unreadable answer and an expired bound are all `Failed`.
enum ReplyRead {
    Reply(BareReply),
    /// The declared body exceeded the admitted bound — reported apart so
    /// the connector can name it instead of a transport fault.
    TooLarge,
    Failed,
    Cancelled,
}

/// One fill step's outcome: `Retry` covers fresh data and a timed wake —
/// the caller re-evaluates completeness, the deadline and the watch on
/// every pass.
enum Fill {
    Retry,
    Failed,
    Cancelled,
}

impl BareConnection {
    fn connect(port: u16, timeout: Duration) -> std::io::Result<Self> {
        let stream =
            TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), timeout)?;
        Ok(Self {
            stream,
            received: Vec::new(),
        })
    }

    fn send(&mut self, bytes: &[u8], timeout: Option<Duration>) -> Result<(), ()> {
        self.stream.set_write_timeout(timeout).map_err(|_| ())?;
        self.stream.write_all(bytes).map_err(|_| ())
    }

    /// Read one complete reply: the head is parsed as it arrives, then
    /// exactly the declared body — the exchange finishes when the reply
    /// does, never on the peer's close, so a complete answer over a held
    /// socket cannot stall the wait. `deadline` bounds the whole reply
    /// when present; `cancel` is a caller watch re-checked at every read
    /// wake so a definitive loss can end a wait the peer itself is still
    /// entitled to keep open.
    fn reply(
        &mut self,
        deadline: Option<Instant>,
        cancel: Option<&dyn Fn() -> bool>,
        max_body_bytes: usize,
    ) -> ReplyRead {
        let head_end = loop {
            if let Some(index) = self
                .received
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                let head_end = index + 4;
                if head_end > MAX_HTTP_HEADER_BYTES {
                    return ReplyRead::Failed;
                }
                break head_end;
            }
            if self.received.len() > MAX_HTTP_HEADER_BYTES {
                return ReplyRead::Failed;
            }
            match self.fill(deadline, cancel) {
                Fill::Retry => {}
                Fill::Cancelled => return ReplyRead::Cancelled,
                Fill::Failed => return ReplyRead::Failed,
            }
        };
        let Some((status, headers, content_length)) = parse_reply_head(&self.received[..head_end])
        else {
            return ReplyRead::Failed;
        };
        if content_length > max_body_bytes {
            return ReplyRead::TooLarge;
        }
        let reply_end = head_end + content_length;
        while self.received.len() < reply_end {
            match self.fill(deadline, cancel) {
                Fill::Retry => {}
                Fill::Cancelled => return ReplyRead::Cancelled,
                Fill::Failed => return ReplyRead::Failed,
            }
        }
        let body = self.received[head_end..reply_end].to_vec();
        self.received.drain(..reply_end);
        ReplyRead::Reply(BareReply {
            status,
            headers,
            body,
        })
    }

    /// Pull more bytes into `received`. Each read's own bound is the
    /// tighter of the remaining exchange deadline and the cancel-watch
    /// poll — a woken wait re-checks its predicates rather than expiring.
    /// The watch is also re-evaluated on every pass, so bytes trickling
    /// in faster than the poll cannot starve a definitive loss.
    fn fill(&mut self, deadline: Option<Instant>, cancel: Option<&dyn Fn() -> bool>) -> Fill {
        if cancel.is_some_and(|cancel| cancel()) {
            return Fill::Cancelled;
        }
        let mut step = cancel.map(|_| CANCEL_WATCH_POLL);
        if let Some(deadline) = deadline {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Fill::Failed;
            };
            step = Some(step.map_or(remaining, |step| step.min(remaining)));
        }
        if step.is_some_and(|step| step.is_zero()) || self.stream.set_read_timeout(step).is_err() {
            return Fill::Failed;
        }
        let mut buffer = [0_u8; 8192];
        match self.stream.read(&mut buffer) {
            Ok(0) => Fill::Failed,
            Ok(count) => {
                self.received.extend_from_slice(&buffer[..count]);
                Fill::Retry
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if cancel.is_some_and(|cancel| cancel()) {
                    return Fill::Cancelled;
                }
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    return Fill::Failed;
                }
                Fill::Retry
            }
            Err(_) => Fill::Failed,
        }
    }
}

/// A reply's header fields as (lowercased name, trimmed value) pairs.
type ReplyHeaders = Vec<(String, String)>;

/// Parse a complete reply head: status code, lowercased-name header
/// fields and the declared body length. A reply without a usable
/// `content-length` — or any `transfer-encoding` — is malformed for this
/// transport: the peers it speaks always declare their length, so
/// anything else is not one of them.
fn parse_reply_head(head: &[u8]) -> Option<(u16, ReplyHeaders, usize)> {
    let head = std::str::from_utf8(head).ok()?;
    let mut lines = head.split("\r\n");
    let status = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':')?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    if headers.iter().any(|(name, _)| name == "transfer-encoding") {
        return None;
    }
    let content_length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse().ok())?;
    Some((status, headers, content_length))
}

/// One control-plane exchange on a bare socket: a fixed request and a
/// reply parsed as it arrives, finished the moment the declared body is
/// complete. `read_bound` is a total bound across the whole response,
/// refreshed before each read so a trickling peer still expires on the
/// same deadline; `None` leaves the wait to the caller's own semantics.
/// `None` out is a dead transport or an unreadable answer.
pub(crate) fn control_exchange(
    port: u16,
    request: &str,
    read_bound: Option<Duration>,
) -> Option<(u16, Vec<u8>)> {
    let mut connection = BareConnection::connect(port, Duration::from_secs(2)).ok()?;
    connection.send(request.as_bytes(), None).ok()?;
    match connection.reply(
        read_bound.map(|bound| Instant::now() + bound),
        None,
        MAX_HTTP_HEADER_BYTES,
    ) {
        ReplyRead::Reply(reply) => Some((reply.status, reply.body)),
        _ => None,
    }
}

/// What a fresh generation challenge proved about the endpoint — the
/// follow-up probe a verdict's revalidation runs on, where the bare bool
/// cannot tell a departed peer from a slow one.
pub(crate) enum PeerProof {
    /// The endpoint answered the challenge as this generation: the peer
    /// that published the document is live on its own port.
    Proven,
    /// The endpoint is conclusively not this generation's: nothing
    /// listens, or a listener answered and not with this generation's
    /// proof — a port the peer owns cannot be answered by anyone else,
    /// so the peer left it to whatever holds the slot now.
    Absent,
    /// No conclusive answer came back — a stalled, timed-out or broken
    /// exchange. Silence is not evidence the peer left: a live holder
    /// can stall on a follow-up while it still owns the slot and keeps
    /// serving.
    Unanswered,
}

/// The generation proof as a verdict's revalidation needs it: a fresh
/// challenge the peer must answer as this generation, classified so a
/// verdict can require positive evidence — a departed endpoint or a
/// successor's claim — before it reports a stop the peer never gave.
/// `Unanswered` covers every outcome where nothing conclusive
/// returned — including a connect that never reached the endpoint:
/// absence of an answer is never proof of absence.
pub(crate) fn service_generation_proof(endpoint: &str, peer_key: &str) -> PeerProof {
    service_generation_proof_on(endpoint, peer_key, |port| {
        BareConnection::connect(port, Duration::from_secs(2))
    })
}

/// `service_generation_proof` with its connect supplied — the connect
/// step's failure class is part of the verdict, so callers can prove
/// the classification a real socket cannot be steered to.
fn service_generation_proof_on(
    endpoint: &str,
    peer_key: &str,
    connect: impl FnOnce(u16) -> std::io::Result<BareConnection>,
) -> PeerProof {
    let Some(port) = control_port(endpoint) else {
        return PeerProof::Unanswered;
    };
    let mut connection = match connect(port) {
        Ok(connection) => connection,
        // Only a refusal conclusively answers for the port: nothing
        // listens there. A connect that timed out — or one the local
        // socket could not even attempt — resolves nothing: the peer
        // may still hold the lease and serve behind a transient fault,
        // so a failed connect is never evidence the peer left.
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            return PeerProof::Absent;
        }
        Err(_) => return PeerProof::Unanswered,
    };
    let challenge = uuid::Uuid::new_v4().simple().to_string();
    let request = format!(
        "GET /control/peer HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nx-flr-peer-challenge: {challenge}\r\nconnection: close\r\n\r\n"
    );
    if connection
        .send(request.as_bytes(), Some(PEER_PROOF_TIMEOUT))
        .is_err()
    {
        return PeerProof::Unanswered;
    }
    match connection.reply(
        Some(Instant::now() + PEER_PROOF_TIMEOUT),
        None,
        MAX_HTTP_HEADER_BYTES,
    ) {
        // A listener answered — the only answer that keeps the peer is
        // its own proof; anything else is someone else's port.
        ReplyRead::Reply(reply)
            if reply.status == 200
                && std::str::from_utf8(reply.body.trim_ascii())
                    .ok()
                    .is_some_and(|proof| {
                        constant_time_eq(proof, &peer_proof(peer_key, &challenge))
                    }) =>
        {
            PeerProof::Proven
        }
        ReplyRead::Reply(_) => PeerProof::Absent,
        _ => PeerProof::Unanswered,
    }
}

/// Prove the endpoint still belongs to the generation this discovery names,
/// before any Bearer, caller context or MCP payload crosses. A substituted
/// listener holding only the abandoned port cannot answer a fresh
/// challenge; a crashed generation's port is simply closed. Both fail here
/// rather than after confidential material already left — and a listener
/// that accepts but never answers fails on the proof's own bound rather
/// than suspending the caller inside the exchange.
pub(crate) fn prove_service_generation(endpoint: &str, peer_key: &str) -> bool {
    matches!(
        service_generation_proof(endpoint, peer_key),
        PeerProof::Proven
    )
}

/// The contract a loopback endpoint answers with, for classifying a
/// discovery document this binary cannot admit.
#[derive(PartialEq, Eq)]
pub(crate) enum EndpointContract {
    /// Nothing listens on the named port — the document's publisher is
    /// gone and the document is a stale leftover.
    Dead,
    /// The live endpoint owns the rejected document, proven through the
    /// document's own material: the endpoint answered a fresh challenge
    /// HMACed with exactly the peer key the document publishes, which
    /// only the document's publisher holds.
    Owned,
    /// The endpoint answers the pre-proof admission signature — a
    /// boundary that can never prove it published the document — so no
    /// credential may cross to it. Reported apart so the caller can
    /// answer the operator with an actionable unverified-peer direction;
    /// no credential crossed to reach it.
    UnverifiedPeer,
    /// The probe could not tie the live endpoint to the rejected
    /// document: no answer, an answer no contract this binary knows, or
    /// a well-formed proof for a different key — a compatible holder
    /// already serving whose own publication is still coming.
    /// Indeterminate is never a verdict.
    Indeterminate,
}

/// What the state root can prove about the service lease holder —
/// evidence the probed listener cannot influence. The holder declares
/// its own generation and endpoint in the record file under the
/// maintenance marker, so a record read under the marker belongs to a
/// lease a live writer still holds — never proven to be the slot's
/// current owner, since a departed hold lingers past the handoff.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HolderEvidence {
    /// The lease is held under a record naming another generation — or
    /// a claim still starting: a successor's pre-publication window,
    /// where the document is a stale leftover.
    Other,
    /// The lease is held with no record at all — a generation that
    /// predates holder records. Nothing binds it to the endpoint, so no
    /// credential may cross; the peer is reported unverified instead.
    Unknown,
    /// The service lease is not held.
    Free,
    /// No verified answer at all: a lock or marker error — anything
    /// that is not proven contention — left the holder undetermined.
    /// Inconclusive is never evidence and lands no verdict.
    Inconclusive,
}

/// Classify the endpoint an inadmissible discovery document names
/// against the document's own material. `peer_key` is the document's
/// published key when it carries one: a challenge answered with a proof
/// verified against it ties the live endpoint to the document — and a
/// keyed document accepts no lesser evidence, because its publisher is
/// a proof-generation boundary that would have answered the challenge.
/// `holder` is ownership evidence independent of anything the probed
/// listener says — the OS service lease and the holder record in
/// lifecycle: lease contention alone proves nothing about who holds it —
/// a successor claiming the slot before publishing, or a bounded
/// cleanup — and a port an exited generation abandoned to a squatter
/// answers just as well, so `Owned` requires the proof *and* a state
/// root that does not name another holder. No credential ever crosses:
/// a document too old to carry a key can only be tied by asking the
/// endpoint to discriminate its caller bearer, and a bearer sent on a
/// fresh socket can land on a replacement listener that took the port
/// in the gap — so a boundary that cannot prove itself gets the
/// credential-free `UnverifiedPeer` verdict, never the credential.
/// Everything else the probe cannot tie — an unanswered or inconclusive
/// reply, a proof for another generation's key, a holder the record
/// assigns elsewhere — is `Indeterminate`, so a squatter can never mint
/// an upgrade verdict.
pub(crate) fn endpoint_contract(
    endpoint: &str,
    peer_key: Option<&str>,
    holder: &dyn Fn() -> HolderEvidence,
) -> EndpointContract {
    let Some(port) = control_port(endpoint) else {
        return EndpointContract::Indeterminate;
    };
    let mut connection = match BareConnection::connect(port, PEER_PROOF_TIMEOUT) {
        Ok(connection) => connection,
        // A refused connect is the only conclusive "nobody listens": a
        // connect that timed out or could not be attempted proves
        // nothing about the endpoint, so it cannot mint the
        // publisher-gone verdict either.
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            return EndpointContract::Dead;
        }
        Err(_) => return EndpointContract::Indeterminate,
    };
    let challenge = uuid::Uuid::new_v4().simple().to_string();
    let request = format!(
        "GET /control/peer HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nx-flr-peer-challenge: {challenge}\r\nconnection: close\r\n\r\n"
    );
    if connection
        .send(request.as_bytes(), Some(PEER_PROOF_TIMEOUT))
        .is_err()
    {
        return EndpointContract::Indeterminate;
    }
    let ReplyRead::Reply(reply) = connection.reply(
        Some(Instant::now() + PEER_PROOF_TIMEOUT),
        None,
        MAX_HTTP_HEADER_BYTES,
    ) else {
        return EndpointContract::Indeterminate;
    };
    let keyed = peer_key.filter(|key| lowercase_hex(key, 64));
    match reply.status {
        // This contract's proof shape. Verified against the document's
        // own key the endpoint is the publisher; every other outcome —
        // a proof for another generation's key, a malformed body, or no
        // usable key in the document — leaves the document unowned.
        200 => {
            let owned = std::str::from_utf8(reply.body.trim_ascii())
                .ok()
                .filter(|proof| lowercase_hex(proof, 64))
                .zip(keyed)
                .is_some_and(|(proof, peer_key)| {
                    constant_time_eq(proof, &peer_proof(peer_key, &challenge))
                });
            if owned && matches!(holder(), HolderEvidence::Unknown) {
                EndpointContract::Owned
            } else {
                EndpointContract::Indeterminate
            }
        }
        // A keyed document's publisher is a proof-generation boundary:
        // it would have answered the challenge, so whatever else this
        // endpoint replied cannot own the document.
        _ if keyed.is_some() => EndpointContract::Indeterminate,
        // The pre-proof contract has no challenge to answer: every path
        // reaches its bearer gate only after the exact-Host gate, so the
        // challenge earns a 401 while a wrong-Host request earns a 400.
        // That ordered pair says the endpoint is a compatible boundary —
        // never that it published this document, and a boundary of that
        // generation can never prove that it did: a document credential
        // sent on a fresh socket could land on a replacement listener
        // that took the port between the lease check and the connect,
        // so nothing confidential crosses — the peer is reported
        // unverified instead. A held lease the record assigns elsewhere
        // — or one still claiming — is a successor's window,
        // indeterminate.
        401 => match holder() {
            HolderEvidence::Unknown if foreign_host_gate(port) => EndpointContract::UnverifiedPeer,
            _ => EndpointContract::Indeterminate,
        },
        _ => EndpointContract::Indeterminate,
    }
}

/// The Host-gate arm of the pre-proof admission signature: a request
/// whose Host is not the endpoint's own numeric loopback must be
/// refused before the bearer check with a 400. Paired with the 401 a
/// correct-Host request earns, it identifies a live boundary that
/// predates the peer proof — a generic listener answering 401 to
/// everything fails this arm.
fn foreign_host_gate(port: u16) -> bool {
    let request = format!(
        "GET /control/peer HTTP/1.1\r\nhost: 127.0.0.2:{port}\r\nconnection: close\r\n\r\n"
    );
    control_exchange(port, &request, Some(PEER_PROOF_TIMEOUT))
        .is_some_and(|(status, _)| status == 400)
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.bytes()
        .zip(right.bytes())
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

/// A value interpolated into a request header line: non-empty ASCII
/// graphic characters only — whitespace or control bytes could split or
/// smuggle the header a bare request writes verbatim, which the HTTP
/// client this transport replaced refused before sending.
fn valid_header_value(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// The generation proof's channel after the exchange: whether the peer
/// holds its proven connection open for exactly one follow-up request.
enum ProvenChannel {
    /// The proven connection stays open — the authenticated request it
    /// was proven for rides this same socket, so the credential never
    /// crosses a connection the proof did not pin.
    Bound(BareConnection),
    /// The peer proved the generation but closed its connection — an
    /// older implementation that cannot bind the follow-up to the proof.
    /// Nothing was sent; callers surface an explicit upgrade error and
    /// never reconnect, because a fresh socket never proved its peer.
    Closed,
    /// No proof: a stale peer or a dead transport. Nothing may be sent.
    Unproven,
}

/// Prove the generation on one connection asked to stay open: a fresh
/// challenge the peer must answer as this generation before anything
/// else crosses. The connection itself is the binding — a socket that
/// proved its peer and stayed open carries the credential it was proven
/// for, so no unproven window sits between proof and payload.
fn prove_channel(port: u16, peer_key: &str, connect_timeout: Duration) -> ProvenChannel {
    let Ok(mut connection) = BareConnection::connect(port, connect_timeout) else {
        return ProvenChannel::Unproven;
    };
    let challenge = uuid::Uuid::new_v4().simple().to_string();
    let request = format!(
        "GET /control/peer HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nx-flr-peer-challenge: {challenge}\r\nconnection: keep-alive\r\n\r\n"
    );
    if connection
        .send(request.as_bytes(), Some(PEER_PROOF_TIMEOUT))
        .is_err()
    {
        return ProvenChannel::Unproven;
    }
    match connection.reply(
        Some(Instant::now() + PEER_PROOF_TIMEOUT),
        None,
        MAX_HTTP_HEADER_BYTES,
    ) {
        ReplyRead::Reply(reply)
            if reply.status == 200
                && reply.body.trim_ascii() == peer_proof(peer_key, &challenge).as_bytes() =>
        {
            if reply
                .header("connection")
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("keep-alive"))
            {
                ProvenChannel::Bound(connection)
            } else {
                ProvenChannel::Closed
            }
        }
        _ => ProvenChannel::Unproven,
    }
}

/// The result of a bound control stop: the stop request rode the
/// connection the generation proved itself on, so any status that came
/// back is that generation's own answer.
pub(crate) enum BoundControl {
    /// The proven generation answered; the status is its verdict.
    Answered(u16),
    /// No verdict worth trusting — an unproven peer, a dead transport or
    /// an unreadable answer; the caller resolves it through the same
    /// lease/stale rules as any transient refusal.
    Failed,
    /// The generation was definitively lost while its answer was still
    /// pending — the watch ended a wait the peer was entitled to keep.
    Lost,
    /// The generation proved itself but could not hold its connection
    /// for the follow-up — an older implementation speaking the same
    /// proof. Nothing was sent; the verdict is an upgrade requirement,
    /// not a transient refusal worth retrying.
    PeerUpgrade,
}

/// The lifecycle's bound stop: prove the generation, then send the
/// control token over the same connection — the credential crosses only
/// a socket the proof pinned, and a dead generation closes or cancels
/// the wait by itself. The peer may drain before answering, so the reply
/// wait carries no deadline of its own; `lost` wakes it the moment the
/// generation is definitively gone while a draining generation answers
/// whenever it finishes.
pub(crate) fn bound_control_stop(
    document: &DiscoveryDocument,
    lost: &dyn Fn() -> bool,
) -> BoundControl {
    let Some(port) = control_port(&document.endpoint) else {
        return BoundControl::Failed;
    };
    let mut connection = match prove_channel(port, &document.peer_key, Duration::from_secs(2)) {
        ProvenChannel::Bound(connection) => connection,
        ProvenChannel::Closed => return BoundControl::PeerUpgrade,
        ProvenChannel::Unproven => return BoundControl::Failed,
    };
    let request = format!(
        "POST /control/stop HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nauthorization: Bearer {}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        document.control_token
    );
    if connection.send(request.as_bytes(), None).is_err() {
        return BoundControl::Failed;
    }
    match connection.reply(None, Some(lost), MAX_HTTP_HEADER_BYTES) {
        ReplyRead::Reply(reply) => BoundControl::Answered(reply.status),
        ReplyRead::Cancelled => BoundControl::Lost,
        _ => BoundControl::Failed,
    }
}

/// Owner path for publishing discovery. Constructing it creates and hardens
/// the state root, so it belongs to the service that owns that state — never
/// to a reader.
fn discovery_path() -> Result<PathBuf> {
    let root = private_state::state_root()?;
    private_state::ensure_private_dir(&root)?;
    Ok(root.join(private_state::discovery_filename()))
}

/// Reader path for discovery. Resolves lexically and never creates the state
/// root, so reading is side-effect free even when nothing has been published
/// yet. A refused connector must be able to report why without leaving the
/// directories it was refused before creating.
pub fn discovery_path_read_only() -> Result<PathBuf> {
    Ok(private_state::state_root_read_only()?.join(private_state::discovery_filename()))
}

fn write_discovery(path: &Path, document: &DiscoveryDocument) -> Result<()> {
    // Publish nothing the read side would refuse: the generated document
    // passes the same admission every reader enforces, so a registration
    // set that outgrows the published bounds fails startup here rather
    // than stranding a live service behind discovery its own connectors
    // reject.
    if !valid_discovery_document(document) {
        return Err(anyhow!("flr_discovery_invalid"));
    }
    let text = serde_json::to_string(document)?;
    private_state::atomic_write_private_text_bounded(path, &text, 16 * 1024)
}

pub(crate) fn read_discovery(path: &Path) -> Result<DiscoveryDocument> {
    let text = private_state::read_existing_private_text_bounded(path, 16 * 1024)?
        .ok_or_else(|| anyhow!("flr_discovery_unavailable"))?;
    let document: DiscoveryDocument =
        serde_json::from_str(&text).map_err(|_| anyhow!("flr_discovery_invalid"))?;
    if !valid_discovery_document(&document) {
        return Err(anyhow!("flr_discovery_invalid"));
    }
    Ok(document)
}

/// The generation's minted shape: the 32 lowercase hex digits a simple
/// UUID produces. The holder record declares the same generation its
/// writer publishes, so the same shape admits both.
pub(crate) fn valid_generation(generation: &str) -> bool {
    lowercase_hex(generation, 32)
}

/// The endpoint shape the service publishes — canonical numeric
/// loopback: the decimal port carries no leading zeros, fits u16 and is
/// never 0. The holder record declares the same endpoint its writer
/// publishes, so the same shape admits both.
pub(crate) fn valid_serving_endpoint(endpoint: &str) -> bool {
    endpoint
        .strip_prefix("http://127.0.0.1:")
        .and_then(|value| value.strip_suffix("/mcp"))
        .is_some_and(|value| {
            !value.is_empty()
                && value.bytes().all(|byte| byte.is_ascii_digit())
                && value
                    .parse::<u16>()
                    .ok()
                    .is_some_and(|port| port > 0 && port.to_string() == value)
        })
}

fn valid_context_fields(fields: &[ContextField]) -> bool {
    let (mut attributes, mut headers, mut envs) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    fields.len() <= MAX_CONTEXT_FIELDS
        && fields.iter().all(|field| {
            field.validate().is_ok()
                && attributes.insert(&field.attribute)
                && headers.insert(&field.header)
                && envs.insert(&field.env)
        })
}

pub(crate) fn valid_discovery_document(document: &DiscoveryDocument) -> bool {
    document.schema_version == DISCOVERY_SCHEMA
        && valid_serving_endpoint(&document.endpoint)
        && valid_generation(&document.generation)
        && lowercase_hex(&document.control_token, 64)
        && lowercase_hex(&document.peer_key, 64)
        && !document.tokens.is_empty()
        && document
            .tokens
            .iter()
            .all(|(provider, token)| valid_caller_id(provider) && lowercase_hex(token, 64))
        && valid_context_fields(&document.context_headers)
        && document.effect_tools.len() <= MAX_PUBLISHED_TOOLS
        && document
            .effect_tools
            .iter()
            .all(|tool| valid_tool_name(tool))
        && document.control_tools.len() <= MAX_PUBLISHED_TOOLS
        && document
            .control_tools
            .iter()
            .all(|tool| valid_tool_name(tool))
}

fn lowercase_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn cleanup_discovery_generation(path: &Path, generation: &str) {
    let owned = private_state::read_existing_private_text_bounded(path, 16 * 1024)
        .ok()
        .flatten()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|value| {
            value
                .get("generation")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .is_some_and(|observed| observed == generation);
    if owned {
        let _ = fs::remove_file(path);
    }
}

/// Why a connector could not obtain its authenticated loopback identity.
///
/// The two causes need different user actions, so they are never collapsed
/// into one opaque failure: an unreachable service is an installation or
/// lifecycle problem, while a caller without a seat is simply not admitted
/// and will not become admitted by retrying.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConnectorDiscoveryError {
    Unavailable,
    /// The document is valid but admits no seat for this caller. The payload
    /// is the caller set it does admit, in caller-id order.
    CallerNotSupported(Vec<String>),
}

impl ConnectorDiscoveryError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unavailable => "flr_discovery_unavailable",
            Self::CallerNotSupported(_) => "flr_caller_unsupported",
        }
    }
}

impl std::fmt::Display for ConnectorDiscoveryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for ConnectorDiscoveryError {}

/// The callers the currently published service admits, in caller-id order.
/// Diagnostics only: absent, stale, or unreadable discovery yields an empty
/// list rather than an error, because it must never change an exit path.
pub fn published_callers() -> Vec<String> {
    discovery_path_read_only()
        .ok()
        .and_then(|path| read_discovery(&path).ok())
        .map(|document| {
            let mut providers = document.tokens.into_keys().collect::<Vec<_>>();
            providers.sort();
            providers
        })
        .unwrap_or_default()
}

pub fn load_connector_discovery(
    provider: &str,
) -> Result<ConnectorDiscovery, ConnectorDiscoveryError> {
    // A connector only ever reads discovery; the service owns creating it.
    let path = discovery_path_read_only().map_err(|_| ConnectorDiscoveryError::Unavailable)?;
    let document = read_discovery(&path).map_err(|_| ConnectorDiscoveryError::Unavailable)?;
    document.for_caller(provider)
}

impl DiscoveryDocument {
    pub(crate) fn for_caller(
        self,
        provider: &str,
    ) -> Result<ConnectorDiscovery, ConnectorDiscoveryError> {
        // Membership is decided by the published capability set, not by a list of
        // known names compiled into this binary.
        let Some(token) = self.tokens.get(provider).cloned() else {
            let mut supported = self.tokens.into_keys().collect::<Vec<_>>();
            supported.sort();
            return Err(ConnectorDiscoveryError::CallerNotSupported(supported));
        };
        Ok(ConnectorDiscovery {
            endpoint: self.endpoint,
            bearer_token: token,
            context_headers: self.context_headers,
            effect_tools: self.effect_tools,
            control_tools: self.control_tools,
            peer_key: self.peer_key,
        })
    }
}

/// The caller-side deadlines one exchange admits: the connector lets a
/// live call run as long as the service answers, while the health probe
/// stays tightly bounded so the monitor responds quickly.
struct ExchangeDeadline {
    connect: Duration,
    read: Option<Duration>,
    write: Option<Duration>,
}

/// Why an exchange failed before the caller could see a status line —
/// call sites keep only their own error naming. `StalePeer` is distinct
/// from `Transport`: a peer that failed the generation proof never saw
/// the request, so nothing was sent and nothing may have executed.
enum ExchangeFailure {
    StalePeer,
    /// The peer proved the generation but closed the proven connection —
    /// an older implementation that cannot bind the follow-up to the
    /// proof. Nothing was sent; retrying cannot help, the peer must be
    /// upgraded.
    PeerUpgrade,
    Transport,
    ResponseTooLarge,
}

/// Insert a header into the single-value list the bare writer emits:
/// naming one already present replaces its value — the `Request::set`
/// semantics the HTTP client this transport replaced gave, so a declared
/// context mapping can never double a header line the closed parser
/// refuses.
fn set_request_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    if let Some(existing) = headers.iter_mut().find(|(held, _)| held == name) {
        existing.1 = value;
    } else {
        headers.push((name.to_owned(), value));
    }
}

/// The one client-side wire contract, shared by the connector and the
/// service's own health probe so the two can never drift: one POST to the
/// endpoint with the bearer identity, the negotiated revision header, an
/// optional session id, the declared context headers when the caller asks
/// for them, and a reply read bounded by the definition's own frame bound.
fn exchange(
    discovery: &ConnectorDiscovery,
    session_id: Option<&str>,
    protocol_revision: &str,
    body: &[u8],
    definition: &McpServerDefinition,
    deadline: ExchangeDeadline,
    context: impl Fn(&str) -> Option<String>,
) -> Result<(u16, Option<String>, Vec<u8>), ExchangeFailure> {
    let Some(port) = control_port(&discovery.endpoint) else {
        return Err(ExchangeFailure::Transport);
    };
    // Every interpolated value is checked before the request is written:
    // a bare socket sends exactly what it is given, so a value that could
    // split or smuggle a header line is refused here the way the HTTP
    // client this transport replaced refused it.
    if !valid_header_value(protocol_revision)
        || session_id.is_some_and(|id| !valid_header_value(id))
    {
        return Err(ExchangeFailure::Transport);
    }
    // Prove the generation on the very connection the request then rides:
    // the bearer and payload cross only a socket this proof pinned. A
    // peer that proved but closed — an older generation without
    // keep-alive — gets nothing on a fresh socket: a connection that
    // never proved its peer must never carry the credential, so the
    // caller hears an explicit upgrade requirement instead.
    let mut connection = match prove_channel(port, &discovery.peer_key, deadline.connect) {
        ProvenChannel::Bound(connection) => connection,
        ProvenChannel::Closed => return Err(ExchangeFailure::PeerUpgrade),
        ProvenChannel::Unproven => return Err(ExchangeFailure::StalePeer),
    };
    // The bare writer speaks exactly the lines it is given, so the request
    // is assembled as a single-value header list: a context field naming
    // a header the exchange already carries replaces the default — the
    // `Request::set` semantics the client this transport replaced gave —
    // instead of doubling a line the closed parser refuses. Framing
    // fields are written last so the computed length and the close
    // discipline are always the transport's own values.
    let mut headers: Vec<(String, String)> = vec![
        ("host".to_owned(), format!("127.0.0.1:{port}")),
        (
            "authorization".to_owned(),
            format!("Bearer {}", discovery.bearer_token),
        ),
        ("content-type".to_owned(), "application/json".to_owned()),
        ("accept".to_owned(), "application/json".to_owned()),
        (
            "mcp-protocol-version".to_owned(),
            protocol_revision.to_owned(),
        ),
    ];
    // Forward each declared context field whose environment variable is
    // set: the mapping arrives inside the published discovery document,
    // so the connector never carries its own copy.
    for field in &discovery.context_headers {
        if let Some(value) = context(&field.env)
            && valid_context_header(&value)
        {
            set_request_header(&mut headers, &field.header, value);
        }
    }
    if let Some(session_id) = session_id {
        set_request_header(&mut headers, "mcp-session-id", session_id.to_owned());
    }
    set_request_header(&mut headers, "content-length", body.len().to_string());
    set_request_header(&mut headers, "connection", "close".to_owned());
    let mut request = "POST /mcp HTTP/1.1\r\n".to_owned().into_bytes();
    for (name, value) in &headers {
        request.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    request.extend_from_slice(b"\r\n");
    request.extend_from_slice(body);
    if connection.send(&request, deadline.write).is_err() {
        return Err(ExchangeFailure::Transport);
    }
    match connection.reply(
        deadline.read.map(|bound| Instant::now() + bound),
        None,
        definition.max_message_bytes,
    ) {
        ReplyRead::Reply(reply) => Ok((
            reply.status,
            reply.header("mcp-session-id").map(str::to_owned),
            reply.body,
        )),
        ReplyRead::TooLarge => Err(ExchangeFailure::ResponseTooLarge),
        _ => Err(ExchangeFailure::Transport),
    }
}

/// Why the connector's exchange failed before a status line — each cause
/// maps to a different replay verdict, so they are never collapsed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectorExchangeError {
    /// The peer failed the per-generation proof: nothing was sent, so the
    /// request provably did not execute — the connector may re-present it
    /// against a fresh generation.
    StalePeer,
    /// The peer proved the generation but closed the proven connection —
    /// an older implementation that cannot bind the follow-up to the
    /// proof. Nothing was sent either; re-presenting cannot help because
    /// the live peer itself refuses the bound channel, so the verdict is
    /// an explicit upgrade requirement.
    PeerUpgrade,
    /// Delivery of a request that left the boundary could not be confirmed:
    /// it may have executed.
    Transport,
    /// The answer exceeded the negotiated frame bound.
    ResponseTooLarge,
}

impl ConnectorExchangeError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::StalePeer => "flr_connector_stale_peer",
            Self::PeerUpgrade => "flr_connector_peer_upgrade",
            Self::Transport => "flr_connector_transport_failed",
            Self::ResponseTooLarge => "flr_connector_response_too_large",
        }
    }
}

impl std::fmt::Display for ConnectorExchangeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for ConnectorExchangeError {}

/// The connector's exchange with the served endpoint. `definition` carries
/// the revision set and frame bound the client enforces — the same
/// `McpServerDefinition` predicate the serving side checks, so server and
/// client share one rule instead of two copies that could drift.
pub fn connector_exchange(
    discovery: &ConnectorDiscovery,
    session_id: Option<&str>,
    protocol_revision: &str,
    body: &[u8],
    definition: &McpServerDefinition,
) -> Result<(u16, Option<String>, Vec<u8>), ConnectorExchangeError> {
    connector_exchange_with_context(
        discovery,
        session_id,
        protocol_revision,
        body,
        definition,
        |key| std::env::var(key).ok(),
    )
}

fn connector_exchange_with_context(
    discovery: &ConnectorDiscovery,
    session_id: Option<&str>,
    protocol_revision: &str,
    body: &[u8],
    definition: &McpServerDefinition,
    context: impl Fn(&str) -> Option<String>,
) -> Result<(u16, Option<String>, Vec<u8>), ConnectorExchangeError> {
    if !definition.supports_protocol_revision(protocol_revision) {
        return Err(ConnectorExchangeError::Transport);
    }
    exchange(
        discovery,
        session_id,
        protocol_revision,
        body,
        definition,
        ExchangeDeadline {
            connect: Duration::from_secs(2),
            read: None,
            write: None,
        },
        context,
    )
    .map_err(|failure| match failure {
        ExchangeFailure::StalePeer => ConnectorExchangeError::StalePeer,
        ExchangeFailure::PeerUpgrade => ConnectorExchangeError::PeerUpgrade,
        ExchangeFailure::Transport => ConnectorExchangeError::Transport,
        ExchangeFailure::ResponseTooLarge => ConnectorExchangeError::ResponseTooLarge,
    })
}

/// Close a live session over the channel the peer proved itself on. The
/// session id and the revision negotiated for it are validated before any
/// connection is attempted, then the DELETE rides the proven socket — a
/// connection the proof did not pin never carries the bearer. A peer that
/// proved but closed is an older implementation: the upgrade verdict is
/// explicit, never a silent retry on an unproven socket.
pub fn connector_close_session(
    discovery: &ConnectorDiscovery,
    session_id: &str,
    protocol_revision: &str,
) -> Result<()> {
    let Some(port) = control_port(&discovery.endpoint) else {
        return Err(anyhow!("flr_connector_close_failed"));
    };
    // Both values are interpolated into request headers verbatim, so
    // admit only what can legally ride one — the check the HTTP client
    // this transport replaced enforced on its own.
    if !valid_header_value(session_id) || !valid_header_value(protocol_revision) {
        return Err(anyhow!("flr_connector_close_failed"));
    }
    let mut connection = match prove_channel(port, &discovery.peer_key, Duration::from_secs(2)) {
        ProvenChannel::Bound(connection) => connection,
        ProvenChannel::Closed => return Err(anyhow!("flr_connector_peer_upgrade")),
        ProvenChannel::Unproven => return Err(anyhow!("flr_connector_close_failed")),
    };
    let request = format!(
        "DELETE /mcp HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nauthorization: Bearer {}\r\nmcp-session-id: {session_id}\r\nmcp-protocol-version: {protocol_revision}\r\nconnection: close\r\n\r\n",
        discovery.bearer_token
    );
    if connection.send(request.as_bytes(), None).is_err() {
        return Err(anyhow!("flr_connector_close_failed"));
    }
    match connection.reply(
        Some(Instant::now() + Duration::from_secs(3)),
        None,
        MAX_HTTP_HEADER_BYTES,
    ) {
        ReplyRead::Reply(reply) if reply.status == 204 => Ok(()),
        _ => Err(anyhow!("flr_connector_close_failed")),
    }
}

/// Bounded health exchange used only by the service's own probe. Tight
/// deadlines keep the monitor responsive, the probe never carries caller
/// context, and it speaks the served definition's own revision — a
/// host-built definition is probed on its own terms.
fn health_exchange(
    discovery: &ConnectorDiscovery,
    session_id: Option<&str>,
    body: &[u8],
    definition: &McpServerDefinition,
) -> Result<(u16, Option<String>, Vec<u8>)> {
    exchange(
        discovery,
        session_id,
        definition.protocol_revision,
        body,
        definition,
        ExchangeDeadline {
            connect: Duration::from_secs(1),
            read: Some(Duration::from_secs(2)),
            write: Some(Duration::from_secs(2)),
        },
        |_| None,
    )
    .map_err(|failure| {
        anyhow!(match failure {
            ExchangeFailure::StalePeer => "flr_health_stale_peer",
            ExchangeFailure::PeerUpgrade => "flr_health_peer_upgrade",
            ExchangeFailure::Transport => "flr_health_transport_failed",
            ExchangeFailure::ResponseTooLarge => "flr_health_response_too_large",
        })
    })
}

fn valid_context_header(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'.' | b'_' | b'-'))
}

/// What the service's own readiness probe learned about the published
/// endpoint — kept whole so a peer that proves the document yet cannot
/// hold the proven socket reports its upgrade requirement instead of
/// reading as ordinary not-ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectorHealth {
    /// The endpoint proved the generation, held the proven channel and
    /// answered healthy.
    Ready,
    /// The peer proved the document's generation but closed the proven
    /// socket — an older generation speaking the same proof that no
    /// bound exchange can ride. It is live, so no wait on readiness
    /// resolves it: the verdict is an upgrade requirement.
    PeerUpgrade,
    /// Unreachable, unproven or unhealthy — no verdict worth trusting.
    Unavailable,
}

/// Readiness observes transport only; no tool invocation or backend probe
/// runs. The bearer crosses the same socket the proof pinned — a peer
/// that proved but closed is not ready by this contract either, and its
/// answer is preserved rather than collapsed into not-ready.
pub fn connector_health(discovery: &ConnectorDiscovery) -> ConnectorHealth {
    let Some(port) = control_port(&discovery.endpoint) else {
        return ConnectorHealth::Unavailable;
    };
    let mut connection = match prove_channel(port, &discovery.peer_key, Duration::from_secs(2)) {
        ProvenChannel::Bound(connection) => connection,
        ProvenChannel::Closed => return ConnectorHealth::PeerUpgrade,
        ProvenChannel::Unproven => return ConnectorHealth::Unavailable,
    };
    let request = format!(
        "GET /health HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nauthorization: Bearer {}\r\nconnection: close\r\n\r\n",
        discovery.bearer_token
    );
    if connection
        .send(request.as_bytes(), Some(Duration::from_secs(2)))
        .is_err()
    {
        return ConnectorHealth::Unavailable;
    }
    match connection.reply(
        Some(Instant::now() + Duration::from_secs(2)),
        None,
        MAX_HTTP_HEADER_BYTES,
    ) {
        ReplyRead::Reply(reply) if reply.status == 204 => ConnectorHealth::Ready,
        _ => ConnectorHealth::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InProcessBackend, Registration, ToolSpec};

    fn context_fields() -> Vec<ContextField> {
        vec![
            ContextField::new(
                "conversationId",
                "x-fixture-conversation",
                "FIXTURE_CONVERSATION",
            )
            .unwrap(),
            ContextField::new("membershipId", "x-fixture-membership", "FIXTURE_MEMBERSHIP")
                .unwrap(),
            ContextField::new(
                "parentDispatchId",
                "x-fixture-parent-dispatch",
                "FIXTURE_PARENT_DISPATCH",
            )
            .unwrap(),
        ]
    }

    /// A `ServerSession` fixture carrying exactly the fields the reaper
    /// predicate reads: last-touch instant and outstanding request count.
    fn stored_session(last_seen: Instant, in_flight: usize) -> ServerSession {
        ServerSession {
            provider: "fixture".to_owned(),
            state: Arc::new(McpSessionState::default()),
            caller: Mutex::new(SessionCallerBinding::new()),
            last_seen,
            in_flight,
        }
    }

    #[test]
    fn the_reaper_keeps_fresh_and_in_flight_sessions() {
        let base = Instant::now();
        let ttl = Duration::from_secs(60);
        let mut sessions = HashMap::from([
            ("old-idle".to_owned(), stored_session(base, 0)),
            ("old-busy".to_owned(), stored_session(base, 1)),
            (
                "fresh-idle".to_owned(),
                stored_session(base + Duration::from_secs(58), 0),
            ),
        ]);
        // Past the TTL an idle row is collected; outstanding work pins its
        // row no matter how stale the clock reads, and a young idle row is
        // untouched.
        reap_idle_sessions(&mut sessions, base + ttl + Duration::from_secs(1), ttl);
        assert!(!sessions.contains_key("old-idle"));
        assert!(sessions.contains_key("old-busy"));
        assert!(sessions.contains_key("fresh-idle"));
    }

    /// One caller, one tool — the smallest dispatcher `HttpService` serves.
    /// The caller-supplied handler decides what the backend does.
    fn fixture_service(handler: InProcessBackend) -> (HttpService, McpServerDefinition) {
        fixture_service_with_context(handler, Vec::new())
    }

    /// `fixture_service_with_context` decomposed, so a test can drive
    /// `HttpService::start_declared` itself.
    fn fixture_parts(handler: InProcessBackend) -> (Dispatcher, McpServerDefinition) {
        let dispatcher = Dispatcher::from_registrations(vec![
            Registration::new(
                "fixture",
                "1",
                vec![
                    ToolSpec::declared(
                        "fixture_tool",
                        None,
                        serde_json::json!({"type":"object","additionalProperties":false,"properties":{}}),
                        false,
                        false,
                    )
                    .unwrap(),
                ],
                vec!["fixture".to_owned()],
                handler,
            )
            .unwrap(),
        ])
        .unwrap();
        let definition = McpServerDefinition {
            protocol_revision: crate::application::PROTOCOL_REVISION,
            compatible_protocol_revisions: crate::application::COMPATIBLE_PROTOCOL_REVISIONS,
            server_name: "fixture-service",
            server_version: "1",
            max_message_bytes: crate::application::MAX_MCP_FRAME_BYTES,
        };
        (dispatcher, definition)
    }

    /// `fixture_service` publishing the given caller-context fields, the
    /// way a configured deployment declares them.
    fn fixture_service_with_context(
        handler: InProcessBackend,
        context_fields: Vec<ContextField>,
    ) -> (HttpService, McpServerDefinition) {
        let (dispatcher, definition) = fixture_parts(handler);
        (
            HttpService::start(dispatcher, definition.clone(), context_fields).unwrap(),
            definition,
        )
    }

    /// A unique canonicalized state root installed as the override — the
    /// caller holds `STATE_ROOT_TEST_LOCK` for the whole test.
    fn fixture_root(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("flr-{name}-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        crate::private_state::set_state_root_override(root.clone());
        root
    }

    /// One exchange, retrying only a connection the boundary shed before any
    /// answer — the bounded-connection cap legitimately drops what it cannot
    /// schedule under parallel test load, which says nothing about the
    /// session behavior under test.
    fn retry_exchange<T>(request: impl Fn() -> Result<T, ConnectorExchangeError>) -> T {
        for _ in 0..4 {
            match request() {
                Ok(response) => return response,
                Err(_) => thread::sleep(Duration::from_millis(25)),
            }
        }
        request().expect("the exchange must eventually connect")
    }

    fn exchange_or_retry(
        discovery: &ConnectorDiscovery,
        session: Option<&str>,
        body: &[u8],
        definition: &McpServerDefinition,
    ) -> (u16, Option<String>, Vec<u8>) {
        retry_exchange(|| {
            connector_exchange(
                discovery,
                session,
                crate::application::PROTOCOL_REVISION,
                body,
                definition,
            )
        })
    }

    fn initialize_body(revision: &str) -> Vec<u8> {
        encode_http_body(
            &McpMessage::request(
                1_i64,
                "initialize",
                serde_json::json!({
                    "protocolVersion": revision,
                    "capabilities": {},
                    "clientInfo": {"name": "fixture", "version": "1"}
                })
                .as_object()
                .cloned(),
            )
            .unwrap(),
            crate::application::MAX_MCP_FRAME_BYTES,
        )
        .unwrap()
    }

    #[test]
    fn a_refused_initialize_frees_its_session_slot() {
        // A handshake the engine refuses is answered 200 with the JSON-RPC
        // error and frees the slot it minted: retrying bad handshakes can
        // never exhaust the bounded table.
        let _serial = crate::private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = fixture_root("init-slot");
        let (service, definition) = fixture_service(InProcessBackend::new(|request| {
            Ok(serde_json::json!({"tool": request.tool}))
        }));
        let discovery = load_connector_discovery("fixture").unwrap();

        let refused = initialize_body("1999-01-01");
        for _ in 0..MAX_SESSIONS + 4 {
            let (status, session, _) = exchange_or_retry(&discovery, None, &refused, &definition);
            assert_eq!(status, 200, "the refusal is a protocol error, not 503");
            assert!(
                session.is_none(),
                "a refused initialize must not keep its slot"
            );
        }
        // The table never filled: a valid handshake still mints a session.
        let (status, session, _) = exchange_or_retry(
            &discovery,
            None,
            &initialize_body(crate::application::PROTOCOL_REVISION),
            &definition,
        );
        assert_eq!(status, 200);
        assert!(session.is_some(), "a valid initialize must still mint");

        drop(service);
        crate::private_state::clear_state_root_override();
        fs::remove_dir_all(&root).unwrap();
    }

    /// The other half of the fix: a request still executing past the idle
    /// TTL pins its session row, so the reaper never deletes a session whose
    /// answer is still owed.
    #[test]
    fn an_in_flight_call_pins_its_session_against_the_reaper() {
        let _serial = crate::private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = fixture_root("in-flight");
        let (started, started_rx) = std::sync::mpsc::channel::<()>();
        let release = Arc::new(std::sync::Barrier::new(2));
        let (service, definition) = fixture_service(InProcessBackend::new({
            let release = Arc::clone(&release);
            move |_| {
                let _ = started.send(());
                release.wait();
                Ok(serde_json::json!({}))
            }
        }));
        let discovery = load_connector_discovery("fixture").unwrap();

        // Mint the session, then expire the TTL for anything idle.
        let (_, session, _) = exchange_or_retry(
            &discovery,
            None,
            &initialize_body(crate::application::PROTOCOL_REVISION),
            &definition,
        );
        let session = session.expect("initialize mints a session");
        // The TTL must exceed the spawn + connect + admission window of the
        // in-flight call, or on a slow runner the row is reaped before the
        // call pins it and the proof cannot run. The margin is test slack,
        // not a product deadline.
        service.set_session_idle_ttl(Duration::from_millis(500));

        // A session-bound call that runs well past the TTL.
        let call_body = encode_http_body(
            &McpMessage::request(
                2_i64,
                "tools/call",
                serde_json::json!({"name":"fixture_tool","arguments":{}})
                    .as_object()
                    .cloned(),
            )
            .unwrap(),
            crate::application::MAX_MCP_FRAME_BYTES,
        )
        .unwrap();
        let call = std::thread::spawn({
            let discovery = discovery.clone();
            let session = session.clone();
            let definition = definition.clone();
            move || exchange_or_retry(&discovery, Some(&session), &call_body, &definition)
        });
        started_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the call is in-flight");
        thread::sleep(Duration::from_millis(800));

        // The reap this admission runs must keep the pinned row: a second
        // session-bound frame is still served, never 404.
        let list_body = encode_http_body(
            &McpMessage::request(3_i64, "tools/list", Some(Map::new())).unwrap(),
            crate::application::MAX_MCP_FRAME_BYTES,
        )
        .unwrap();
        let (status, _, _) = exchange_or_retry(&discovery, Some(&session), &list_body, &definition);
        assert_eq!(status, 200, "an in-flight session must survive the reaper");

        release.wait();
        let (status, _, _) = call.join().unwrap();
        assert_eq!(status, 200, "the pinned call completes normally");

        // Released and idle again: the next table access collects the row.
        thread::sleep(Duration::from_millis(800));
        let (status, _, _) = exchange_or_retry(&discovery, Some(&session), &list_body, &definition);
        assert_eq!(status, 404, "an idle unpinned session is reaped");

        drop(service);
        crate::private_state::clear_state_root_override();
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn tokens_compare_without_prefix_acceptance() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abc0"));
    }

    #[test]
    fn caller_context_headers_are_closed_identifiers() {
        assert!(valid_context_header("membership:fixture-1"));
        assert!(!valid_context_header("../private"));
        assert!(!valid_context_header("line\nbreak"));
    }

    #[test]
    fn later_request_reuses_session_caller_binding() {
        let fields = context_fields();
        let mut initial = SessionCallerBinding::new();
        initial.insert("conversationId".to_owned(), "conversation:one".to_owned());
        initial.insert("membershipId".to_owned(), "membership:caller".to_owned());
        let reused = merge_session_caller_binding(&initial, &HashMap::new(), &fields);
        assert_eq!(
            reused.get("conversationId").map(String::as_str),
            Some("conversation:one")
        );
        assert_eq!(
            reused.get("membershipId").map(String::as_str),
            Some("membership:caller")
        );
        let mut headers = HashMap::new();
        headers.insert(
            "x-fixture-conversation".to_owned(),
            "conversation:two".to_owned(),
        );
        let overridden = merge_session_caller_binding(&initial, &headers, &fields);
        assert_eq!(
            overridden.get("conversationId").map(String::as_str),
            Some("conversation:two")
        );
        assert_eq!(
            overridden.get("membershipId").map(String::as_str),
            Some("membership:caller")
        );
        // Undeclared headers never enter the caller scope.
        let mut foreign = HashMap::new();
        foreign.insert("x-other".to_owned(), "value".to_owned());
        let merged = merge_session_caller_binding(&initial, &foreign, &fields);
        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn discovery_admission_is_exact_and_lowercase() {
        let valid = || DiscoveryDocument {
            control_token: "c".repeat(64),
            schema_version: DISCOVERY_SCHEMA.to_owned(),
            endpoint: "http://127.0.0.1:34567/mcp".to_owned(),
            generation: "a".repeat(32),
            tokens: HashMap::from([
                ("antigravity".to_owned(), "b".repeat(64)),
                ("claude-code".to_owned(), "a".repeat(64)),
                ("codex".to_owned(), "c".repeat(64)),
                ("cursor".to_owned(), "d".repeat(64)),
            ]),
            context_headers: context_fields(),
            effect_tools: vec!["delegate".to_owned()],
            control_tools: vec!["cancel".to_owned()],
            peer_key: "e".repeat(64),
        };
        assert!(valid_discovery_document(&valid()));
        for endpoint in [
            "http://localhost:34567/mcp",
            "http://127.0.0.1:034567/mcp",
            "http://127.0.0.1:34567/mcp?extra=1",
            "http://127.0.0.1:34567/other",
        ] {
            let mut document = valid();
            document.endpoint = endpoint.to_owned();
            assert!(!valid_discovery_document(&document));
        }
        let mut uppercase = valid();
        uppercase.tokens.insert("codex".to_owned(), "A".repeat(64));
        assert!(!valid_discovery_document(&uppercase));
        let mut truncated = valid();
        truncated.tokens.insert("codex".to_owned(), "c".repeat(63));
        assert!(!valid_discovery_document(&truncated));
        let mut empty = valid();
        empty.tokens.clear();
        assert!(!valid_discovery_document(&empty));
        let mut malformed_id = valid();
        malformed_id
            .tokens
            .insert("Codex CLI".to_owned(), "e".repeat(64));
        assert!(!valid_discovery_document(&malformed_id));
        let mut bad_header = valid();
        bad_header.context_headers.push(ContextField {
            attribute: "ok".to_owned(),
            header: "Not-A-Header".to_owned(),
            env: "OK_ENV".to_owned(),
        });
        assert!(!valid_discovery_document(&bad_header));
        let mut bad_tool = valid();
        bad_tool.effect_tools.push("not a tool".to_owned());
        assert!(!valid_discovery_document(&bad_tool));
    }

    /// The token map is the capability set, so a caller the reader does not
    /// recognise is admitted structurally. Deciding that a caller has no seat
    /// is the reader's job, not a reason to reject the whole document.
    #[test]
    fn discovery_admits_a_caller_set_the_reader_does_not_know() {
        let mut document = DiscoveryDocument {
            control_token: "c".repeat(64),
            schema_version: DISCOVERY_SCHEMA.to_owned(),
            endpoint: "http://127.0.0.1:34567/mcp".to_owned(),
            generation: "a".repeat(32),
            tokens: HashMap::from([("some-new-caller".to_owned(), "b".repeat(64))]),
            context_headers: Vec::new(),
            effect_tools: Vec::new(),
            control_tools: Vec::new(),
            peer_key: "e".repeat(64),
        };
        assert!(valid_discovery_document(&document));
        assert!(valid_caller_id("some-new-caller"));
        assert!(!valid_caller_id("Some New Caller"));
        assert!(!valid_caller_id(""));

        document.tokens.clear();
        assert!(!valid_discovery_document(&document));
    }

    /// A registration set can validly declare more control tools than the
    /// reader admits: the writer must refuse to publish that document —
    /// otherwise the live service would strand itself behind discovery its
    /// own connectors reject while still holding the generation lease.
    #[test]
    fn startup_refuses_discovery_its_own_readers_would_reject() {
        let _serial = crate::private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = fixture_root("discovery-limit");
        // One name past the reader's bound: every name fits the tool
        // grammar and the document still fits the writer's byte bound.
        let schema =
            serde_json::json!({"type":"object","additionalProperties":false,"properties":{}});
        let tools = (0..=MAX_PUBLISHED_TOOLS)
            .map(|index| {
                ToolSpec::declared(&format!("tool_{index}"), None, schema.clone(), true, false)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let dispatcher = Dispatcher::from_registrations(vec![
            Registration::new(
                "fixture",
                "1",
                tools,
                vec!["fixture".to_owned()],
                InProcessBackend::new(|_| Ok(serde_json::json!({}))),
            )
            .unwrap(),
        ])
        .unwrap();
        let definition = McpServerDefinition {
            protocol_revision: crate::application::PROTOCOL_REVISION,
            compatible_protocol_revisions: crate::application::COMPATIBLE_PROTOCOL_REVISIONS,
            server_name: "fixture-service",
            server_version: "1",
            max_message_bytes: crate::application::MAX_MCP_FRAME_BYTES,
        };
        assert!(
            HttpService::start(dispatcher, definition, Vec::new()).is_err(),
            "a document its own readers reject must fail startup"
        );
        assert!(
            !root.join("discovery.json").exists(),
            "nothing was published for readers to reject"
        );

        crate::private_state::clear_state_root_override();
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn embedded_policies_fail_before_holder_declaration_or_publication() {
        let make = || {
            let (app, definition) = fixture_parts(InProcessBackend::new(|_| Ok(Value::Null)));
            EmbeddedServiceSpec::from_dispatcher(app, definition, vec![])
        };
        for case in 0..6 {
            let mut spec = make();
            match case {
                0 => spec.callers.clear(),
                1 => spec.callers.push(spec.callers[0].clone()),
                2 => spec.control_tools.push("missing".into()),
                3 => spec.effect_tools.push("missing".into()),
                4 => {
                    let field = ContextField::new("tag", "x-tag", "FIXTURE_TAG").unwrap();
                    spec.context_headers = vec![field.clone(), field];
                }
                _ => spec.context_headers.push(ContextField {
                    attribute: "tag".into(),
                    header: "authorization".into(),
                    env: "FIXTURE_TAG".into(),
                }),
            }
            assert!(
                HttpService::start_declared(spec, |_, _| panic!(
                    "invalid spec reached publication"
                ))
                .is_err()
            );
        }
    }

    /// `start_declared` completes the caller's declaration inside the
    /// startup window: the endpoint exists — the listener is bound and
    /// the generation drawn — but discovery is not yet written and the
    /// accept loop has not started, so the declaration cannot race a
    /// publication or an answer. A declaration that fails surfaces as a
    /// startup failure: nothing publishes, nothing serves.
    #[test]
    fn a_holder_declaration_lands_before_publication() {
        let _serial = crate::private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = fixture_root("declared-start");
        let declared = Arc::new(Mutex::new(Vec::new()));
        let service = {
            let (dispatcher, definition) =
                fixture_parts(InProcessBackend::new(|_| Ok(serde_json::json!({}))));
            let declared = Arc::clone(&declared);
            let discovery = root.join("discovery.json");
            HttpService::start_declared(
                EmbeddedServiceSpec::from_dispatcher(dispatcher, definition, Vec::new()),
                move |generation, endpoint| {
                    assert!(
                        !discovery.exists(),
                        "the declaration completes before discovery publishes"
                    );
                    declared
                        .lock()
                        .expect("declared")
                        .push((generation.to_owned(), endpoint.to_owned()));
                    Ok(())
                },
            )
            .expect("the service starts once its declaration lands")
        };
        let declared = declared.lock().expect("declared");
        assert_eq!(declared.len(), 1, "the declaration ran exactly once");
        assert_eq!(declared[0].0, service.generation);
        assert_eq!(declared[0].1, service.endpoint());
        drop(declared);
        assert!(
            root.join("discovery.json").exists(),
            "publication follows the completed declaration"
        );
        drop(service);
        assert!(
            !root.join("discovery.json").exists(),
            "the dropped service's document is gone before the failure case runs"
        );

        let (dispatcher, definition) =
            fixture_parts(InProcessBackend::new(|_| Ok(serde_json::json!({}))));
        assert!(
            HttpService::start_declared(
                EmbeddedServiceSpec::from_dispatcher(dispatcher, definition, Vec::new()),
                |_, _| { Err(anyhow!("declaration refused")) }
            )
            .is_err(),
            "a refused declaration is a startup failure, not a published service"
        );
        assert!(
            !root.join("discovery.json").exists(),
            "nothing published for a declaration that failed"
        );

        crate::private_state::clear_state_root_override();
        fs::remove_dir_all(&root).unwrap();
    }

    /// A proof that asks keeps its socket for exactly one follow-up: the
    /// bound exchange authenticates over the connection the proof pinned,
    /// and the follow-up's answer still closes it.
    #[test]
    fn a_proven_connection_carries_one_follow_up() {
        let _serial = crate::private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = fixture_root("keep-alive");
        let (service, _definition) =
            fixture_service(InProcessBackend::new(|_| Ok(serde_json::json!({}))));
        let discovery = load_connector_discovery("fixture").unwrap();
        let port = control_port(&discovery.endpoint).unwrap();

        let challenge = uuid::Uuid::new_v4().simple().to_string();
        let mut connection = BareConnection::connect(port, Duration::from_secs(2)).unwrap();
        connection
            .send(
                format!(
                    "GET /control/peer HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nx-flr-peer-challenge: {challenge}\r\nconnection: keep-alive\r\n\r\n"
                )
                .as_bytes(),
                None,
            )
            .unwrap();
        let deadline = Some(Instant::now() + Duration::from_secs(3));
        let ReplyRead::Reply(proof) = connection.reply(deadline, None, MAX_HTTP_HEADER_BYTES)
        else {
            panic!("the proof must answer on its own connection");
        };
        assert_eq!(proof.status, 200);
        assert_eq!(
            proof.body,
            peer_proof(&discovery.peer_key, &challenge).into_bytes()
        );
        assert_eq!(
            proof.header("connection"),
            Some("keep-alive"),
            "a proof that asks holds its socket for the follow-up"
        );

        // The authenticated follow-up rides the same socket.
        connection
            .send(
                format!(
                    "GET /health HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nauthorization: Bearer {}\r\nconnection: close\r\n\r\n",
                    discovery.bearer_token
                )
                .as_bytes(),
                None,
            )
            .unwrap();
        let ReplyRead::Reply(health) = connection.reply(deadline, None, MAX_HTTP_HEADER_BYTES)
        else {
            panic!("the follow-up must be answered on the proven connection");
        };
        assert_eq!(health.status, 204);
        assert_eq!(health.header("connection"), Some("close"));

        drop(service);
        crate::private_state::clear_state_root_override();
        fs::remove_dir_all(&root).unwrap();
    }

    /// The reply reader finishes when the declared body does — a complete
    /// answer over a socket the peer holds open must never stall the
    /// exchange waiting on a close.
    #[test]
    fn a_complete_reply_needs_no_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut head = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => head.extend_from_slice(&buffer[..count]),
                }
            }
            // Answer completely but keep the socket open.
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n")
                .expect("response");
            let _ = hold.recv();
        });
        let (status, body) = control_exchange(
            port,
            "GET /health HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n",
            Some(Duration::from_secs(5)),
        )
        .expect("a complete reply must not wait for the socket to close");
        assert_eq!(status, 204);
        assert!(body.is_empty());
        let _ = release.send(());
        server.join().expect("fixture server");
    }

    /// The close helper interpolates its session id and the negotiated
    /// revision into request headers verbatim — a value that could split
    /// or smuggle the line is refused before any connection is attempted.
    #[test]
    fn session_close_rejects_an_invalid_header_value() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let server = thread::spawn({
            let accepts = Arc::clone(&accepts);
            move || {
                listener.set_nonblocking(true).expect("nonblocking");
                while hold.try_recv().is_err() {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            accepts.fetch_add(1, Ordering::SeqCst);
                            drop(stream);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            }
        });
        let discovery = ConnectorDiscovery {
            endpoint: format!("http://127.0.0.1:{port}/mcp"),
            bearer_token: "d".repeat(64),
            context_headers: Vec::new(),
            effect_tools: Vec::new(),
            control_tools: Vec::new(),
            peer_key: "c".repeat(64),
        };
        assert!(connector_close_session(&discovery, "bad\r\ninjected: yes", "2025-06-18").is_err());
        assert!(connector_close_session(&discovery, "with space", "2025-06-18").is_err());
        assert!(connector_close_session(&discovery, "a-session", "not a revision").is_err());
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            0,
            "no request may be attempted for an invalid header value"
        );
        let _ = release.send(());
        server.join().expect("fixture server");
    }

    /// A session close rides the proven socket and names the session's
    /// negotiated revision: the service admits the DELETE only while both
    /// headers match the live session, so a close under a supported but
    /// different revision leaves the session alone.
    #[test]
    fn session_close_speaks_the_sessions_revision() {
        let _serial = crate::private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = fixture_root("session-close");
        let (service, definition) =
            fixture_service(InProcessBackend::new(|_| Ok(serde_json::json!({}))));
        let discovery = load_connector_discovery("fixture").unwrap();
        let (status, session, _) = exchange_or_retry(
            &discovery,
            None,
            &initialize_body(crate::application::PROTOCOL_REVISION),
            &definition,
        );
        assert_eq!(status, 200);
        let session = session.expect("initialize mints the session");

        // The revision is admitted and supported but is not the one this
        // session negotiated: the close is refused and the session stays.
        assert!(
            connector_close_session(&discovery, &session, "2025-11-25").is_err(),
            "a foreign revision must not close the session"
        );
        connector_close_session(&discovery, &session, crate::application::PROTOCOL_REVISION)
            .expect("the session's own revision closes it");
        assert!(
            connector_close_session(&discovery, &session, crate::application::PROTOCOL_REVISION)
                .is_err(),
            "the closed session is gone"
        );

        drop(service);
        crate::private_state::clear_state_root_override();
        fs::remove_dir_all(&root).unwrap();
    }

    /// A peer that answers the proof but closes its connection can never
    /// carry the follow-up: every authenticated surface reports the
    /// explicit upgrade verdict, and not one of them opens a second,
    /// unproven socket.
    #[test]
    fn a_closing_peer_gets_an_explicit_upgrade_verdict() {
        let peer_key = "c".repeat(64);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let server = thread::spawn({
            let accepts = Arc::clone(&accepts);
            let peer_key = peer_key.clone();
            move || {
                listener.set_nonblocking(true).expect("nonblocking");
                while hold.try_recv().is_err() {
                    let Ok((mut stream, _)) = listener.accept() else {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    accepts.fetch_add(1, Ordering::SeqCst);
                    // A socket accepted off a non-blocking listener
                    // inherits O_NONBLOCK on BSD/macOS, which would make
                    // every read below return WouldBlock instead of
                    // honouring the read timeout.
                    stream.set_nonblocking(false).expect("blocking");
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut head = Vec::new();
                    let mut buffer = [0_u8; 1024];
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut buffer) {
                            Ok(0) | Err(_) => break,
                            Ok(count) => head.extend_from_slice(&buffer[..count]),
                        }
                    }
                    let challenge = String::from_utf8_lossy(&head)
                        .split("x-flr-peer-challenge: ")
                        .nth(1)
                        .and_then(|rest| rest.split("\r\n").next())
                        .unwrap_or_default()
                        .to_owned();
                    let proof = peer_proof(&peer_key, &challenge);
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{proof}",
                            proof.len()
                        )
                        .as_bytes(),
                    );
                }
            }
        });
        let discovery = ConnectorDiscovery {
            endpoint: format!("http://127.0.0.1:{port}/mcp"),
            bearer_token: "d".repeat(64),
            context_headers: Vec::new(),
            effect_tools: Vec::new(),
            control_tools: Vec::new(),
            peer_key: peer_key.clone(),
        };
        let document = DiscoveryDocument {
            schema_version: "fixture".to_owned(),
            endpoint: discovery.endpoint.clone(),
            generation: "g".repeat(32),
            tokens: HashMap::new(),
            control_token: "t".repeat(64),
            context_headers: Vec::new(),
            effect_tools: Vec::new(),
            control_tools: Vec::new(),
            peer_key,
        };
        let definition = McpServerDefinition {
            protocol_revision: crate::application::PROTOCOL_REVISION,
            compatible_protocol_revisions: crate::application::COMPATIBLE_PROTOCOL_REVISIONS,
            server_name: "fixture-service",
            server_version: "1",
            max_message_bytes: crate::application::MAX_MCP_FRAME_BYTES,
        };

        assert_eq!(
            connector_exchange(
                &discovery,
                None,
                crate::application::PROTOCOL_REVISION,
                b"{}",
                &definition
            ),
            Err(ConnectorExchangeError::PeerUpgrade)
        );
        assert!(matches!(
            bound_control_stop(&document, &|| false),
            BoundControl::PeerUpgrade
        ));
        assert!(matches!(
            connector_health(&discovery),
            ConnectorHealth::PeerUpgrade
        ));
        assert_eq!(
            connector_close_session(
                &discovery,
                "a-session",
                crate::application::PROTOCOL_REVISION
            )
            .unwrap_err()
            .to_string(),
            "flr_connector_peer_upgrade"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            4,
            "every surface made only the proof connection — no unproven socket carried a credential"
        );
        let _ = release.send(());
        server.join().expect("fixture server");
    }

    /// A declared context field may name a header the exchange already
    /// carries — `accept` is the supported case: the HTTP client this
    /// transport replaced answered it with `Request::set`, so the declared
    /// value must replace the default line rather than doubling a header
    /// the closed parser refuses with 400. The exchange succeeds and the
    /// backend reads the mapped attribute off the session's caller scope.
    #[test]
    fn a_context_field_naming_accept_replaces_the_default() {
        let _serial = crate::private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = fixture_root("context-accept");
        let (seen, observed) = std::sync::mpsc::channel();
        let (service, definition) = fixture_service_with_context(
            InProcessBackend::new(move |request| {
                let _ = seen.send(request.caller.attributes.get("acceptHeader").cloned());
                Ok(serde_json::json!({}))
            }),
            vec![ContextField::new("acceptHeader", "accept", "ACCEPT_HEADER").unwrap()],
        );
        let discovery = load_connector_discovery("fixture").unwrap();
        let exchange = |session: Option<&str>, body: &[u8]| {
            retry_exchange(|| {
                connector_exchange_with_context(
                    &discovery,
                    session,
                    crate::application::PROTOCOL_REVISION,
                    body,
                    &definition,
                    |key| (key == "ACCEPT_HEADER").then(|| "fixture-accept".to_owned()),
                )
            })
        };
        let (status, session, _) = exchange(
            None,
            &initialize_body(crate::application::PROTOCOL_REVISION),
        );
        assert_eq!(status, 200, "a mapped accept must not double the line");
        let session = session.expect("initialize mints the session");
        let call = encode_http_body(
            &McpMessage::request(
                2_i64,
                "tools/call",
                serde_json::json!({"name":"fixture_tool","arguments":{}})
                    .as_object()
                    .cloned(),
            )
            .unwrap(),
            crate::application::MAX_MCP_FRAME_BYTES,
        )
        .unwrap();
        let (status, _, _) = exchange(Some(&session), &call);
        assert_eq!(status, 200);
        assert_eq!(
            observed
                .recv_timeout(Duration::from_secs(10))
                .expect("the backend saw the call")
                .as_deref(),
            Some("fixture-accept"),
            "the declared value replaced the default accept line"
        );

        drop(service);
        crate::private_state::clear_state_root_override();
        fs::remove_dir_all(&root).unwrap();
    }

    /// The follow-up re-proof's connect classification: only a refusal
    /// conclusively answers for the port. A connect that timed out — or
    /// one the local socket could not even attempt — is `Unanswered`,
    /// never `Absent`: a live holder can sit behind a transient connect
    /// failure and still serve, so a failed connect is no evidence the
    /// peer left.
    #[test]
    fn a_timed_out_follow_up_connect_is_not_absence() {
        // The live holder: a real listener owns the port, so the only
        // variable under test is the connect's own failure class.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let endpoint = format!("http://127.0.0.1:{port}/mcp");
        let peer_key = "c".repeat(64);
        for kind in [
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::AddrNotAvailable,
        ] {
            let proof = service_generation_proof_on(&endpoint, &peer_key, move |_| {
                Err(std::io::Error::from(kind))
            });
            assert!(
                matches!(proof, PeerProof::Unanswered),
                "a {kind:?} connect resolves nothing — the holder may still serve"
            );
        }
        let proof = service_generation_proof_on(&endpoint, &peer_key, |_| {
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
        });
        assert!(
            matches!(proof, PeerProof::Absent),
            "a refused connect is the only conclusive absence"
        );
    }
}
