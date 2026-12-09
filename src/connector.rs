//! Thin stdio connector for the dispatcher's loopback HTTP service.
//!
//! This module owns no tools, catalog, repeat-attempt policy, caller
//! adaptation or conversation state. One stdio frame maps to one
//! authenticated loopback HTTP request and one response frame. The caller
//! context mapping and the no-replay tool list arrive inside the published
//! discovery document — the connector learns them, it does not carry them.

use crate::application::{COMPATIBLE_PROTOCOL_REVISIONS, MAX_MCP_FRAME_BYTES, PROTOCOL_REVISION};
use crate::transport::{
    ConnectorDiscoveryError, ConnectorExchangeError, connector_close_session, connector_exchange,
    load_connector_discovery, published_callers,
};
use crate::{
    McpMessage, McpServerDefinition, McpStdioFrame, encode_http_body, encode_stdio_line,
    read_stdio_frame,
};
use notify::{RecursiveMode, Watcher};
use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

/// The in-flight bound on dispatched frames. Ordinary work holds at most
/// this minus the control reservation; control traffic holds the bound on
/// its own counter, so cancellation always has room while ordinary calls
/// saturate.
const MAX_IN_FLIGHT_FRAMES: usize = 32;

/// The ordinary-work headroom surrendered to the control path: a burst of
/// ordinary calls can never occupy the slots cancellations ride.
const RESERVED_CONTROL_FRAMES: usize = 8;

/// Stdout carries protocol frames only, so every startup refusal is reported
/// on stderr. Without one the client sees a bare transport-level connection
/// close and reads a refused caller as a connectivity fault.
const DIAGNOSTIC_PREFIX: &str = "flr";

/// The environment variable a caller may declare its provider id through,
/// instead of `--caller`.
const CALLER_ENV: &str = "FLR_CALLER";

/// The wire contract this connector speaks: the crate's fixed revision set
/// and frame bound as one `McpServerDefinition`, so the client checks the
/// same predicate the serving side enforces — the two can never drift on
/// what a peer may ask for or how large a frame may be.
fn connector_definition() -> McpServerDefinition {
    McpServerDefinition {
        protocol_revision: PROTOCOL_REVISION,
        compatible_protocol_revisions: COMPATIBLE_PROTOCOL_REVISIONS,
        server_name: "flr-connector",
        server_version: env!("CARGO_PKG_VERSION"),
        max_message_bytes: MAX_MCP_FRAME_BYTES,
    }
}

/// Why this process refused to start. Each cause names itself so the client
/// can act without inspecting anything else.
#[derive(Clone, Debug, Eq, PartialEq)]
enum CallerRejection {
    Undeclared,
    Conflicting,
    Unexpected,
    /// A declared provider absent from the published caller capability set.
    NotAdmitted {
        provider: String,
    },
}

impl CallerRejection {
    fn describe(&self, supported: &[String], caller_env: &str) -> String {
        let suffix = if supported.is_empty() {
            String::new()
        } else {
            format!(" (supported: {})", supported.join(", "))
        };
        match self {
            Self::Undeclared => format!(
                "caller provider is not declared; pass --caller <provider> or set \
                 {caller_env}{suffix}"
            ),
            Self::Conflicting => {
                format!("--caller and {caller_env} disagree; declare exactly one caller provider")
            }
            Self::Unexpected => {
                "unexpected arguments; the accepted form is --caller <provider> [--home <dir>]"
                    .to_owned()
            }
            Self::NotAdmitted { provider } => {
                format!("'{provider}' is not an admitted caller{suffix}")
            }
        }
    }
}

/// The process-facing connector contract. Discovery supplies the actual
/// credentials and tool/context policies; options never contain those secrets.
pub struct ConnectorOptions<'a> {
    pub diagnostic_prefix: &'a str,
    pub caller_env_var: &'a str,
    pub definition: McpServerDefinition,
}

impl Default for ConnectorOptions<'_> {
    fn default() -> Self {
        Self {
            diagnostic_prefix: DIAGNOSTIC_PREFIX,
            caller_env_var: CALLER_ENV,
            definition: connector_definition(),
        }
    }
}

pub fn main(args: &[String]) -> ExitCode {
    run_with_options(args, &ConnectorOptions::default())
}

/// Bridge stdin/stdout to the authenticated service. `args` excludes argv[0].
pub fn run_with_options<I>(args: I, options: &ConnectorOptions<'_>) -> ExitCode
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let args: Vec<_> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    match run(&args, options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::FAILURE,
    }
}

fn run(args: &[String], options: &ConnectorOptions<'_>) -> Result<(), ()> {
    let report = |reason: &str| eprintln!("{}: {reason}", options.diagnostic_prefix);
    let caller_env = options.caller_env_var;
    if caller_env.is_empty() || caller_env.contains(['=', '\0']) {
        report("invalid caller environment variable");
        return Err(());
    }
    let (caller_args, home) = split_home(args).map_err(|rejection| {
        report(&rejection.describe(&published_callers(), caller_env));
    })?;
    if let Some(home) = home {
        crate::private_state::set_state_root_override(home);
    }
    let provider = match caller_provider(caller_args, env::var(caller_env).ok()) {
        Ok(provider) => provider,
        Err(rejection) => {
            report(&rejection.describe(&published_callers(), caller_env));
            return Err(());
        }
    };
    // Missing discovery exits before the first stdio frame. The client then
    // reports EOF on `initialize`; the stderr diagnostic names the cause.
    let mut discovery = match load_connector_discovery(&provider) {
        Ok(discovery) => discovery,
        Err(ConnectorDiscoveryError::CallerNotSupported(supported)) => {
            // Membership is the published capability set, not a list compiled
            // into this binary. A provider without a seat is refused before
            // any frame reaches the loopback service.
            report(&CallerRejection::NotAdmitted { provider }.describe(&supported, caller_env));
            return Err(());
        }
        Err(error) => {
            report(error.code());
            return Err(());
        }
    };
    let cache = Arc::new(DiscoveryCache::new(&provider, discovery.clone()));
    let in_flight = Arc::new(InFlight::default());
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let writer = Arc::new(Mutex::new(io::stdout()));
    let definition = &options.definition;
    let session = Arc::new(Mutex::new(ConnectorSession {
        id: None,
        initialize: None,
        protocol_revision: definition.protocol_revision.to_owned(),
    }));
    let mut workers = Vec::<thread::JoinHandle<Result<(), ()>>>::new();
    let result = (|| -> Result<(), ()> {
        loop {
            let mut retained = Vec::with_capacity(workers.len());
            for worker in workers.drain(..) {
                if worker.is_finished() {
                    worker.join().map_err(|_| ())??;
                } else {
                    retained.push(worker);
                }
            }
            workers = retained;
            let message = match read_stdio_frame(&mut reader, definition.max_message_bytes) {
                McpStdioFrame::Eof => break,
                McpStdioFrame::Invalid(response) => {
                    writer
                        .lock()
                        .map_err(|_| ())?
                        .write_all(
                            &encode_stdio_line(&response, definition.max_message_bytes)
                                .map_err(|_| ())?,
                        )
                        .map_err(|_| ())?;
                    writer.lock().map_err(|_| ())?.flush().map_err(|_| ())?;
                    continue;
                }
                McpStdioFrame::Message(message) => message,
            };
            // A service reload replaces only endpoint sessions. Renew the
            // handshake on the next frame; never replay a tool call whose
            // effect is uncertain. The verified snapshot is reused until the
            // watcher — or a refused peer proof — dirties it.
            let current = match cache.get() {
                Ok(current) => current,
                Err(_) => {
                    module_unavailable(
                        &message,
                        &writer,
                        &discovery,
                        false,
                        definition.max_message_bytes,
                    )?;
                    continue;
                }
            };
            // Record the client's own handshake before the frame is
            // dispatched: any worker that finds the session reaped replays
            // this verbatim initialize to mint the replacement.
            let (live_id, revision, has_initialize) = {
                let mut guard = session.lock().map_err(|_| ())?;
                if current != discovery {
                    discovery = current;
                    guard.id = None;
                }
                if initialize_protocol_revision(&message).is_some() {
                    guard.initialize = Some(message.clone());
                }
                if guard.id.is_none()
                    && let Some(requested) = initialize_protocol_revision(&message)
                    && definition.supports_protocol_revision(requested)
                {
                    guard.protocol_revision = requested.to_owned();
                }
                (
                    guard.id.clone(),
                    guard.protocol_revision.clone(),
                    guard.initialize.is_some(),
                )
            };
            // A non-initialize frame with no live session mints one by
            // replaying the stored initialize before it is dispatched.
            let live_id = match live_id {
                Some(id) => Some(id),
                None if has_initialize && initialize_protocol_revision(&message).is_none() => {
                    match heal_session(&session, None, &discovery, definition, &cache) {
                        Some(id) => Some(id),
                        None => {
                            module_unavailable(
                                &message,
                                &writer,
                                &discovery,
                                false,
                                definition.max_message_bytes,
                            )?;
                            continue;
                        }
                    }
                }
                None => None,
            };
            if let Some(session_id) = live_id {
                // Admission is the actual in-flight count after the frame is
                // fully read. A full connector refuses this frame with an
                // explicit same-id error and keeps reading — it never closes
                // and loses the frames behind it. Control traffic keeps its
                // reserved capacity: a cancellation is always admitted.
                let control = control_frame(&message, &discovery);
                let Some(permit) = in_flight.acquire(control) else {
                    overloaded(&message, &writer, definition.max_message_bytes)?;
                    continue;
                };
                let discovery = discovery.clone();
                let definition = definition.clone();
                let writer = Arc::clone(&writer);
                let session = Arc::clone(&session);
                let cache = Arc::clone(&cache);
                workers.push(thread::spawn(move || {
                    let _permit = permit;
                    forward(
                        &ForwardEnv {
                            discovery: &discovery,
                            definition: &definition,
                            writer: &writer,
                            session: &session,
                            cache: &cache,
                        },
                        Some(&session_id),
                        &revision,
                        message,
                    )
                    .map(|_| ())
                }));
            } else {
                let returned_session = forward(
                    &ForwardEnv {
                        discovery: &discovery,
                        definition,
                        writer: &writer,
                        session: &session,
                        cache: &cache,
                    },
                    None,
                    &revision,
                    message,
                )?;
                session.lock().map_err(|_| ())?.id = returned_session;
            }
        }
        Ok(())
    })();
    // Settle every admitted frame on success and failure before releasing its
    // session. A connector failure never detaches or cancels backend work.
    let mut result = result;
    for worker in workers {
        if worker
            .join()
            .map_err(|_| ())
            .and_then(|result| result)
            .is_err()
        {
            result = Err(());
        }
    }
    if let Ok(guard) = session.lock()
        && let Some(session_id) = guard.id.as_deref()
    {
        let _ = connector_close_session(&discovery, session_id, &guard.protocol_revision);
    }
    result
}

/// The connector's live server session, shared with the in-flight forward
/// workers so whichever of them first meets a reaped session mints the
/// replacement for everyone. `id` is the session the next session-bound
/// frame rides; `initialize` is the client's verbatim handshake, replayed
/// to mint that replacement; `protocol_revision` is the revision header
/// the session negotiated and every session-bound frame must carry.
struct ConnectorSession {
    id: Option<String>,
    initialize: Option<McpMessage>,
    protocol_revision: String,
}

/// The connector's validated discovery snapshot plus the filesystem watcher
/// that invalidates it. Each frame used to re-read, re-check and re-parse
/// the document serially on the read thread; now a frame reuses the
/// verified snapshot until an observed change — replacement, removal,
/// metadata or permission shifts — or a watcher error marks it dirty and
/// the next frame re-reads under the original rules. A refused peer proof
/// dirties it too, so a sensitive snapshot is never reused across the
/// generation it failed against.
struct DiscoveryCache {
    provider: String,
    dirty: Arc<AtomicBool>,
    snapshot: Mutex<Option<crate::transport::ConnectorDiscovery>>,
    _watcher: Option<notify::RecommendedWatcher>,
}

impl DiscoveryCache {
    fn new(provider: &str, initial: crate::transport::ConnectorDiscovery) -> Self {
        let dirty = Arc::new(AtomicBool::new(false));
        let watcher = crate::transport::discovery_path_read_only()
            .ok()
            .and_then(|path| watch_discovery(&path, Arc::clone(&dirty)));
        // Without a live watcher nothing can invalidate the snapshot, so it
        // stays permanently dirty: every frame re-reads, exactly the
        // behavior this cache replaces.
        if watcher.is_none() {
            dirty.store(true, Ordering::Release);
        }
        Self {
            provider: provider.to_owned(),
            dirty,
            snapshot: Mutex::new(Some(initial)),
            _watcher: watcher,
        }
    }

    /// The current verified snapshot: clean entries are reused, a dirty one
    /// is re-read under the original admission rules before it is trusted.
    fn get(&self) -> Result<crate::transport::ConnectorDiscovery, ConnectorDiscoveryError> {
        {
            let snapshot = self
                .snapshot
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if !self.dirty.load(Ordering::Acquire)
                && let Some(current) = snapshot.as_ref()
            {
                return Ok(current.clone());
            }
        }
        // Clear first: an event landing mid-read re-dirties the cache
        // instead of being lost inside it.
        self.dirty.store(false, Ordering::Release);
        match load_connector_discovery(&self.provider) {
            Ok(fresh) => {
                *self
                    .snapshot
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner()) = Some(fresh.clone());
                Ok(fresh)
            }
            // A failed refresh installs no replacement: stay dirty so the
            // next frame re-reads under the admission rules rather than
            // trusting the superseded snapshot the failed read left in place.
            Err(error) => {
                self.dirty.store(true, Ordering::Release);
                Err(error)
            }
        }
    }

    /// Force the next frame to re-read: refused peer proofs and watcher
    /// errors both route here, so a stale generation cannot be reused.
    fn invalidate(&self) {
        self.dirty.store(true, Ordering::Release);
    }
}

/// Watch the discovery directory for the events that invalidate the cached
/// document — replacement, removal, metadata changes — and for watcher
/// errors, which resync the same way. Every event dirties the snapshot:
/// over-invalidation costs one re-read, under-invalidation could pin a dead
/// generation. Watching the parent directory rather than the file keeps the
/// watch alive across the atomic rename the publisher uses.
fn watch_discovery(path: &Path, dirty: Arc<AtomicBool>) -> Option<notify::RecommendedWatcher> {
    let mut watcher = notify::recommended_watcher(move |_| {
        dirty.store(true, Ordering::Release);
    })
    .ok()?;
    watcher
        .watch(path.parent()?, RecursiveMode::NonRecursive)
        .ok()?;
    Some(watcher)
}

/// The actual in-flight dispatch count, split so the control path keeps
/// reserved capacity. Admission is decided synchronously after a frame is
/// fully read — never by a window or a timer — so a burst can never close
/// the connector while it still has work.
#[derive(Default)]
struct InFlight {
    ordinary: AtomicUsize,
    control: AtomicUsize,
}

impl InFlight {
    /// Take a slot for a fully read frame, or refuse. Ordinary frames bound
    /// at `MAX_IN_FLIGHT_FRAMES - RESERVED_CONTROL_FRAMES`; control frames
    /// — cancellation and the published control-channel tools — bound at
    /// the full figure, so saturated ordinary work can never shed them.
    fn acquire(self: &Arc<Self>, control: bool) -> Option<InFlightPermit> {
        let (counter, limit) = if control {
            (&self.control, MAX_IN_FLIGHT_FRAMES)
        } else {
            (
                &self.ordinary,
                MAX_IN_FLIGHT_FRAMES - RESERVED_CONTROL_FRAMES,
            )
        };
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < limit).then_some(count + 1)
            })
            .ok()
            .map(|_| InFlightPermit {
                in_flight: Arc::clone(self),
                control,
            })
    }
}

/// One admitted frame's slot, released when the worker settles — the count
/// always reflects work actually in flight.
struct InFlightPermit {
    in_flight: Arc<InFlight>,
    control: bool,
}

impl Drop for InFlightPermit {
    fn drop(&mut self) {
        let counter = if self.control {
            &self.in_flight.control
        } else {
            &self.in_flight.ordinary
        };
        counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Whether a frame rides the reserved control path: every notification —
/// cancellation above all — and calls to the control-channel tools the
/// published discovery names.
fn control_frame(message: &McpMessage, discovery: &crate::transport::ConnectorDiscovery) -> bool {
    match message {
        McpMessage::Notification { .. } => true,
        McpMessage::Request { method, params, .. } => {
            method == "tools/call"
                && params
                    .as_ref()
                    .and_then(|params| params.get("name"))
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|name| discovery.control_tools.iter().any(|tool| tool == name))
        }
        McpMessage::Response { .. } => false,
    }
}

/// What a session-bound exchange proved about the session it rode.
/// `Refused` is the service's own pre-dispatch answer — a 404 means it
/// looked the id up, found nothing, and never dispatched the request, so
/// the call provably did not execute. `Ambiguous` is an answer that
/// arrived but did not confirm the session it claims to have served: the
/// request may have been dispatched before the malformed answer left.
/// Other refusals (400/415/503) are request failures, not session loss; a
/// sessionless exchange has nothing to lose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SessionVerdict {
    Live,
    Refused,
    Ambiguous,
}

fn session_verdict(
    status: u16,
    session_id: Option<&str>,
    returned: Option<&str>,
) -> SessionVerdict {
    let Some(session_id) = session_id else {
        return SessionVerdict::Live;
    };
    if status == 404 {
        return SessionVerdict::Refused;
    }
    if matches!(status, 200 | 202) && returned != Some(session_id) {
        return SessionVerdict::Ambiguous;
    }
    SessionVerdict::Live
}

/// Whether this frame is a call to an effect-bearing tool — decided against
/// the published discovery set, never a list compiled into the connector.
/// An effect call whose request left the connector is never resent.
fn effect_call(message: &McpMessage, discovery: &crate::transport::ConnectorDiscovery) -> bool {
    matches!(message, McpMessage::Request { method, params, .. }
        if method == "tools/call"
            && params
                .as_ref()
                .and_then(|params| params.get("name"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|name| discovery.effect_tools.iter().any(|tool| tool == name)))
}

/// Mint a replacement session by replaying the client's stored initialize,
/// serialized on the session lock so a dead session is healed exactly once
/// no matter how many in-flight workers meet it. `dead_id` is the session
/// the caller found gone; if the shared id already moved past it, a peer
/// healed (or a new handshake superseded) and that live id is reused. The
/// negotiated revision the replay returns replaces the stored one, so
/// later frames carry the session's true revision.
fn heal_session(
    session: &Mutex<ConnectorSession>,
    dead_id: Option<&str>,
    discovery: &crate::transport::ConnectorDiscovery,
    definition: &McpServerDefinition,
    cache: &DiscoveryCache,
) -> Option<String> {
    let mut guard = session.lock().ok()?;
    if let Some(id) = guard.id.as_ref().filter(|id| Some(id.as_str()) != dead_id) {
        return Some(id.clone());
    }
    guard.id = None;
    let initialize = guard.initialize.clone()?;
    let body = encode_http_body(&initialize, definition.max_message_bytes).ok()?;
    let protocol_revision = guard.protocol_revision.clone();
    let Ok((200, Some(minted), response)) =
        connector_exchange(discovery, None, &protocol_revision, &body, definition)
    else {
        // The healing exchange failed too: if the peer proof refused, the
        // snapshot behind it is stale — resync before the next frame.
        cache.invalidate();
        return None;
    };
    if let Ok(response) = crate::decode_http_body(&response, definition.max_message_bytes)
        && let Some(negotiated) = response
            .to_value()
            .pointer("/result/protocolVersion")
            .and_then(serde_json::Value::as_str)
    {
        guard.protocol_revision = negotiated.to_owned();
    }
    guard.id = Some(minted.clone());
    Some(minted)
}

/// The shared connector state one forwarded frame needs beside its own
/// session binding: the verified discovery snapshot, the negotiated wire
/// definition, the serialized writer, the healable session and the cache
/// that resyncs discovery after a refused exchange.
struct ForwardEnv<'a, W: Write> {
    discovery: &'a crate::transport::ConnectorDiscovery,
    definition: &'a McpServerDefinition,
    writer: &'a Mutex<W>,
    session: &'a Mutex<ConnectorSession>,
    cache: &'a DiscoveryCache,
}

fn forward<W: Write>(
    env: &ForwardEnv<'_, W>,
    session_id: Option<&str>,
    protocol_revision: &str,
    message: McpMessage,
) -> Result<Option<String>, ()> {
    let discovery = env.discovery;
    let definition = env.definition;
    let writer = env.writer;
    let session = env.session;
    let cache = env.cache;
    let unavailable = |uncertain| {
        module_unavailable(
            &message,
            writer,
            discovery,
            uncertain,
            definition.max_message_bytes,
        )
    };
    let body = encode_http_body(&message, definition.max_message_bytes).map_err(|_| ())?;
    let mut attempt_session = session_id.map(str::to_owned);
    // A reaped session buys this frame exactly one retry on the healed
    // session — never more, and never at all for an effect call.
    let mut retried = false;
    loop {
        let (status, returned_session, response) = match connector_exchange(
            discovery,
            attempt_session.as_deref(),
            protocol_revision,
            &body,
            definition,
        ) {
            Ok(response) => response,
            Err(error) => {
                // Every refused exchange resyncs discovery: a proof failure
                // means the snapshot named the wrong generation, and a
                // refused connection is the same signal an observer error
                // would have been. `StalePeer` and `PeerUpgrade` sent
                // nothing at all — the proven connection never carried the
                // request — so their verdict is the clearly-not-executed
                // one; anything after the request may have left is
                // ambiguous.
                cache.invalidate();
                let uncertain = !matches!(
                    error,
                    ConnectorExchangeError::StalePeer | ConnectorExchangeError::PeerUpgrade
                );
                unavailable(uncertain)?;
                return Ok(attempt_session);
            }
        };
        match session_verdict(
            status,
            attempt_session.as_deref(),
            returned_session.as_deref(),
        ) {
            SessionVerdict::Live => {}
            SessionVerdict::Refused => {
                // The service refused before dispatch: the call provably
                // never executed. Heal the session for later frames, then
                // settle this one — an effect call is still never resent
                // automatically, but its verdict is the explicit
                // not-executed, retryable one rather than a reconcile.
                let healed = heal_session(
                    session,
                    attempt_session.as_deref(),
                    discovery,
                    definition,
                    cache,
                );
                if effect_call(&message, discovery) {
                    unavailable(false)?;
                    return Ok(healed);
                }
                match healed {
                    Some(healed_id) if !retried => {
                        retried = true;
                        attempt_session = Some(healed_id);
                        continue;
                    }
                    _ => {
                        unavailable(false)?;
                        return Ok(healed);
                    }
                }
            }
            SessionVerdict::Ambiguous => {
                // The answer arrived without confirming the session: the
                // request may have been dispatched. Heal for later frames;
                // an effect call's outcome is then unknown and non-retryable
                // — never resent.
                let healed = heal_session(
                    session,
                    attempt_session.as_deref(),
                    discovery,
                    definition,
                    cache,
                );
                if effect_call(&message, discovery) {
                    unavailable(true)?;
                    return Ok(healed);
                }
                match healed {
                    Some(healed_id) if !retried => {
                        retried = true;
                        attempt_session = Some(healed_id);
                        continue;
                    }
                    _ => {
                        unavailable(false)?;
                        return Ok(healed);
                    }
                }
            }
        }
        if attempt_session.is_some() && returned_session.as_deref() != attempt_session.as_deref() {
            unavailable(false)?;
            return Ok(attempt_session);
        }
        match status {
            200 => {
                let response =
                    match crate::decode_http_body(&response, definition.max_message_bytes) {
                        Ok(response) => response,
                        Err(_) => {
                            unavailable(true)?;
                            return Ok(returned_session);
                        }
                    };
                // Adopt the revision the server negotiated: a mid-session
                // re-initialize moves the session's revision, and later
                // frames must carry it to stay admissible.
                if initialize_protocol_revision(&message).is_some()
                    && let Some(negotiated) = response
                        .to_value()
                        .pointer("/result/protocolVersion")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                    && let Ok(mut guard) = session.lock()
                {
                    guard.protocol_revision = negotiated;
                }
                let mut writer = writer.lock().map_err(|_| ())?;
                writer
                    .write_all(
                        &encode_stdio_line(&response, definition.max_message_bytes)
                            .map_err(|_| ())?,
                    )
                    .map_err(|_| ())?;
                writer.flush().map_err(|_| ())?;
            }
            202 if response.is_empty() => {}
            _ => {
                unavailable(false)?;
                return Ok(attempt_session);
            }
        }
        return Ok(returned_session);
    }
}

/// The bounded-admission refusal: the connector is saturated, the request
/// provably never left, so the same request id gets an explicit retryable
/// error and the reader keeps consuming frames.
fn overloaded<W: Write>(
    message: &McpMessage,
    writer: &Mutex<W>,
    max_bytes: usize,
) -> Result<(), ()> {
    let McpMessage::Request { id, .. } = message else {
        return Ok(());
    };
    let response = McpMessage::error(
        Some(id.clone()),
        -32000,
        "MCP connector overloaded",
        Some(serde_json::json!({
            "reasonCode": "mcp_overloaded",
            "requestMayHaveExecuted": false,
            "retryable": true,
            "recovery": "retry_after_recovery",
        })),
    )
    .map_err(|_| ())?;
    let mut writer = writer.lock().map_err(|_| ())?;
    writer
        .write_all(&encode_stdio_line(&response, max_bytes).map_err(|_| ())?)
        .map_err(|_| ())?;
    writer.flush().map_err(|_| ())
}

/// A call to an effect-bearing tool whose request already left the connector
/// has an uncertain outcome — it may have executed. The response marks it
/// `mcp_outcome_unknown` and forbids replay; every other failure is a plain
/// module-unavailable error the client may retry after recovery.
fn module_unavailable<W: Write>(
    message: &McpMessage,
    writer: &Mutex<W>,
    discovery: &crate::transport::ConnectorDiscovery,
    may_have_executed: bool,
    max_bytes: usize,
) -> Result<(), ()> {
    let McpMessage::Request { id, .. } = message else {
        return Ok(());
    };
    let uncertain = may_have_executed && effect_call(message, discovery);
    let response = McpMessage::error(
        Some(id.clone()),
        -32000,
        "MCP module unavailable",
        Some(serde_json::json!({"reasonCode":if uncertain {"mcp_outcome_unknown"} else {"mcp_module_unavailable"},
            "requestMayHaveExecuted":uncertain,"retryable":!uncertain,
            "recovery":if uncertain {"reconcile_before_retry"} else {"retry_after_recovery"}})),
    )
    .map_err(|_| ())?;
    let mut writer = writer.lock().map_err(|_| ())?;
    writer
        .write_all(&encode_stdio_line(&response, max_bytes).map_err(|_| ())?)
        .map_err(|_| ())?;
    writer.flush().map_err(|_| ())
}

fn initialize_protocol_revision(message: &McpMessage) -> Option<&str> {
    match message {
        McpMessage::Request { method, params, .. } if method == "initialize" => params
            .as_ref()
            .and_then(|params| params.get("protocolVersion"))
            .and_then(serde_json::Value::as_str),
        _ => None,
    }
}

/// Separate the optional `--home <dir>` pair from the caller arguments, so
/// the connector may serve a state root other than the environment's.
fn split_home(args: &[String]) -> Result<(Vec<String>, Option<PathBuf>), CallerRejection> {
    let mut caller_args = Vec::with_capacity(args.len());
    let mut home = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--home" => {
                if home.is_some() || index + 1 >= args.len() {
                    return Err(CallerRejection::Unexpected);
                }
                home = Some(PathBuf::from(&args[index + 1]));
                index += 2;
            }
            _ => {
                caller_args.push(args[index].clone());
                index += 1;
            }
        }
    }
    Ok((caller_args, home))
}

/// Resolve the declared caller from the command line or the environment.
///
/// Only the declaration is resolved here: exactly one source, non-empty, no
/// conflicting pair. Whether the declared caller is admitted is decided later
/// against the published capability set, so this binary never carries a list
/// of its own that could drift from the service that mints the seats.
fn caller_provider(
    args: impl IntoIterator<Item = String>,
    environment: Option<String>,
) -> Result<String, CallerRejection> {
    let args = args.into_iter().collect::<Vec<_>>();
    let argument = match args.as_slice() {
        [] => None,
        [flag, provider] if flag == "--caller" => Some(provider.as_str()),
        _ => return Err(CallerRejection::Unexpected),
    };
    // A blank declaration declares nothing, so it reports as undeclared
    // rather than as an unknown provider name.
    let environment = environment
        .as_deref()
        .filter(|value| !value.trim().is_empty());
    if argument.is_some() && environment.is_some() && argument != environment {
        return Err(CallerRejection::Conflicting);
    }
    let provider = argument
        .or(environment)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or(CallerRejection::Undeclared)?;
    Ok(provider.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{HttpService, load_connector_discovery};
    use crate::{Dispatcher, InProcessBackend, Registration, ToolSpec};
    use serde_json::{Map, json};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn caller_identity_is_exact_and_non_ambiguous() {
        assert_eq!(
            caller_provider(args(&["--caller", "cursor"]), None).unwrap(),
            "cursor"
        );
        assert_eq!(
            caller_provider(std::iter::empty(), Some("codex".into())).unwrap(),
            "codex"
        );
        assert_eq!(
            caller_provider(args(&["--caller", "cursor"]), Some("codex".into())).unwrap_err(),
            CallerRejection::Conflicting
        );
        assert_eq!(
            caller_provider(args(&["--caller", "claude-code"]), None).unwrap(),
            "claude-code"
        );
        // Membership is not decided here: a declared name this build does not
        // recognise is refused against the published capability set instead,
        // so the two causes stay distinguishable.
        assert_eq!(
            caller_provider(args(&["--caller", "other"]), None).unwrap(),
            "other"
        );
    }

    #[test]
    fn refused_callers_carry_an_actionable_diagnostic() {
        assert_eq!(
            caller_provider(std::iter::empty(), None).unwrap_err(),
            CallerRejection::Undeclared
        );
        assert_eq!(
            caller_provider(std::iter::empty(), Some("   ".into())).unwrap_err(),
            CallerRejection::Undeclared
        );
        assert_eq!(
            caller_provider(args(&["--caller"]), None).unwrap_err(),
            CallerRejection::Unexpected
        );
        assert_eq!(
            caller_provider(args(&["--caller", "cursor", "extra"]), None).unwrap_err(),
            CallerRejection::Unexpected
        );

        let supported = vec!["codex".to_owned(), "cursor".to_owned()];
        let undeclared = CallerRejection::Undeclared.describe(&supported, CALLER_ENV);
        assert!(undeclared.contains("is not declared"), "{undeclared}");
        assert!(undeclared.contains("FLR_CALLER"), "{undeclared}");
        assert!(
            undeclared.contains("(supported: codex, cursor)"),
            "{undeclared}"
        );

        let unsupported = CallerRejection::NotAdmitted {
            provider: "grok".to_owned(),
        }
        .describe(&supported, CALLER_ENV);
        assert!(
            unsupported.contains("'grok' is not an admitted caller"),
            "{unsupported}"
        );
        assert!(unsupported.contains("codex, cursor"), "{unsupported}");

        let unknown = CallerRejection::NotAdmitted {
            provider: "claude".to_owned(),
        }
        .describe(&supported, CALLER_ENV);
        assert!(
            unknown.contains("'claude' is not an admitted caller"),
            "{unknown}"
        );

        // A refusal must stay useful when the service is not running and the
        // capability set is therefore unknown.
        let bare = CallerRejection::Undeclared.describe(&[], CALLER_ENV);
        assert!(bare.contains("is not declared"), "{bare}");
        assert!(!bare.contains("supported"), "{bare}");

        assert!(
            CallerRejection::Conflicting
                .describe(&supported, CALLER_ENV)
                .contains("declare exactly one caller provider")
        );
        assert!(
            CallerRejection::Unexpected
                .describe(&supported, CALLER_ENV)
                .contains("--caller <provider>")
        );
    }

    #[test]
    fn initialize_revision_is_forwarded_from_the_client_handshake() {
        let initialize = McpMessage::request(
            1_i64,
            "initialize",
            serde_json::json!({
                "protocolVersion":"2025-11-25",
                "capabilities":{},
                "clientInfo":{"name":"fixture","version":"1"}
            })
            .as_object()
            .cloned(),
        )
        .unwrap();
        let list = McpMessage::request(2_i64, "tools/list", Some(serde_json::Map::new())).unwrap();

        assert_eq!(
            initialize_protocol_revision(&initialize),
            Some("2025-11-25")
        );
        assert_eq!(initialize_protocol_revision(&list), None);
    }

    #[test]
    fn home_flag_splits_from_caller_arguments() {
        let (caller_args, home) =
            split_home(&args(&["--caller", "codex", "--home", "/tmp/fixture-home"])).unwrap();
        assert_eq!(caller_args, args(&["--caller", "codex"]));
        assert_eq!(
            home.as_deref(),
            Some(std::path::Path::new("/tmp/fixture-home"))
        );
        let (caller_args, home) = split_home(&args(&[])).unwrap();
        assert!(caller_args.is_empty() && home.is_none());
        assert!(split_home(&args(&["--home"])).is_err());
        assert!(split_home(&args(&["--home", "/a", "--home", "/b"])).is_err());
    }

    #[test]
    fn the_session_verdict_splits_refused_from_ambiguous() {
        // Only a session-bound exchange can lose a session. A 404 is the
        // server's pre-dispatch refusal — provably not executed — while a
        // successful answer that does not echo the bound session is merely
        // ambiguous. Other refusals are request failures, not session loss.
        assert_eq!(
            session_verdict(404, Some("s"), None),
            SessionVerdict::Refused
        );
        assert_eq!(
            session_verdict(200, Some("s"), None),
            SessionVerdict::Ambiguous
        );
        assert_eq!(
            session_verdict(202, Some("s"), Some("other")),
            SessionVerdict::Ambiguous
        );
        assert_eq!(
            session_verdict(200, Some("s"), Some("s")),
            SessionVerdict::Live
        );
        assert_eq!(session_verdict(400, Some("s"), None), SessionVerdict::Live);
        assert_eq!(session_verdict(503, Some("s"), None), SessionVerdict::Live);
        assert_eq!(session_verdict(404, None, None), SessionVerdict::Live);
    }

    /// One caller, one ordinary tool and one effect tool, over a real
    /// `HttpService` — the smallest deployment the connector side can heal
    /// against. `calls` counts how often the backend actually ran.
    fn fixture_service(calls: Arc<AtomicUsize>) -> (HttpService, McpServerDefinition) {
        let schema = json!({"type":"object","additionalProperties":false,"properties":{}});
        let dispatcher = Dispatcher::from_registrations(vec![
            Registration::new(
                "fixture",
                "1",
                vec![
                    ToolSpec::declared("fixture_tool", None, schema.clone(), false, false).unwrap(),
                    ToolSpec::declared("fixture_effect", None, schema, false, true).unwrap(),
                ],
                vec!["fixture".to_owned()],
                InProcessBackend::new(move |request| {
                    calls.fetch_add(1, Ordering::AcqRel);
                    Ok(json!({"tool": request.tool}))
                }),
            )
            .unwrap(),
        ])
        .unwrap();
        let definition = McpServerDefinition {
            protocol_revision: PROTOCOL_REVISION,
            compatible_protocol_revisions: COMPATIBLE_PROTOCOL_REVISIONS,
            server_name: "fixture-service",
            server_version: "1",
            max_message_bytes: MAX_MCP_FRAME_BYTES,
        };
        (
            HttpService::start(dispatcher, definition.clone(), Vec::new()).unwrap(),
            definition,
        )
    }

    fn initialize() -> McpMessage {
        McpMessage::request(
            1_i64,
            "initialize",
            json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}})
                .as_object()
                .cloned(),
        )
        .unwrap()
    }

    fn tool_call(id: i64, name: &str) -> McpMessage {
        McpMessage::request(
            id,
            "tools/call",
            json!({"name": name, "arguments": {}}).as_object().cloned(),
        )
        .unwrap()
    }

    fn written(writer: &Mutex<Vec<u8>>) -> serde_json::Value {
        crate::decode_stdio_line(&writer.lock().unwrap(), MAX_MCP_FRAME_BYTES)
            .unwrap()
            .to_value()
    }

    /// The blocking-finding proof: a session reaped for idleness does not
    /// kill the connector — a session-bound frame on the dead id is healed
    /// and retried once, transparently, while an effect call is reported as
    /// clearly not executed and never resent.
    #[test]
    fn a_reaped_session_heals_and_refused_effect_calls_report_not_executed() {
        let _serial = crate::private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = std::env::temp_dir().join(format!("flr-heal-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        crate::private_state::set_state_root_override(root.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        let (service, definition) = fixture_service(Arc::clone(&calls));
        let discovery = load_connector_discovery("fixture").unwrap();
        let cache = DiscoveryCache::new("fixture", discovery.clone());
        let writer = Mutex::new(Vec::<u8>::new());
        let session = Mutex::new(ConnectorSession {
            id: None,
            initialize: Some(initialize()),
            protocol_revision: PROTOCOL_REVISION.to_owned(),
        });

        let env = ForwardEnv {
            discovery: &discovery,
            definition: &definition,
            writer: &writer,
            session: &session,
            cache: &cache,
        };
        // The client's handshake mints the session — run()'s bookkeeping,
        // driven directly here.
        let minted = forward(&env, None, PROTOCOL_REVISION, initialize())
            .unwrap()
            .expect("initialize mints a session");
        session.lock().unwrap().id = Some(minted.clone());
        writer.lock().unwrap().clear();

        // Idle past the TTL: the next table access reaps the row. A plain
        // frame on the dead id is healed and retried once — the caller sees
        // the answer, never an error.
        // The TTL must stay comfortably above the heal handshake + retried
        // frame round-trip, or the freshly minted session is itself reaped
        // mid-heal on a slow debug runner — the frame then settles as
        // module-unavailable and the proof cannot run. The margin is the
        // test's own slack, not a product deadline.
        service.set_session_idle_ttl(Duration::from_millis(200));
        thread::sleep(Duration::from_millis(300));
        forward(
            &env,
            Some(&minted),
            PROTOCOL_REVISION,
            McpMessage::request(2_i64, "tools/list", Some(Map::new())).unwrap(),
        )
        .unwrap();
        let healed = session.lock().unwrap().id.clone().unwrap();
        assert_ne!(healed, minted, "the dead session must be replaced");
        let listed = written(&writer);
        assert_eq!(listed["id"], 2);
        assert_eq!(listed["result"]["tools"][0]["name"], "fixture_tool");
        writer.lock().unwrap().clear();

        // The healed session serves effect calls normally while live.
        forward(
            &env,
            Some(&healed),
            PROTOCOL_REVISION,
            tool_call(3, "fixture_effect"),
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::Acquire), 1);
        writer.lock().unwrap().clear();

        // Expired again: an effect call meets the dead id. The service's
        // 404 is a pre-dispatch refusal — the call provably never ran, so
        // it is reported clearly not executed and retryable (the caller may
        // re-present it), while the connector still never resends it.
        thread::sleep(Duration::from_millis(300));
        forward(
            &env,
            Some(&healed),
            PROTOCOL_REVISION,
            tool_call(4, "fixture_effect"),
        )
        .unwrap();
        let lost = written(&writer);
        assert_eq!(lost["id"], 4);
        assert_eq!(
            lost["error"]["data"]["reasonCode"],
            "mcp_module_unavailable"
        );
        assert_eq!(lost["error"]["data"]["requestMayHaveExecuted"], false);
        assert_eq!(lost["error"]["data"]["retryable"], true);
        assert_eq!(
            calls.load(Ordering::Acquire),
            1,
            "an effect call is never resent after a reaped session"
        );
        let rehealed = session.lock().unwrap().id.clone().unwrap();
        assert_ne!(rehealed, healed, "the dead session must still be replaced");

        drop(service);
        crate::private_state::clear_state_root_override();
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A failed refresh installs no replacement: the cache stays dirty
    /// until a validated document is read, so the superseded snapshot is
    /// never resurrected by the frame after the failed read.
    #[test]
    fn a_failed_discovery_refresh_keeps_the_cache_dirty() {
        let _serial = crate::private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root =
            std::env::temp_dir().join(format!("flr-cache-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        crate::private_state::set_state_root_override(root.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        let (service, _definition) = fixture_service(Arc::clone(&calls));
        let discovery = load_connector_discovery("fixture").unwrap();
        let cache = DiscoveryCache::new("fixture", discovery);
        assert_eq!(
            cache.get().ok().map(|snapshot| snapshot.endpoint),
            load_connector_discovery("fixture")
                .ok()
                .map(|snapshot| snapshot.endpoint),
            "the clean snapshot serves the frame"
        );

        // The generation ends and unpublishes: the next refresh must fail,
        // and no frame may see the snapshot it superseded.
        drop(service);
        cache.invalidate();
        assert!(
            cache.get().is_err(),
            "nothing is published, so the refresh fails"
        );
        assert!(
            cache.get().is_err(),
            "the failed refresh must not restore the old snapshot"
        );

        crate::private_state::clear_state_root_override();
        std::fs::remove_dir_all(&root).unwrap();
    }
}
