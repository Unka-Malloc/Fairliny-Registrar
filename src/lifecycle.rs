//! Local lifecycle control for this executable, independent of the host.
//!
//! `service start` spawns the same `flr serve` entry an operator may run in
//! the foreground; the OS lease under the state root proves which generation
//! is live, and `stop` delivers the control-token stop then drains without an
//! arbitrary deadline.

use crate::config;
use crate::private_state;
use crate::transport::{self, HttpService};
use anyhow::{Result, anyhow};
use fs2::FileExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::Read,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::Duration,
};

/// The digest the launcher approved for the bytes it started.
///
/// The host lifecycle measures the installed generation's executable and
/// hands that digest to the program it starts. A serving process that finds
/// a different digest on itself refuses to serve: the payload that comes up
/// is the byte-identical one the operator approved, or it is nothing.
const APPROVED_DIGEST_ENV: &str = "FLR_APPROVED_DIGEST";

/// The largest executable this process will read to measure itself.
const MAX_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024;

fn digest_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).map_err(|_| anyhow!("mcp_binary_unavailable"))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut read = 0_u64;
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|_| anyhow!("mcp_binary_unavailable"))?;
        if count == 0 {
            break;
        }
        read += count as u64;
        if read > MAX_PAYLOAD_BYTES {
            return Err(anyhow!("mcp_binary_unavailable"));
        }
        hasher.update(&buffer[..count]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(format!("sha256:{hex}"))
}

/// Whether a measured payload satisfies the approval it was started under.
///
/// No approval is not a mismatch: an executable a developer runs directly is
/// answerable to that developer, and the launcher that binds consent always
/// sends one.
fn consent_holds(measured: &str, approved: Option<&str>) -> Result<()> {
    match approved {
        Some(approved) if approved != measured => Err(anyhow!("mcp_payload_not_approved")),
        _ => Ok(()),
    }
}

fn check_approved_payload() -> Result<()> {
    let approved = env::var(APPROVED_DIGEST_ENV).ok();
    let approved = approved.as_deref().filter(|value| !value.is_empty());
    if approved.is_none() {
        return Ok(());
    }
    let executable = env::current_exe().map_err(|_| anyhow!("mcp_binary_unavailable"))?;
    let measured = digest_file(&executable)?;
    consent_holds(&measured, approved)
}

fn current() -> Option<transport::DiscoveryDocument> {
    transport::discovery_path_read_only()
        .ok()
        .and_then(|path| transport::read_discovery(&path).ok())
}
fn status() -> Value {
    let running = current().is_some_and(|document| {
        let Some((caller, _)) = document.tokens.iter().next() else {
            return false;
        };
        transport::load_connector_discovery(caller)
            .ok()
            .is_some_and(|discovery| transport::connector_health(&discovery))
    });
    json!({"service":"flr","state":if running {"running"} else {"stopped"}})
}
/// Whether a refused try-lock is lease contention on this platform. fs2
/// reports contention as the raw OS error — `EWOULDBLOCK` on unix,
/// `ERROR_LOCK_VIOLATION` on Windows — and not every platform maps it to
/// `ErrorKind::WouldBlock`, so the raw error is compared against fs2's own
/// contended error rather than relying on the kind alone.
fn lock_contended(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::WouldBlock
        || error.raw_os_error() == fs2::lock_contended_error().raw_os_error()
}
fn service_lease_held() -> bool {
    let Ok(root) = private_state::state_root_read_only() else {
        return false;
    };
    let Ok(lease) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("service.lock"))
    else {
        return false;
    };
    match lease.try_lock_exclusive() {
        Ok(()) => false,
        Err(error) => lock_contended(&error),
    }
}
fn clean_stale_generation(generation: &str) {
    // Hold the OS lease while inspecting/removing a crashed generation, so a
    // newly starting service cannot publish between that check and deletion.
    let Ok(root) = private_state::state_root_read_only() else {
        return;
    };
    let Ok(lease) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("service.lock"))
    else {
        return;
    };
    if lease.try_lock_exclusive().is_err() {
        return;
    }
    if current().is_some_and(|value| value.generation == generation)
        && let Ok(path) = transport::discovery_path_read_only()
    {
        let _ = fs::remove_file(path);
    }
}

/// The serve-child argv: `flr serve --config <path>` plus `--home` when the
/// caller installed an explicit state root, so the child resolves the same
/// root this process did.
fn serve_args(config: &Path) -> Result<Vec<String>> {
    let config = config
        .canonicalize()
        .map_err(|_| anyhow!("flr_config_unavailable"))?;
    let mut args = vec![
        "serve".to_owned(),
        "--config".to_owned(),
        config.to_string_lossy().into_owned(),
    ];
    if let Some(home) = private_state::state_root_override() {
        args.push("--home".to_owned());
        args.push(home.to_string_lossy().into_owned());
    }
    Ok(args)
}

fn start(config: &Path) -> Result<Value> {
    if status()["state"] == "running" {
        return Ok(status());
    }
    let executable = env::current_exe().map_err(|_| anyhow!("mcp_binary_unavailable"))?;
    let mut child = Command::new(executable)
        .args(serve_args(config)?)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| anyhow!("mcp_start_failed"))?;
    loop {
        if status()["state"] == "running" {
            return Ok(status());
        }
        if child.try_wait()?.is_some() {
            // A simultaneous starter can win the exclusive service lease.
            let state = status();
            if state["state"] == "running" {
                return Ok(state);
            }
            if !service_lease_held() {
                return Err(anyhow!("mcp_start_failed"));
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
}
/// One control-stop exchange: the request is fixed and the reply needs
/// only its status code. The proven peer may drain before answering, so
/// the wait itself carries no deadline — the bound lives on the
/// generation proof that precedes this exchange. `None` is a dead
/// transport or an unreadable answer, both of which the caller resolves
/// through the lease/stale rules.
fn control_stop(port: u16, control_token: &str) -> Option<u16> {
    let request = format!(
        "POST /control/stop HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nauthorization: Bearer {control_token}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
    transport::control_exchange(port, &request, None).map(|(status, _)| status)
}

fn stop() -> Result<Value> {
    // Wait for the owned generation to publish, then pin the exchange to
    // it: a refused stop is owed to the generation that refused it, never
    // retargeted at a replacement that acquired the state root later.
    let document = loop {
        match current() {
            Some(document) => break document,
            None if !service_lease_held() => return Ok(status()),
            // A service may hold its process lease while its listener is
            // starting and before it publishes discovery. Keep waiting for
            // the owned generation to become addressable or to exit.
            None => thread::sleep(Duration::from_millis(25)),
        }
    };
    let Some(port) = transport::control_port(&document.endpoint) else {
        return Err(anyhow!("mcp_state_invalid"));
    };
    loop {
        // The lease is the liveness oracle: check it before contacting
        // what a possibly stale document names. A generation that already
        // exited abandoned its port to any squatter, and no exchange is
        // owed to a peer nobody owns.
        if !service_lease_held() {
            clean_stale_generation(&document.generation);
            return Ok(status());
        }
        // Discovery naming another generation means the pinned one already
        // exited and a successor owns the state root: the pending stop
        // completes here — it must never be redirected at the successor.
        if current().is_some_and(|now| now.generation != document.generation) {
            return Ok(status());
        }
        // Prove the generation before the control token crosses: a peer
        // that inherited the abandoned port answers nothing or answers
        // wrong, and must never see the credential. A proof refusal is
        // resynced through the same lease/stale rules as a transport
        // failure — the token only goes to a peer that answered.
        if !transport::prove_service_generation(&document.endpoint, &document.peer_key) {
            thread::sleep(Duration::from_millis(25));
            continue;
        }
        match control_stop(port, &document.control_token) {
            Some(202) => break,
            // The proven peer refused the credential. That refusal is
            // final the moment the generation is confirmed unmoved — a
            // service's control token is fixed for its lifetime, so the
            // same exchange can only ever earn the same answer. Re-prove
            // on a fresh challenge before surfacing it: a 401 from a peer
            // that no longer proves as this generation is a foreign
            // answer, not the service's verdict.
            Some(401) => {
                if !service_lease_held() {
                    clean_stale_generation(&document.generation);
                    return Ok(status());
                }
                match current() {
                    Some(now) if now.generation != document.generation => {
                        return Ok(status());
                    }
                    Some(_)
                        if transport::prove_service_generation(
                            &document.endpoint,
                            &document.peer_key,
                        ) =>
                    {
                        return Err(anyhow!("mcp_stop_unauthorized"));
                    }
                    _ => thread::sleep(Duration::from_millis(25)),
                }
            }
            // Any other outcome — a dead transport or a refused status —
            // is not evidence the generation exited: the proven peer
            // answers this well-formed stop only with 202, so a non-202 is
            // a transient refusal or a foreign answer. Resolve it through
            // the same lease/stale rules as a transport failure.
            _ => {
                if !service_lease_held() {
                    clean_stale_generation(&document.generation);
                    return Ok(status());
                }
                if current().is_some_and(|now| now.generation != document.generation) {
                    return Ok(status());
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    // Drain acknowledged protocol calls, without an arbitrary task deadline.
    while current().is_some_and(|value| value.generation == document.generation) {
        if !service_lease_held() {
            clean_stale_generation(&document.generation);
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    Ok(json!({"service":"flr","state":"stopped"}))
}

/// The supervised entry: `flr serve --config <services.toml>` in the
/// foreground or as the detached child `service start` spawned. Consent
/// before serving — the process that answers callers is the approved
/// payload, or it does not come up at all.
pub fn serve(config: &Path) -> Result<Value> {
    check_approved_payload()?;
    // Loading the registrations happens before the lease so a malformed file
    // fails fast instead of claiming the service slot.
    let (application, definition, context_fields) = config::load_dispatcher(config)?;
    let root = private_state::state_root()?;
    private_state::ensure_private_dir(&root)?;
    let mut options = fs::OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lease = options.open(root.join("service.lock"))?;
    lease
        .try_lock_exclusive()
        .map_err(|_| anyhow!("mcp_service_already_running"))?;
    let service = HttpService::start(application, definition, context_fields)?;
    // Park until the generation's own signal: a control-stop request or the
    // listener thread ending. No poll loop — the signals fire exactly once.
    service.wait_exit();
    drop(service);
    drop(lease);
    Ok(json!({"service":"flr","state":"stopped"}))
}

/// `flr service start|stop|status|reload`. `start` and `reload` need the
/// registration file; `stop` and `status` resolve the running generation
/// from published discovery alone.
pub fn execute(action: &str, config: Option<&Path>) -> Result<Value> {
    match (action, config) {
        ("start", Some(config)) => start(config),
        ("stop", _) => stop(),
        ("status", _) => Ok(status()),
        ("reload", Some(config)) => {
            stop()?;
            start(config)
        }
        ("start" | "reload", None) => Err(anyhow!("flr_config_required")),
        _ => Err(anyhow!("mcp_lifecycle_invalid")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        net::TcpListener,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };

    fn fixture(tag: &str, content: &[u8]) -> (std::path::PathBuf, std::path::PathBuf) {
        let root = env::temp_dir().join(format!(
            "flr-lifecycle-{tag}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).expect("fixture root");
        let payload = root.join("flr");
        fs::write(&payload, content).expect("fixture payload");
        (root, payload)
    }

    #[test]
    fn only_the_approved_bytes_may_serve() {
        let (root, payload) = fixture("consent", b"the approved payload");
        let approved = digest_file(&payload).expect("the fixture measures");
        assert!(approved.starts_with("sha256:"));
        assert!(
            consent_holds(&approved, Some(approved.as_str())).is_ok(),
            "the measured bytes are the approved bytes"
        );
        assert!(
            consent_holds(&approved, None).is_ok(),
            "an unbound direct run is answerable to the developer who started it"
        );

        let (other_root, other) = fixture("swap", b"some other payload");
        let swapped = digest_file(&other).expect("the other fixture measures");
        assert_ne!(approved, swapped);
        assert_eq!(
            consent_holds(&swapped, Some(approved.as_str()))
                .expect_err("a swap is refused")
                .to_string(),
            "mcp_payload_not_approved"
        );

        fs::remove_dir_all(root).expect("cleanup");
        fs::remove_dir_all(other_root).expect("cleanup");
    }

    #[test]
    fn a_digest_is_the_bytes_and_never_the_path() {
        let (root, payload) = fixture("same-bytes", b"identical");
        let (other_root, other) = fixture("same-bytes-again", b"identical");
        assert_eq!(
            digest_file(&payload).expect("measure"),
            digest_file(&other).expect("measure"),
            "the same bytes measure the same wherever they are"
        );
        fs::remove_dir_all(root).expect("cleanup");
        fs::remove_dir_all(other_root).expect("cleanup");
    }

    /// A refused stop exchange is a transient answer, not evidence the
    /// generation exited: the peer proved itself and still holds its lease,
    /// so `stop` retries the control request instead of stranding a live
    /// service on one refused status — the `mcp_stop_failed` regression
    /// reported by the release loop treated it as fatal.
    #[test]
    fn a_refused_stop_retries_until_the_generation_accepts() {
        use std::{
            io::Write,
            net::TcpListener,
            sync::{
                Arc,
                atomic::{AtomicBool, AtomicUsize, Ordering},
            },
        };

        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = env::temp_dir().join(format!("flr-stop-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&root).expect("fixture root");
        let root = root.canonicalize().expect("canonical root");
        private_state::set_state_root_override(root.clone());
        private_state::ensure_private_dir(&root).expect("private root");

        // A minimal stand-in peer: it answers the generation proof honestly
        // but refuses the first stop request, then accepts the retry.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let peer_key = "c".repeat(64);
        let stops = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::new(AtomicBool::new(false));
        let server = thread::spawn({
            let peer_key = peer_key.clone();
            let stops = Arc::clone(&stops);
            let accepted = Arc::clone(&accepted);
            move || {
                for connection in listener.incoming() {
                    let mut stream = connection.expect("accept");
                    let mut head = Vec::new();
                    let mut buffer = [0u8; 4096];
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut buffer) {
                            Ok(0) | Err(_) => break,
                            Ok(count) => head.extend_from_slice(&buffer[..count]),
                        }
                    }
                    let head = String::from_utf8_lossy(&head).into_owned();
                    let mut lines = head.split("\r\n");
                    let mut request = lines.next().unwrap_or_default().split(' ');
                    let (method, path) = (
                        request.next().unwrap_or_default(),
                        request.next().unwrap_or_default(),
                    );
                    let (status, body) = match (method, path) {
                        ("GET", "/control/peer") => {
                            let challenge = lines
                                .find_map(|line| line.strip_prefix("x-flr-peer-challenge: "))
                                .expect("challenge header")
                                .to_owned();
                            ("200 OK", transport::peer_proof(&peer_key, &challenge))
                        }
                        ("POST", "/control/stop") => {
                            if stops.fetch_add(1, Ordering::SeqCst) == 0 {
                                ("400 Bad Request", String::new())
                            } else {
                                accepted.store(true, Ordering::SeqCst);
                                ("202 Accepted", String::new())
                            }
                        }
                        _ => ("404 Not Found", String::new()),
                    };
                    write!(
                        stream,
                        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .expect("response");
                    if accepted.load(Ordering::SeqCst) {
                        return;
                    }
                }
            }
        });

        publish(&root, &fixture_document(port));

        // Hold the generation lease on this open file description: flock
        // conflicts across open file descriptions, so the liveness probe
        // sees a live generation exactly as it sees a real serve process.
        let lease = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("service.lock"))
            .expect("lease file");
        lease
            .try_lock_exclusive()
            .expect("the fixture holds the lease");
        assert!(
            service_lease_held(),
            "a flock held on another open file description must read as held"
        );

        let outcome = thread::spawn(stop);
        for _ in 0..400 {
            if accepted.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            accepted.load(Ordering::SeqCst),
            "the retried stop was never accepted"
        );
        drop(lease);
        let value = outcome
            .join()
            .expect("stop thread")
            .expect("stop resolves once the lease drops");
        assert_eq!(value["state"], "stopped");
        assert_eq!(
            stops.load(Ordering::SeqCst),
            2,
            "the refused first exchange was retried, not fatal"
        );
        server.join().expect("fixture server");

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A unique canonicalized state root installed as the override — the
    /// caller holds `STATE_ROOT_TEST_LOCK` for the whole test.
    fn state_root(tag: &str) -> std::path::PathBuf {
        let root = env::temp_dir().join(format!("flr-{tag}-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&root).expect("fixture root");
        let root = root.canonicalize().expect("canonical root");
        private_state::set_state_root_override(root.clone());
        private_state::ensure_private_dir(&root).expect("private root");
        root
    }

    /// The abandoned-port squatter: accepts every connection, holds it
    /// open, and never writes an answer. `accepts` counts contacts; `halt`
    /// releases the fixture once the test ends.
    fn silent_squatter() -> (
        u16,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("address").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let halt = Arc::new(AtomicBool::new(false));
        let handle = thread::spawn({
            let accepts = Arc::clone(&accepts);
            let halt = Arc::clone(&halt);
            move || {
                let mut held = Vec::new();
                while !halt.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            accepts.fetch_add(1, Ordering::SeqCst);
                            held.push(stream);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            }
        });
        (port, accepts, halt, handle)
    }

    /// A well-formed discovery document naming `port` — the shape the
    /// service itself would have published for a live generation.
    fn fixture_document(port: u16) -> transport::DiscoveryDocument {
        transport::DiscoveryDocument {
            schema_version: "flr.discovery.v1".to_owned(),
            endpoint: format!("http://127.0.0.1:{port}/mcp"),
            generation: "a".repeat(32),
            tokens: std::collections::HashMap::from([("fixture".to_owned(), "d".repeat(64))]),
            control_token: "b".repeat(64),
            context_headers: Vec::new(),
            effect_tools: Vec::new(),
            control_tools: Vec::new(),
            peer_key: "c".repeat(64),
        }
    }

    fn publish(root: &Path, document: &transport::DiscoveryDocument) {
        private_state::atomic_write_private_text_bounded(
            &root.join("discovery.json"),
            &serde_json::to_string(document).expect("document"),
            16 * 1024,
        )
        .expect("publish discovery");
    }

    /// A minimal stand-in service: answers the peer challenge with the
    /// published key and replies to every `/control/stop` with
    /// `stop_status`. `stops` counts the stop requests it saw; `halt`
    /// releases the fixture once the test ends.
    fn proving_service(
        peer_key: &str,
        stop_status: &'static str,
    ) -> (
        u16,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("address").port();
        let stops = Arc::new(AtomicUsize::new(0));
        let halt = Arc::new(AtomicBool::new(false));
        let handle = thread::spawn({
            let peer_key = peer_key.to_owned();
            let stops = Arc::clone(&stops);
            let halt = Arc::clone(&halt);
            move || {
                while !halt.load(Ordering::SeqCst) {
                    let mut stream = match listener.accept() {
                        Ok((stream, _)) => stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(_) => break,
                    };
                    let mut head = Vec::new();
                    let mut buffer = [0u8; 4096];
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut buffer) {
                            Ok(0) | Err(_) => break,
                            Ok(count) => head.extend_from_slice(&buffer[..count]),
                        }
                    }
                    let head = String::from_utf8_lossy(&head).into_owned();
                    let mut lines = head.split("\r\n");
                    let mut request = lines.next().unwrap_or_default().split(' ');
                    let (method, path) = (
                        request.next().unwrap_or_default(),
                        request.next().unwrap_or_default(),
                    );
                    let (status, body) = match (method, path) {
                        ("GET", "/control/peer") => {
                            let challenge = lines
                                .find_map(|line| line.strip_prefix("x-flr-peer-challenge: "))
                                .unwrap_or_default()
                                .to_owned();
                            ("200 OK", transport::peer_proof(&peer_key, &challenge))
                        }
                        ("POST", "/control/stop") => {
                            stops.fetch_add(1, Ordering::SeqCst);
                            (stop_status, String::new())
                        }
                        _ => ("404 Not Found", String::new()),
                    };
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                }
            }
        });
        (port, stops, halt, handle)
    }

    /// The lease the fixture holds on the state root's `service.lock`,
    /// exactly as a live serve process would hold it.
    fn hold_lease(root: &Path) -> fs::File {
        let lease = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("service.lock"))
            .expect("lease file");
        lease
            .try_lock_exclusive()
            .expect("the fixture holds the lease");
        lease
    }

    /// A contended try-lock must classify as contention on every platform:
    /// fs2 reports it as the raw OS error (`ERROR_LOCK_VIOLATION` on
    /// Windows does not map to `WouldBlock`), so the held check compares
    /// raw errors against `fs2::lock_contended_error`.
    #[test]
    fn a_contended_lease_is_classified_held() {
        let (root, _) = fixture("contend", b"");
        let lock = root.join("service.lock");
        let held = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock)
            .expect("lease file");
        held.try_lock_exclusive().expect("first holder wins");
        let challenger = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock)
            .expect("challenger");
        let error = challenger
            .try_lock_exclusive()
            .expect_err("the held lease refuses a second lock");
        assert!(
            lock_contended(&error),
            "lease contention must read as held on every platform"
        );
        fs::remove_dir_all(root).expect("cleanup");
    }

    /// A refused stop stays pinned to the generation that refused it: when
    /// that generation exits and a successor acquires the state root and
    /// publishes its own discovery, the pending stop completes rather than
    /// being redirected at the successor's endpoint.
    #[test]
    fn a_refused_stop_is_never_redirected_at_a_successor() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-pinned");
        let peer_key = "c".repeat(64);
        let (port_a, stops_a, halt_a, server_a) =
            proving_service(&peer_key, "503 Service Unavailable");
        publish(&root, &fixture_document(port_a));
        let lease = hold_lease(&root);

        let outcome = thread::spawn(stop);
        for _ in 0..400 {
            if stops_a.load(Ordering::SeqCst) > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            stops_a.load(Ordering::SeqCst) > 0,
            "the pinned generation was asked and refused"
        );

        // The pinned generation exits; a successor acquires the state-root
        // lease and publishes its own discovery under a new generation.
        let (port_b, stops_b, halt_b, server_b) =
            proving_service(&peer_key, "503 Service Unavailable");
        let mut successor = fixture_document(port_b);
        successor.generation = "b".repeat(32);
        publish(&root, &successor);

        for _ in 0..400 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            outcome.is_finished(),
            "stop completes once discovery advances to the successor"
        );
        let value = outcome
            .join()
            .expect("stop thread")
            .expect("the successor's arrival resolves the pinned stop");
        assert_eq!(value["state"], "stopped");
        assert_eq!(
            stops_b.load(Ordering::SeqCst),
            0,
            "the pending stop was never redirected at the successor"
        );

        drop(lease);
        halt_a.store(true, Ordering::SeqCst);
        halt_b.store(true, Ordering::SeqCst);
        server_a.join().expect("predecessor fixture");
        server_b.join().expect("successor fixture");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A proven peer's 401 on the control token is a stable verdict, not a
    /// transient: with the lease still held, the same generation still
    /// published and still proving itself, retrying the same credential can
    /// only refuse again — stop surfaces the authorization failure instead
    /// of looping forever.
    #[test]
    fn a_rejected_control_token_surfaces_instead_of_retrying() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-unauthorized");
        // The fixture proves the published peer key but its in-memory
        // control token differs from the published one — discovery keeps
        // the right key with a wrong credential, so every stop earns 401.
        let (port, stops, halt, server) = proving_service(&"c".repeat(64), "401 Unauthorized");
        publish(&root, &fixture_document(port));
        let lease = hold_lease(&root);

        let outcome = thread::spawn(stop);
        for _ in 0..400 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            outcome.is_finished(),
            "a stable credential refusal must surface, not retry forever"
        );
        let error = outcome
            .join()
            .expect("stop thread")
            .expect_err("the refused credential fails");
        assert_eq!(error.to_string(), "mcp_stop_unauthorized");
        assert_eq!(
            stops.load(Ordering::SeqCst),
            1,
            "the refused credential was never retried"
        );

        drop(lease);
        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A generation that already exited leaves its port to any squatter:
    /// stop checks the lease before contacting stale discovery, so a peer
    /// that accepts but never answers is never contacted at all.
    #[test]
    fn a_released_lease_short_circuits_stale_discovery() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-stale");
        let (port, accepts, halt, server) = silent_squatter();
        // The lock file exists — the generation created it — but nothing
        // holds it.
        fs::write(root.join("service.lock"), b"").expect("lease file");
        publish(&root, &fixture_document(port));

        let outcome = thread::spawn(stop);
        for _ in 0..400 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            outcome.is_finished(),
            "stop must resolve promptly — the released lease makes the stale peer irrelevant"
        );
        let value = outcome.join().expect("stop thread").expect("stop resolves");
        assert_eq!(value["state"], "stopped");
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            0,
            "the stale squatter was never contacted"
        );
        assert!(
            !root.join("discovery.json").exists(),
            "the stale generation was reclaimed"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// While the lease is held the peer is genuinely probed — but an
    /// unanswered challenge is bounded on its own, so a silent squatter
    /// cannot suspend stop past the released lease: the bound rides on the
    /// proof, while the generation's graceful drain stays unbounded.
    #[test]
    fn a_silent_peer_cannot_hold_stop_past_the_lease() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-silent");
        let (port, accepts, halt, server) = silent_squatter();
        publish(&root, &fixture_document(port));
        // Hold the generation lease on this open file description, exactly
        // as a live serve process would.
        let lease = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("service.lock"))
            .expect("lease file");
        lease
            .try_lock_exclusive()
            .expect("the fixture holds the lease");

        let outcome = thread::spawn(stop);
        for _ in 0..400 {
            if accepts.load(Ordering::SeqCst) > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            accepts.load(Ordering::SeqCst) > 0,
            "the lease-held peer is still probed"
        );
        drop(lease);
        for _ in 0..800 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            outcome.is_finished(),
            "the bounded challenge returns, so stop observes the dropped lease"
        );
        let value = outcome
            .join()
            .expect("stop thread")
            .expect("stop resolves once the lease drops");
        assert_eq!(value["state"], "stopped");

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }
}
