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
    io::{Read, Seek, SeekFrom, Write},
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

/// The verdict when the running generation predates this binary's control
/// contract: only the binary that started it holds the old contract, so the
/// caller is told to stop it with that installed binary rather than wait on
/// a republish that can never come.
fn peer_upgrade_error() -> anyhow::Error {
    anyhow!(
        "flr_service_peer_upgrade: the running generation predates this binary; \
         stop it with its installed binary, then retry"
    )
}

/// The verdict when a peer holds the state root that this binary cannot
/// tie to the published discovery: the holder's identity cannot be
/// proven, so no credential may cross — but the operator still owes the
/// holder an explicit stop, through the binary that started it.
fn peer_unverified_error() -> anyhow::Error {
    anyhow!(
        "flr_service_peer_unverified: a peer holds the state root but cannot be \
         verified against its published discovery; stop it with the binary that \
         started it, then retry"
    )
}

/// Whether a discovery document exists that this binary cannot admit — the
/// signature of a generation installed before the contract grew its current
/// fields. Such a holder never republishes a readable document, so waits
/// that key on `current()` must treat it as a definitive verdict, never as
/// absence. An absent or unreadable file reports `false`: discovery under
/// creation is the startup window `stop` already waits out.
fn foreign_discovery_published() -> bool {
    let Ok(path) = transport::discovery_path_read_only() else {
        return false;
    };
    let Ok(Some(text)) = private_state::read_existing_private_text_bounded(&path, 16 * 1024) else {
        return false;
    };
    match serde_json::from_str::<transport::DiscoveryDocument>(&text) {
        Ok(document) => !transport::valid_discovery_document(&document),
        Err(_) => true,
    }
}

/// The state-root record a lease holder publishes inside the service
/// lease file: `flr.holder.v1` names the record contract, then the
/// holder's generation and endpoint — or `-` while a fresh claim is
/// still starting and has neither. Every record write happens under
/// the housekeeping marker, which doubles as the transition lock: a
/// claimant or cleaner takes it around the acquire-and-declare step,
/// so a record read under service-lease contention and the marker
/// belongs to the holder at that moment — never to a dead publisher's
/// leftover.
const LEASE_RECORD_VERSION: &str = "flr.holder.v1";

/// What the lease file's holder record says.
enum HolderRecord {
    /// No record — a generation that predates holder records.
    Absent,
    /// A record-protocol holder still starting: it owns the lease but
    /// has not yet declared the generation it will publish.
    Claiming,
    /// A live holder declaring its generation and published endpoint.
    Serving {
        generation: String,
        endpoint: String,
    },
}

fn lease_holder_record(text: &str) -> HolderRecord {
    let mut lines = text.lines();
    if lines.next() != Some(LEASE_RECORD_VERSION) {
        return HolderRecord::Absent;
    }
    let generation = lines.next().unwrap_or_default();
    if generation == "-" {
        return HolderRecord::Claiming;
    }
    let endpoint = lines.next().unwrap_or_default();
    if generation.is_empty() || endpoint.is_empty() {
        return HolderRecord::Absent;
    }
    HolderRecord::Serving {
        generation: generation.to_owned(),
        endpoint: endpoint.to_owned(),
    }
}

/// Rewrite the lease file's holder record. The caller must hold the
/// service lease and take the housekeeping marker around the call, so
/// no probe can read a record mid-transition.
fn write_lease_record(lease: &fs::File, generation: &str, endpoint: &str) -> Result<()> {
    lease.set_len(0)?;
    let mut lease = lease;
    lease.seek(SeekFrom::Start(0))?;
    lease.write_all(format!("{LEASE_RECORD_VERSION}\n{generation}\n{endpoint}\n").as_bytes())?;
    Ok(())
}

/// Take the housekeeping marker, blocking until it is free. Cleaners
/// hold it across their work; claimants and probes hold it only for a
/// transition or a read — the marker serializes every holder-record
/// write against every read.
fn maintenance_marker(root: &Path) -> Option<fs::File> {
    let marker = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join("housekeeping.lock"))
        .ok()?;
    marker.lock_exclusive().ok()?;
    Some(marker)
}

/// Declare the serving generation and endpoint this lease belongs to,
/// under the marker, so lease contention stops being anonymous: a probe
/// can then bind the holder to the document it answers for instead of
/// trusting whoever happens to hold the slot.
fn declare_lease_holder(lease: &fs::File, generation: &str, endpoint: &str) -> Result<()> {
    let root = private_state::state_root_read_only()?;
    let _marker = maintenance_marker(&root);
    write_lease_record(lease, generation, endpoint)
}

/// What the service lease says about the rejected document's publisher —
/// the evidence no probed listener can forge. Contention alone says
/// someone holds the slot; the record says who: a claimant writes its
/// generation and endpoint under the marker, every probe reads the
/// record under the same marker, so the two can never interleave. A
/// held lease with no usable record is a generation that predates
/// records — present but unverifiable, never evidence a credential may
/// cross on.
fn service_lease_evidence(generation: Option<&str>, endpoint: &str) -> transport::HolderEvidence {
    use transport::HolderEvidence;
    let Ok(root) = private_state::state_root_read_only() else {
        return HolderEvidence::Free;
    };
    let Ok(lease) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("service.lock"))
    else {
        return HolderEvidence::Free;
    };
    if lease.try_lock_exclusive().is_ok() {
        return HolderEvidence::Free;
    }
    // Wait out any transition or cleanup in flight, then re-check the
    // contention that brought us here: the record is only meaningful
    // while the lease it describes is still held.
    let _marker = maintenance_marker(&root);
    if lease.try_lock_exclusive().is_ok() {
        return HolderEvidence::Free;
    }
    let mut text = String::new();
    let mut reader = &lease;
    if reader.seek(SeekFrom::Start(0)).is_err() || reader.read_to_string(&mut text).is_err() {
        return HolderEvidence::Unknown;
    }
    match lease_holder_record(&text) {
        HolderRecord::Serving {
            generation: holder,
            endpoint: held,
        } if Some(holder.as_str()) == generation && held == endpoint => HolderEvidence::Bound,
        HolderRecord::Absent => HolderEvidence::Unknown,
        _ => HolderEvidence::Other,
    }
}

/// The verdict an inadmissible discovery document earns once its
/// endpoint and the service lease have both been probed.
enum ForeignVerdict {
    /// The document's own endpoint owns the document's own material and
    /// the same generation still holds the state root: the rejected
    /// generation is live — the upgrade verdict.
    Upgrade,
    /// A boundary answers the admission signature under a held lease
    /// that no record binds to the document: an actionable unverified
    /// peer — never a credential's destination.
    Unverified,
    /// The probe could not tie anything: a dead port, a successor's
    /// pre-publication window, a bounded cleanup, or an inconclusive
    /// reply. Pending is never a verdict.
    Pending,
}

/// Whether an inadmissible discovery document belongs to the live lease
/// holder — the only shape in which it earns the upgrade verdict. The
/// file alone cannot say so: a crashed generation leaves the same
/// inadmissible document behind that a live previous-contract holder
/// publishes, while a compatible successor that already owns the lease
/// simply has not published its own document yet. The tie is the
/// document's own endpoint probed against the document's own material:
/// the endpoint must own the document — through the peer key the
/// document publishes, or through the pre-proof admission signature the
/// rejecting generation answers with. Anything the probe cannot tie —
/// a dead port, a squatter's inconclusive reply — is indeterminate,
/// never a verdict. No caller credential crosses merely because an
/// endpoint answers or a lease is contended: the holder's own record
/// must bind the lease owner to the document's generation and endpoint
/// before a document bearer is sent, and a held lease offering no such
/// binding is an unverified peer — an actionable answer, not a wait.
/// And because a probe takes real time, the verdict is owed only to
/// the generation that proved the document: the file is re-read, the
/// endpoint re-proved, and the same generation's ownership revalidated
/// after the final proof — a fresh generation proof for a keyed
/// document, the lease's own binding for a pre-proof one — so a
/// publisher that answered and then lost the state root to a
/// still-unpublished successor cannot mint the verdict with its last
/// answer.
fn foreign_document_verdict() -> ForeignVerdict {
    let Ok(path) = transport::discovery_path_read_only() else {
        return ForeignVerdict::Pending;
    };
    let Ok(Some(text)) = private_state::read_existing_private_text_bounded(&path, 16 * 1024) else {
        return ForeignVerdict::Pending;
    };
    if serde_json::from_str::<transport::DiscoveryDocument>(&text)
        .ok()
        .is_some_and(|document| transport::valid_discovery_document(&document))
    {
        return ForeignVerdict::Pending;
    }
    let document = serde_json::from_str::<Value>(&text).unwrap_or_default();
    let endpoint = document
        .get("endpoint")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let generation = document.get("generation").and_then(Value::as_str);
    let peer_key = document.get("peerKey").and_then(Value::as_str);
    let bearers: Vec<&str> = document
        .get("tokens")
        .and_then(Value::as_object)
        .map(|tokens| tokens.values().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let evidence = || service_lease_evidence(generation, endpoint);
    let first = transport::endpoint_contract(endpoint, peer_key, &bearers, &evidence);
    if !matches!(
        first,
        transport::EndpointContract::Owned | transport::EndpointContract::UnverifiedPeer
    ) {
        return ForeignVerdict::Pending;
    }
    let verdict = match first {
        transport::EndpointContract::Owned => ForeignVerdict::Upgrade,
        _ => ForeignVerdict::Unverified,
    };
    let same_document = || {
        private_state::read_existing_private_text_bounded(&path, 16 * 1024)
            .ok()
            .flatten()
            .is_some_and(|current| current == text)
    };
    // The final ownership revalidation: for a keyed document the
    // publisher's live proof is its ownership — a generation cannot
    // answer and be gone from the lease at once — and the dead port a
    // departed holder leaves behind fails it however the slot
    // re-fills. For a pre-proof document the lease's own record is the
    // only binding that ever existed, so it must still name this
    // generation; a successor claiming the slot rewrites the record
    // and the verdict dies with it.
    let same_owner = || match verdict {
        ForeignVerdict::Upgrade => match peer_key {
            Some(key) => transport::prove_service_generation(endpoint, key),
            None => matches!(evidence(), transport::HolderEvidence::Bound),
        },
        ForeignVerdict::Unverified => matches!(evidence(), transport::HolderEvidence::Unknown),
        ForeignVerdict::Pending => false,
    };
    let confirmed = service_lease_held()
        && same_document()
        && transport::endpoint_contract(endpoint, peer_key, &bearers, &evidence) == first
        && same_document()
        && service_lease_held()
        && same_owner();
    if confirmed {
        verdict
    } else {
        ForeignVerdict::Pending
    }
}

#[cfg(test)]
fn foreign_holder_live() -> bool {
    matches!(foreign_document_verdict(), ForeignVerdict::Upgrade)
}

/// Reclaim a document this binary cannot admit once the lease is
/// demonstrably free — the same stale-publication cleanup a readable
/// document earns, keyed on inadmissibility rather than generation. The
/// lease stays held across classification and deletion: a replacement
/// publishing between a lock-free check and the removal would otherwise
/// lose its fresh document to stale cleanup.
///
/// Housekeeping declares its hold on the service lease through a marker
/// lease of its own: a serve child contending on `service.lock` can
/// then tell a bounded cleaner — which signals through
/// `housekeeping.lock` — from a serving owner and waits the cleaner out
/// however long the hold runs. The marker is try-locked before the
/// service lease and released by the OS if the holder dies, so the
/// signal can never go stale; declared first so it outlives the service
/// lease at drop, never leaving a window of unexplained contention.
/// The same marker serializes every holder-record transition: whoever
/// erases or writes the lease file's record holds it, so a probe that
/// reads under service-lease contention takes the marker first and can
/// never observe a record mid-handoff.
fn housekeeping_lease(root: &Path) -> Option<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let housekeeping = options.open(root.join("housekeeping.lock")).ok()?;
    housekeeping.try_lock_exclusive().ok()?;
    Some(housekeeping)
}

fn clean_stale_foreign_discovery() {
    let Ok(root) = private_state::state_root_read_only() else {
        return;
    };
    let Some(_housekeeping) = housekeeping_lease(&root) else {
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
    // The slot was free, so the record it still carries is a dead
    // holder's leftover — erase it under the marker.
    let _ = lease.set_len(0);
    if foreign_discovery_published()
        && let Ok(path) = transport::discovery_path_read_only()
    {
        let _ = fs::remove_file(path);
    }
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

/// Claim the service lease for a serving generation. Contention is
/// classified by who holds it: housekeeping — stale-discovery reclaim —
/// declares its hold through its own marker lease, and a child spawned
/// inside a slow cleanup waits the cleaner out instead of dying on it
/// and leaving no one to claim the released slot. Contention carrying
/// no housekeeping marker — a compat generation's unmarked housekeeping
/// or another process's liveness probe — is retried across a short
/// absorption window; a lease still contended when it ends is a
/// genuinely running service and surfaces `mcp_service_already_running`
/// as before.
///
/// The claim also declares its hold: the moment the lease is won, the
/// stale record a dead holder left behind is erased and replaced with
/// the claiming record — generation and endpoint follow once the
/// service binds them. The whole acquire-and-declare step runs under
/// the housekeeping marker, so a probe reading the record under
/// contention can never observe the handoff.
fn claim_service_lease(root: &Path) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lease = options.open(root.join("service.lock"))?;
    let mut attempts = 0;
    loop {
        // Take the marker around the acquire-and-declare step: a
        // contended marker means a bounded cleanup — or another claim's
        // transition — and is waited out either way.
        let Some(_marker) = housekeeping_lease(root) else {
            thread::sleep(Duration::from_millis(25));
            continue;
        };
        match lease.try_lock_exclusive() {
            Ok(()) => {
                write_lease_record(&lease, "-", "")?;
                return Ok(lease);
            }
            Err(error) if lock_contended(&error) => {
                if attempts >= 80 {
                    return Err(anyhow!("mcp_service_already_running"));
                }
                attempts += 1;
                drop(_marker);
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return Err(anyhow!("mcp_service_already_running")),
        }
    }
}
fn clean_stale_generation(generation: &str) {
    // Hold the OS lease while inspecting/removing a crashed generation, so a
    // newly starting service cannot publish between that check and deletion.
    // The hold is declared through the housekeeping marker so a serve
    // child contending on the slot waits the cleaner out.
    let Ok(root) = private_state::state_root_read_only() else {
        return;
    };
    let Some(_housekeeping) = housekeeping_lease(&root) else {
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
    // The slot was free, so the record it still carries is a dead
    // holder's leftover — erase it under the marker.
    let _ = lease.set_len(0);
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
    // A holder whose discovery this binary cannot admit will never
    // publish a readable document — and a spawned child could never take
    // its lease either — so the upgrade verdict surfaces now instead of
    // waiting on a republish that cannot come. The verdict is tied to
    // the holder: a stale document a crashed generation left behind under
    // a compatible holder that has not published yet is the startup
    // window, not a foreign peer — and a holder no record binds to the
    // document is an unverified peer, not a wait.
    match foreign_document_verdict() {
        ForeignVerdict::Upgrade => return Err(peer_upgrade_error()),
        ForeignVerdict::Unverified => return Err(peer_unverified_error()),
        ForeignVerdict::Pending => {}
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
            match foreign_document_verdict() {
                ForeignVerdict::Upgrade => return Err(peer_upgrade_error()),
                ForeignVerdict::Unverified => return Err(peer_unverified_error()),
                ForeignVerdict::Pending => {}
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
}
fn stop() -> Result<Value> {
    // Wait for the owned generation to publish and prove itself, then pin
    // the exchange to it: a refused stop is owed to the generation that
    // refused it, never retargeted at a replacement that acquired the
    // state root later.
    let document = loop {
        match current() {
            Some(document) => {
                // The lease is the liveness oracle: check it before
                // contacting what a possibly stale document names. A
                // generation that already exited abandoned its port to
                // any squatter, and no exchange is owed to a peer nobody
                // owns.
                if !service_lease_held() {
                    clean_stale_generation(&document.generation);
                    return Ok(status());
                }
                // Pin only the document the lease holder itself proves: a
                // crashed generation's stale discovery can outlive it
                // under a new holder that has not published yet, and
                // pinning that stale document would complete the stop the
                // moment the holder publishes — leaving the live service
                // running. Only a document whose endpoint answers the
                // generation proof belongs to the live holder; anything
                // else waits for the holder's own publication to replace
                // it.
                if transport::prove_service_generation(&document.endpoint, &document.peer_key) {
                    break document;
                }
                thread::sleep(Duration::from_millis(25));
            }
            // A service may hold its process lease while its listener is
            // starting and before it publishes discovery. Keep waiting for
            // the owned generation to become addressable or to exit —
            // unless the published document is one this binary cannot
            // admit and the live holder answers for it: a holder on the
            // previous contract never republishes, so the upgrade verdict
            // is the only resolution. A stale foreign document under a
            // compatible holder is the same startup window — the holder's
            // own publication replaces it — and a holder no record binds
            // to the document is an unverified peer, not a wait.
            None if !service_lease_held() => {
                clean_stale_foreign_discovery();
                return Ok(status());
            }
            None => match foreign_document_verdict() {
                ForeignVerdict::Upgrade => return Err(peer_upgrade_error()),
                ForeignVerdict::Unverified => return Err(peer_unverified_error()),
                ForeignVerdict::Pending => thread::sleep(Duration::from_millis(25)),
            },
        }
    };
    loop {
        if !service_lease_held() {
            clean_stale_generation(&document.generation);
            return Ok(status());
        }
        // Discovery naming another generation — or a successor's document
        // this binary cannot admit at all — means the pinned one already
        // exited and a successor owns the state root: the pending stop
        // completes here — it must never be redirected at the successor.
        if current().is_some_and(|now| now.generation != document.generation)
            || foreign_discovery_published()
        {
            return Ok(status());
        }
        // The control token crosses only the connection the generation
        // proved itself on — the bound exchange re-proves on its own
        // socket, so a peer that inherited an abandoned port never sees
        // the credential. While the reply waits, the watch is the
        // generation-loss oracle: the lease alone cannot see a successor
        // that already holds it, so the pinned generation's publication
        // leaving the state root ends the wait just as definitively —
        // the pending stop completes here and is never redirected at the
        // successor.
        let pinned_generation = document.generation.clone();
        match transport::bound_control_stop(&document, &|| {
            !service_lease_held() || current().is_none_or(|now| now.generation != pinned_generation)
        }) {
            transport::BoundControl::Answered(202) => break,
            // The proven peer refused the credential. That refusal is
            // final the moment the generation is confirmed unmoved — a
            // service's control token is fixed for its lifetime, so the
            // same exchange can only ever earn the same answer. Re-prove
            // on a fresh challenge before surfacing it: a 401 from a peer
            // that no longer proves as this generation is a foreign
            // answer, not the service's verdict.
            transport::BoundControl::Answered(401) => {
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
            // The proven peer could not hold its connection for the stop:
            // an older generation speaking the same proof. It answered a
            // fresh challenge, so the verdict is genuinely that peer's —
            // an explicit upgrade requirement, never a silent retry on a
            // socket that never proved itself.
            transport::BoundControl::PeerUpgrade => {
                return Err(anyhow!("mcp_stop_peer_upgrade"));
            }
            // Any other outcome — a dead transport, a refused status, or
            // the watch reporting the generation definitively lost — is
            // not evidence the generation exited cleanly: the proven peer
            // answers this well-formed stop only with 202, so anything
            // else resolves through the same lease/stale rules.
            transport::BoundControl::Answered(_)
            | transport::BoundControl::Failed
            | transport::BoundControl::Lost => {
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
    // The serving generation removes its discovery before it releases the
    // lease, so discovery disappearing is not yet the end of the
    // generation: a caller that replaces the service here can spawn a
    // child that loses the lease to the still-draining holder and reports
    // mcp_start_failed. The stop completes once the pinned holder's lease
    // ends — or a successor's own publication, which already proves the
    // lease changed hands, whether or not this binary can admit it.
    while service_lease_held()
        && current().is_none_or(|value| value.generation == document.generation)
        && !foreign_discovery_published()
    {
        thread::sleep(Duration::from_millis(25));
    }
    clean_stale_generation(&document.generation);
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
    let lease = claim_service_lease(&root)?;
    let service = HttpService::start(application, definition, context_fields)?;
    // Bind the holder's identity to the lease it claims: a probe that
    // finds this slot contended can then tell the serving generation
    // from an anonymous one instead of trusting whoever holds it.
    declare_lease_holder(&lease, &service.generation, service.endpoint())?;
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
                    // A bound exchange proves then stops on one socket: a
                    // request asking keep-alive earns a follow-up read on
                    // the same connection.
                    while let Some(head) = read_request_head(&mut stream) {
                        let keep_alive = head
                            .split("\r\n")
                            .any(|line| line.eq_ignore_ascii_case("connection: keep-alive"));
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
                        let close =
                            !keep_alive || matches!((method, path), ("POST", "/control/stop"));
                        write!(
                            stream,
                            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: {}\r\n\r\n{body}",
                            body.len(),
                            if close { "close" } else { "keep-alive" }
                        )
                        .expect("response");
                        if close {
                            break;
                        }
                    }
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

    /// The credential format the pre-proof contract minted for its
    /// callers: two concatenated simple UUIDv4 strings — 64 lowercase
    /// hex digits, version nibble `4` at each half's twelfth index and a
    /// variant nibble at each sixteenth. The fixture document's caller
    /// token and every `Exact` gate that owns it use this shape.
    fn legacy_bearer() -> String {
        "0000000000004000800000000000000011111111111141119111111111111111".to_owned()
    }

    /// Whether `credential` is shaped like a pair of simple UUIDv4
    /// strings — the `Format` gate's strict form check, matching the
    /// contract's own mint so a format-only gate cannot be faked by a
    /// control that merely keeps hex digits.
    fn uuid_pair_format(credential: &str) -> bool {
        let bytes = credential.as_bytes();
        bytes.len() == 64
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
            && bytes[12] == b'4'
            && bytes[44] == b'4'
            && matches!(bytes[16], b'8' | b'9' | b'a' | b'b')
            && matches!(bytes[48], b'8' | b'9' | b'a' | b'b')
    }

    /// How a `legacy_boundary` fixture's bearer gate rules on a
    /// presented credential. `AnyBearer` admits whatever crosses — a
    /// mimic speaking the signature while knowing no credential.
    /// `Format` admits anything in the published token's exact shape —
    /// a gate that checks a credential's form, never its identity.
    /// `Exact` holds the published caller credential itself.
    enum CredentialGate {
        AnyBearer,
        Format,
        Exact(String),
    }

    /// The pre-proof contract's admission boundary: every request passes
    /// the exact-Host gate before the bearer gate, so a correct-Host
    /// request without a credential earns 401 and a wrong-Host one 400 —
    /// the compatibility signature a live boundary of that generation
    /// emits on its own port. Admitted requests reach the routes: `gate`
    /// rules each presented credential and `health_status` is what an
    /// admitted `GET /health` earns — the fixture's own knobs for
    /// boundaries that mimic the signature without owning the document.
    /// `accepts` counts the connections it saw, `bearers` the requests
    /// that carried an Authorization header — the evidence for whether
    /// a credential ever crossed. `delay` stretches each answer so a
    /// test can race the probe.
    fn legacy_boundary(
        delay: Duration,
        gate: CredentialGate,
        health_status: &'static str,
    ) -> (
        u16,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("address").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let bearers = Arc::new(AtomicUsize::new(0));
        let halt = Arc::new(AtomicBool::new(false));
        let handle = thread::spawn({
            let accepts = Arc::clone(&accepts);
            let bearers = Arc::clone(&bearers);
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
                    accepts.fetch_add(1, Ordering::SeqCst);
                    stream.set_nonblocking(false).expect("blocking stream");
                    let Some(head) = read_request_head(&mut stream) else {
                        continue;
                    };
                    if head
                        .split("\r\n")
                        .any(|line| line.starts_with("authorization:"))
                    {
                        bearers.fetch_add(1, Ordering::SeqCst);
                    }
                    let own = format!("host: 127.0.0.1:{port}");
                    let exact_host = head.split("\r\n").any(|line| line == own);
                    let bearer = head
                        .split("\r\n")
                        .find_map(|line| line.strip_prefix("authorization: Bearer "));
                    let admitted_request = match &gate {
                        CredentialGate::AnyBearer => bearer.is_some(),
                        CredentialGate::Format => bearer.is_some_and(uuid_pair_format),
                        CredentialGate::Exact(token) => bearer.is_some_and(|seen| seen == token),
                    };
                    thread::sleep(delay);
                    let status = if !exact_host {
                        "400 Bad Request"
                    } else if !admitted_request {
                        "401 Unauthorized"
                    } else if head.starts_with("GET /health ") {
                        health_status
                    } else {
                        "404 Not Found"
                    };
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    );
                }
            }
        });
        (port, accepts, bearers, halt, handle)
    }

    /// A squatter answering every request with one fixed status — an
    /// unrelated listener reusing a dead generation's port: it replies,
    /// but it owns nothing the rejected document names.
    fn fixed_reply(status: &'static str) -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("address").port();
        let halt = Arc::new(AtomicBool::new(false));
        let handle = thread::spawn({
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
                    stream.set_nonblocking(false).expect("blocking stream");
                    if read_request_head(&mut stream).is_some() {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        );
                    }
                }
            }
        });
        (port, halt, handle)
    }

    /// A well-formed discovery document naming `port` — the shape the
    /// service itself would have published for a live generation.
    fn fixture_document(port: u16) -> transport::DiscoveryDocument {
        transport::DiscoveryDocument {
            schema_version: "flr.discovery.v1".to_owned(),
            endpoint: format!("http://127.0.0.1:{port}/mcp"),
            generation: "a".repeat(32),
            tokens: std::collections::HashMap::from([("fixture".to_owned(), legacy_bearer())]),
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

    /// The discovery document a previous contract published: the same
    /// shape minus the fields this binary requires. A holder on that
    /// contract never republishes anything this binary can admit.
    fn publish_legacy(root: &Path, port: u16) {
        let mut document = serde_json::to_value(fixture_document(port)).expect("document");
        let object = document.as_object_mut().expect("object");
        object.remove("peerKey");
        object.remove("controlTools");
        private_state::atomic_write_private_text_bounded(
            &root.join("discovery.json"),
            &document.to_string(),
            16 * 1024,
        )
        .expect("publish discovery");
    }

    /// A keyed-but-rejected document: the catalog outgrew this reader's
    /// bound while the contract shape — peer key included — stayed
    /// admissible to the generation that published it.
    fn publish_oversized_keyed(root: &Path, port: u16) {
        let mut document = serde_json::to_value(fixture_document(port)).expect("document");
        document.as_object_mut().expect("object").insert(
            "effectTools".to_owned(),
            Value::Array(
                (0..=256)
                    .map(|index| Value::String(format!("tool_{index}")))
                    .collect(),
            ),
        );
        private_state::atomic_write_private_text_bounded(
            &root.join("discovery.json"),
            &document.to_string(),
            16 * 1024,
        )
        .expect("publish discovery");
    }

    /// Read one request head off `stream`; `None` on close or error. The
    /// fixture speaks one request per read — the bound client never
    /// pipelines, so a complete head is a complete request.
    fn read_request_head(stream: &mut std::net::TcpStream) -> Option<String> {
        let mut head = Vec::new();
        let mut buffer = [0u8; 4096];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => return None,
                Ok(count) => head.extend_from_slice(&buffer[..count]),
            }
        }
        Some(String::from_utf8_lossy(&head).into_owned())
    }

    /// A minimal stand-in service: answers the peer challenge with the
    /// published key and replies to every `/control/stop` with
    /// `stop_status`. A request asking keep-alive earns a follow-up read
    /// on the same connection — the shape the bound exchange speaks.
    /// `stops` counts the stop requests it saw; `halt` releases the
    /// fixture once the test ends.
    fn proving_service(
        peer_key: &str,
        stop_status: &'static str,
    ) -> (
        u16,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        proving_service_with(peer_key, move |_| (stop_status.to_owned(), false))
    }

    /// `proving_service` with a per-request stop verdict: the answer
    /// `close` flag decides whether the fixture holds the stop's socket
    /// open instead of replying — a drain that never finishes.
    fn proving_service_with(
        peer_key: &str,
        stop_verdict: impl Fn(usize) -> (String, bool) + Send + 'static,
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
                    // The accepted socket inherits the listener's
                    // nonblocking flag on macOS — a WouldBlock here would
                    // read "closed" before the request bytes arrive.
                    stream.set_nonblocking(false).expect("blocking stream");
                    while let Some(head) = read_request_head(&mut stream) {
                        let keep_alive = head
                            .split("\r\n")
                            .any(|line| line.eq_ignore_ascii_case("connection: keep-alive"));
                        let mut lines = head.split("\r\n");
                        let mut request = lines.next().unwrap_or_default().split(' ');
                        let (method, path) = (
                            request.next().unwrap_or_default(),
                            request.next().unwrap_or_default(),
                        );
                        let (status, body, close) = match (method, path) {
                            ("GET", "/control/peer") => {
                                let challenge = lines
                                    .find_map(|line| line.strip_prefix("x-flr-peer-challenge: "))
                                    .unwrap_or_default()
                                    .to_owned();
                                (
                                    "200 OK".to_owned(),
                                    transport::peer_proof(&peer_key, &challenge),
                                    !keep_alive,
                                )
                            }
                            ("POST", "/control/stop") => {
                                let seen = stops.fetch_add(1, Ordering::SeqCst);
                                let (status, hold) = stop_verdict(seen);
                                if hold {
                                    // A drain that never finishes: keep
                                    // the socket open and stay silent
                                    // until the test releases the fixture.
                                    while !halt.load(Ordering::SeqCst) {
                                        thread::sleep(Duration::from_millis(5));
                                    }
                                    break;
                                }
                                (status, String::new(), true)
                            }
                            _ => ("404 Not Found".to_owned(), String::new(), true),
                        };
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: {}\r\n\r\n{body}",
                            body.len(),
                            if close { "close" } else { "keep-alive" }
                        );
                        if close {
                            break;
                        }
                    }
                }
            }
        });
        (port, stops, halt, handle)
    }

    /// A proving endpoint that exits after `requests` connections: the
    /// generation that proved the document left while its document
    /// stayed published — the holder turnover a verdict recheck must
    /// not inherit. `accepts` counts the contacts it answered.
    fn proving_service_then_exit(
        peer_key: &str,
        requests: usize,
    ) -> (u16, Arc<AtomicUsize>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let handle = thread::spawn({
            let peer_key = peer_key.to_owned();
            let accepts = Arc::clone(&accepts);
            move || {
                for _ in 0..requests {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    accepts.fetch_add(1, Ordering::SeqCst);
                    let Some(head) = read_request_head(&mut stream) else {
                        continue;
                    };
                    let challenge = head
                        .split("x-flr-peer-challenge: ")
                        .nth(1)
                        .and_then(|rest| rest.split("\r\n").next())
                        .unwrap_or_default()
                        .to_owned();
                    let proof = transport::peer_proof(&peer_key, &challenge);
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{proof}",
                        proof.len()
                    );
                }
                // The generation exits with the thread: the listener and
                // every held socket die with it while discovery stays.
            }
        });
        (port, accepts, handle)
    }

    /// A proving endpoint that holds the state-root lease itself and
    /// releases it as its last proof leaves: the holder that answered
    /// the final challenge and then exited — its lease is demonstrably
    /// free by the time the reply reaches the probe. `accepts` counts
    /// the proofs it answered.
    fn proving_holder_then_exit(
        root: &Path,
        peer_key: &str,
        requests: usize,
    ) -> (u16, Arc<AtomicUsize>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let handle = thread::spawn({
            let root = root.to_path_buf();
            let peer_key = peer_key.to_owned();
            let accepts = Arc::clone(&accepts);
            move || {
                let mut lease = Some(hold_lease(&root));
                for index in 0..requests {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    accepts.fetch_add(1, Ordering::SeqCst);
                    let Some(head) = read_request_head(&mut stream) else {
                        continue;
                    };
                    let challenge = head
                        .split("x-flr-peer-challenge: ")
                        .nth(1)
                        .and_then(|rest| rest.split("\r\n").next())
                        .unwrap_or_default()
                        .to_owned();
                    let proof = transport::peer_proof(&peer_key, &challenge);
                    if index + 1 == requests {
                        // The holder's exit: the OS releases the lease
                        // with the file description, while the proof
                        // already answered still reaches the probe.
                        drop(lease.take());
                    }
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{proof}",
                        proof.len()
                    );
                }
            }
        });
        (port, accepts, handle)
    }

    /// A proving endpoint whose lease changes hands mid-verdict: it
    /// holds the state-root lease, answers `requests` proofs, and as the
    /// last answer leaves it releases the lease to a fresh open-file
    /// description — a successor that claimed the slot without ever
    /// publishing — while its listener dies with the generation. The
    /// slot stays held the whole time; only the holder changed.
    /// `accepts` counts the proofs answered; `halt` releases the parked
    /// thread, which keeps the successor's hold until then.
    fn proving_handoff_then_exit(
        root: &Path,
        peer_key: &str,
        requests: usize,
    ) -> (
        u16,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let halt = Arc::new(AtomicBool::new(false));
        let handle = thread::spawn({
            let root = root.to_path_buf();
            let peer_key = peer_key.to_owned();
            let accepts = Arc::clone(&accepts);
            let halt = Arc::clone(&halt);
            move || {
                let mut listener = Some(listener);
                let mut lease = Some(hold_lease(&root));
                for index in 0..requests {
                    let Ok((mut stream, _)) = listener.as_ref().expect("listener").accept() else {
                        break;
                    };
                    accepts.fetch_add(1, Ordering::SeqCst);
                    let Some(head) = read_request_head(&mut stream) else {
                        continue;
                    };
                    let challenge = head
                        .split("x-flr-peer-challenge: ")
                        .nth(1)
                        .and_then(|rest| rest.split("\r\n").next())
                        .unwrap_or_default()
                        .to_owned();
                    let proof = transport::peer_proof(&peer_key, &challenge);
                    if index + 1 == requests {
                        // The handoff completes before the last answer
                        // leaves: the port closes with the generation
                        // while the slot stays held by the successor's
                        // fresh lock — no republication anywhere.
                        drop(listener.take());
                        drop(lease.take());
                        lease = Some(hold_lease(&root));
                    }
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{proof}",
                        proof.len()
                    );
                }
                while !halt.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });
        (port, accepts, halt, handle)
    }

    /// The lease the fixture holds on the state root's `service.lock`,
    /// exactly as a live serve process would hold it. Held bare — the
    /// shape a generation that predates holder records leaves behind.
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

    /// `hold_lease` plus the holder record a serving generation declares
    /// under the marker: the lease names `generation` at `endpoint`, so
    /// probes can bind the holder to the document it answers for.
    fn hold_lease_as(root: &Path, generation: &str, endpoint: &str) -> fs::File {
        let lease = hold_lease(root);
        declare_lease_holder(&lease, generation, endpoint).expect("declare the holder");
        lease
    }

    /// `hold_lease` plus the claiming record a fresh claimant writes the
    /// moment it wins the slot: the lease is owned, but the holder has
    /// not yet declared the generation it will publish.
    fn hold_lease_claiming(root: &Path) -> fs::File {
        let lease = hold_lease(root);
        declare_lease_holder(&lease, "-", "").expect("declare the claim");
        lease
    }

    /// The endpoint a fixture document on `port` publishes.
    fn fixture_endpoint(port: u16) -> String {
        format!("http://127.0.0.1:{port}/mcp")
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

    /// A stop blocked on its bound connection still resolves the moment
    /// the generation is definitively lost: the reply wait watches the
    /// lease, so a peer holding the proven socket open forever cannot park
    /// `stop` past the holder's exit — while a live draining generation
    /// keeps its unbounded answer window.
    #[test]
    fn a_blocked_stop_unblocks_when_the_generation_is_lost() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-blocked");
        let peer_key = "c".repeat(64);
        // Proves on a kept-open connection, sees the stop request on that
        // same socket, then holds it without answering — a drain that
        // never finishes.
        let (port, stops, halt, server) =
            proving_service_with(&peer_key, |_| ("202 Accepted".to_owned(), true));
        publish(&root, &fixture_document(port));
        let lease = hold_lease(&root);

        let outcome = thread::spawn(stop);
        for _ in 0..400 {
            if stops.load(Ordering::SeqCst) > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(
            stops.load(Ordering::SeqCst),
            1,
            "the stop request reached the proven connection and is now blocked"
        );
        assert!(
            !outcome.is_finished(),
            "a live generation's silent drain must not be cut short"
        );

        // The generation is definitively lost: the lease release must end
        // the blocked wait even though the peer keeps the socket open.
        drop(lease);
        for _ in 0..400 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            outcome.is_finished(),
            "definitive generation loss must unblock the stop exchange"
        );
        let value = outcome
            .join()
            .expect("stop thread")
            .expect("stop resolves once the generation is lost");
        assert_eq!(value["state"], "stopped");

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A stale document under a live lease is never pinned: a crashed
    /// generation's discovery can outlive it while its successor is still
    /// starting, and pinning the stale document would complete the stop
    /// the moment the successor publishes — leaving the live service
    /// running. Stop waits for the document the holder proves, then stops
    /// that generation.
    #[test]
    fn a_stale_document_is_never_pinned_to_a_starting_holder() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-stale-pin");
        // A crashed generation's document: its endpoint answers nothing —
        // the listener died with the process.
        let dead_port = {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().expect("address").port();
            drop(listener);
            port
        };
        publish(&root, &fixture_document(dead_port));
        // The successor already holds the state-root lease but has not
        // published yet — the startup window the stale document survives.
        let lease = hold_lease_claiming(&root);

        let outcome = thread::spawn(stop);
        thread::sleep(Duration::from_millis(300));
        assert!(
            !outcome.is_finished(),
            "the stale document must never pin the stop"
        );

        // The holder publishes its own generation; stop must pin and stop
        // it — not complete on the generation change alone.
        let peer_key = "c".repeat(64);
        let (port_b, stops_b, halt_b, server_b) = proving_service(&peer_key, "202 Accepted");
        let mut live = fixture_document(port_b);
        live.generation = "b".repeat(32);
        publish(&root, &live);

        // The holder answers its own stop, then exits like a real service:
        // the lease release is what lets the drain wait finish.
        for _ in 0..400 {
            if stops_b.load(Ordering::SeqCst) > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(
            stops_b.load(Ordering::SeqCst),
            1,
            "stop pins the generation the live holder proves"
        );
        drop(lease);
        for _ in 0..400 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            outcome.is_finished(),
            "stop completes once the proven holder exits"
        );
        let value = outcome
            .join()
            .expect("stop thread")
            .expect("stop resolves on the live generation");
        assert_eq!(value["state"], "stopped");
        assert_eq!(
            stops_b.load(Ordering::SeqCst),
            1,
            "the live holder was stopped, not skipped by the stale document"
        );

        halt_b.store(true, Ordering::SeqCst);
        server_b.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The acknowledged generation unpublishes discovery before it
    /// releases the state-root lease, so an empty root is not yet a clean
    /// handoff: a replacement spawned in that window would lose the lease
    /// to the still-draining holder. Stop holds until the pinned holder's
    /// lease ends, not merely until its discovery leaves.
    #[test]
    fn a_stopped_generation_is_done_only_when_its_lease_ends() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-lease-end");
        let peer_key = "c".repeat(64);
        let (port, stops, halt, server) = proving_service(&peer_key, "202 Accepted");
        publish(&root, &fixture_document(port));
        let lease = hold_lease(&root);

        let outcome = thread::spawn(stop);
        for _ in 0..400 {
            if stops.load(Ordering::SeqCst) > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(
            stops.load(Ordering::SeqCst),
            1,
            "the proven peer acknowledged the stop"
        );

        // The serving generation's real exit order: discovery leaves
        // first, the lease follows once the process finishes draining.
        fs::remove_file(root.join("discovery.json")).expect("unpublish");
        thread::sleep(Duration::from_millis(300));
        assert!(
            !outcome.is_finished(),
            "discovery gone is not enough — the pinned lease still holds"
        );

        drop(lease);
        for _ in 0..400 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            outcome.is_finished(),
            "stop completes once the pinned holder's lease ends"
        );
        let value = outcome
            .join()
            .expect("stop thread")
            .expect("stop resolves on the lease release");
        assert_eq!(value["state"], "stopped");

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A document on the previous contract under a held lease is a
    /// definitive verdict, not a wait: the holder never republishes a
    /// document this binary can admit, so stop must surface the upgrade
    /// direction instead of waiting for the old generation to exit or
    /// republish — the hang the upgrade path hit. The verdict is tied to
    /// the holder two ways: the lease record binds the holder to the
    /// document's generation and endpoint, and the fixture then stands
    /// in for the live previous-contract listener by answering that
    /// generation's admission signature and discriminating the
    /// document's caller credential from a stranger's.
    #[test]
    fn a_pre_upgrade_document_fails_stop_with_direction() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-foreign");
        let (port, _accepts, _bearers, halt, server) = legacy_boundary(
            Duration::ZERO,
            CredentialGate::Exact(legacy_bearer()),
            "204 No Content",
        );
        publish_legacy(&root, port);
        let lease = hold_lease_as(&root, &"a".repeat(32), &fixture_endpoint(port));

        let outcome = thread::spawn(stop);
        for _ in 0..400 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            outcome.is_finished(),
            "a foreign document under a held lease must not hang the stop"
        );
        let error = outcome
            .join()
            .expect("stop thread")
            .expect_err("the previous contract fails with direction");
        assert!(
            error.to_string().starts_with("flr_service_peer_upgrade"),
            "the verdict must direct the operator to the installed binary"
        );

        drop(lease);
        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A stale previous-contract document under a live compatible holder
    /// is the pre-publication handoff, not an upgrade verdict: a crashed
    /// legacy generation can leave its discovery behind while the
    /// replacement that already owns the lease has not published yet.
    /// Stop must wait out that window and pin the document the holder
    /// proves — the verdict belongs only to a document the live holder
    /// itself answers for.
    #[test]
    fn a_stale_foreign_document_yields_to_the_starting_holder() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-foreign-handoff");
        // The crashed generation's document: its endpoint answers
        // nothing — the listener died with the process.
        let dead_port = {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().expect("address").port();
            drop(listener);
            port
        };
        publish_legacy(&root, dead_port);
        // The compatible replacement already holds the state-root lease
        // but has not published yet — the handoff window that must not
        // be read as a foreign holder.
        let lease = hold_lease_claiming(&root);

        let outcome = thread::spawn(stop);
        thread::sleep(Duration::from_millis(300));
        assert!(
            !outcome.is_finished(),
            "a stale foreign document under a starting holder must not be an upgrade verdict"
        );

        // The holder publishes its own generation; stop must pin and
        // stop it rather than verdict on the leftover document.
        let peer_key = "c".repeat(64);
        let (port_b, stops_b, halt_b, server_b) = proving_service(&peer_key, "202 Accepted");
        let mut live = fixture_document(port_b);
        live.generation = "b".repeat(32);
        publish(&root, &live);

        for _ in 0..400 {
            if stops_b.load(Ordering::SeqCst) > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(
            stops_b.load(Ordering::SeqCst),
            1,
            "stop pins and stops the live holder once it publishes"
        );
        drop(lease);
        for _ in 0..400 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            outcome.is_finished(),
            "stop completes once the proven holder exits"
        );
        let value = outcome
            .join()
            .expect("stop thread")
            .expect("stop resolves on the live generation");
        assert_eq!(value["state"], "stopped");

        halt_b.store(true, Ordering::SeqCst);
        server_b.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The verdict's tie to the holder: an inadmissible document is live
    /// only while its own endpoint owns it. A dead endpoint — or one
    /// answering this contract's peer proof for another generation —
    /// marks the document a stale leftover the current holder will
    /// replace; a squatter's inconclusive or absent reply is
    /// indeterminate, never evidence; only the rejected generation's own
    /// admission signature earns the verdict.
    #[test]
    fn a_foreign_document_is_live_only_through_its_own_endpoint() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-tie");
        // The lease holder is the document's own serving generation: its
        // record is re-declared as the document's endpoint moves so the
        // binding stays Bound across every subcase.
        let lease = hold_lease(&root);
        let generation = "a".repeat(32);
        let bind = |lease: &fs::File, port: u16| {
            declare_lease_holder(lease, &generation, &fixture_endpoint(port)).expect("bind");
        };
        let dead_port = {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().expect("address").port();
            drop(listener);
            port
        };
        publish_legacy(&root, dead_port);
        bind(&lease, dead_port);
        assert!(
            !foreign_holder_live(),
            "a dead endpoint marks the document a stale leftover"
        );

        // The endpoint answers this contract's peer proof for a key the
        // document does not carry: a compatible holder already serving
        // but not yet republished.
        let (port, _stops, halt, server) = proving_service(&"c".repeat(64), "202 Accepted");
        publish_legacy(&root, port);
        bind(&lease, port);
        assert!(
            !foreign_holder_live(),
            "an endpoint proving this contract is a starting holder, not a foreign one"
        );

        // An unrelated listener reusing the port answers but owns
        // nothing the document names — indeterminate, never a verdict.
        let (refuse_port, halt_refuse, server_refuse) = fixed_reply("404 Not Found");
        publish_legacy(&root, refuse_port);
        bind(&lease, refuse_port);
        assert!(
            !foreign_holder_live(),
            "an inconclusive reply is indeterminate, not a foreign verdict"
        );
        let (squat_port, _accepts, halt_squat, server_squat) = silent_squatter();
        publish_legacy(&root, squat_port);
        bind(&lease, squat_port);
        assert!(
            !foreign_holder_live(),
            "an unanswered probe is indeterminate, not a foreign verdict"
        );

        // The admission pair alone — the bearer gate's 401 behind the
        // exact-Host gate's 400 — is a compatibility signal, never
        // ownership: a mimic that admits every Bearer without knowing
        // the document's credential is indeterminate.
        let (mimic_port, _accepts_mimic, _bearers_mimic, halt_mimic, server_mimic) =
            legacy_boundary(Duration::ZERO, CredentialGate::AnyBearer, "204 No Content");
        publish_legacy(&root, mimic_port);
        bind(&lease, mimic_port);
        assert!(
            !foreign_holder_live(),
            "the status pair without credential discrimination is indeterminate"
        );

        // A gate that admits a credential by shape alone — the
        // contract's token form, never its identity — cannot fake the
        // refusal of the same-format control the document never
        // published.
        let (format_port, _accepts_format, bearers_format, halt_format, server_format) =
            legacy_boundary(Duration::ZERO, CredentialGate::Format, "204 No Content");
        publish_legacy(&root, format_port);
        bind(&lease, format_port);
        assert!(
            !foreign_holder_live(),
            "a gate that knows the credential's shape but not its secret is indeterminate"
        );
        assert!(
            bearers_format.load(Ordering::SeqCst) >= 2,
            "the bound probe crossed the bearer and its same-format control"
        );

        // So is a compatible boundary that admits a stranger's token
        // but not the document's: it owns a different publication.
        let (stranger_port, _accepts_stranger, _bearers_stranger, halt_stranger, server_stranger) =
            legacy_boundary(
                Duration::ZERO,
                CredentialGate::Exact("e".repeat(64)),
                "204 No Content",
            );
        publish_legacy(&root, stranger_port);
        bind(&lease, stranger_port);
        assert!(
            !foreign_holder_live(),
            "a boundary that does not admit the document's bearer is not its publisher"
        );

        // Admission is the contract's exact health answer: an endpoint
        // whose health route faults under the document's own bearer —
        // a routing or service error, not recognition — is not the
        // publisher however faithfully it speaks the signature.
        let (error_port, _accepts_error, _bearers_error, halt_error, server_error) =
            legacy_boundary(
                Duration::ZERO,
                CredentialGate::Exact(legacy_bearer()),
                "500 Internal Server Error",
            );
        publish_legacy(&root, error_port);
        bind(&lease, error_port);
        assert!(
            !foreign_holder_live(),
            "an errored health answer is not the document bearer's admission"
        );

        // The endpoint discriminating the document's own bearer from a
        // stranger's is the ownership a document without a peer key can
        // demonstrate.
        let (legacy_port, _accepts_legacy, _bearers_legacy, halt_legacy, server_legacy) =
            legacy_boundary(
                Duration::ZERO,
                CredentialGate::Exact(legacy_bearer()),
                "204 No Content",
            );
        publish_legacy(&root, legacy_port);
        bind(&lease, legacy_port);
        assert!(
            foreign_holder_live(),
            "discriminating the document's own bearer ties the endpoint to it"
        );

        drop(lease);
        halt.store(true, Ordering::SeqCst);
        halt_refuse.store(true, Ordering::SeqCst);
        halt_squat.store(true, Ordering::SeqCst);
        halt_mimic.store(true, Ordering::SeqCst);
        halt_format.store(true, Ordering::SeqCst);
        halt_stranger.store(true, Ordering::SeqCst);
        halt_error.store(true, Ordering::SeqCst);
        halt_legacy.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        server_refuse.join().expect("fixture server");
        server_squat.join().expect("fixture server");
        server_mimic.join().expect("fixture server");
        server_format.join().expect("fixture server");
        server_stranger.join().expect("fixture server");
        server_error.join().expect("fixture server");
        server_legacy.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A document this reader rejects can still carry the peer key its
    /// generation published: verifying the challenge against that key
    /// ties the live endpoint to the document directly — the released
    /// generation whose catalog outgrew this reader's bound is a live
    /// foreign holder, not a successor that will republish.
    #[test]
    fn a_rejected_document_proves_its_holder_through_its_peer_key() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-peer-key");
        let peer_key = "c".repeat(64);
        let (port, _stops, halt, server) = proving_service(&peer_key, "202 Accepted");
        publish_oversized_keyed(&root, port);
        let lease = hold_lease(&root);
        assert!(
            foreign_holder_live(),
            "the endpoint proved the document's own peer key — the holder owns it"
        );

        drop(lease);
        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A verdict is owed only to the document it classified: the probe
    /// takes real time, and a successor republishing mid-probe already
    /// answered the question. The file is re-read after the probe, so
    /// the classified document's verdict cannot land on its successor's
    /// publication.
    #[test]
    fn a_verdict_dies_with_the_document_it_classified() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-recheck");
        // A slow pre-proof boundary: the probe holds its answer long
        // enough for the successor's publication to land mid-probe.
        let (port, accepts, _bearers, halt, server) = legacy_boundary(
            Duration::from_millis(350),
            CredentialGate::Exact(legacy_bearer()),
            "204 No Content",
        );
        publish_legacy(&root, port);
        let lease = hold_lease_as(&root, &"a".repeat(32), &fixture_endpoint(port));

        let probe = thread::spawn(foreign_holder_live);
        // The probe's first contact proves it already classified the
        // legacy document — the swap now lands strictly mid-probe.
        for _ in 0..400 {
            if accepts.load(Ordering::SeqCst) > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(accepts.load(Ordering::SeqCst) > 0, "the probe connected");
        publish(&root, &fixture_document(9));
        assert!(
            !probe.join().expect("probe thread"),
            "the verdict dies with the document it classified"
        );

        drop(lease);
        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A document carrying a peer key is owned only through that key:
    /// its publisher is a proof-generation boundary that answers the
    /// challenge, so an endpoint answering the pre-proof admission
    /// signature cannot be the publisher — however faithfully it
    /// discriminates the document's bearer. The compatibility fallback
    /// never mints a verdict for a keyed document.
    #[test]
    fn a_keyed_document_accepts_no_lesser_proof() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-keyed-proof");
        let (port, _accepts, _bearers, halt, server) = legacy_boundary(
            Duration::ZERO,
            CredentialGate::Exact(legacy_bearer()),
            "204 No Content",
        );
        publish_oversized_keyed(&root, port);
        let lease = hold_lease(&root);
        assert!(
            !foreign_holder_live(),
            "a keyed document at a non-proving endpoint is indeterminate, never a verdict"
        );

        drop(lease);
        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// Turnover before republication: the generation the probe proved
    /// exits mid-verdict — document left behind — while a successor
    /// already holds the lease before it could publish. The old proof
    /// and the unchanged file are not a verdict: the recheck re-proves
    /// the endpoint, and the dead port answers for nobody.
    #[test]
    fn a_verdict_dies_with_its_proven_holder() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-turnover");
        let peer_key = "c".repeat(64);
        // Proves the document's key on its first contact, then exits:
        // the proving generation is gone before the recheck's re-probe.
        let (port, accepts, server) = proving_service_then_exit(&peer_key, 1);
        publish_oversized_keyed(&root, port);
        // The successor's lease: held before it publishes anything.
        let lease = hold_lease(&root);
        assert!(
            !foreign_holder_live(),
            "a successor holding the lease does not inherit the exited generation's verdict"
        );
        server.join().expect("the proving generation exits");
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "the first probe proved ownership; the re-probe found the generation gone"
        );

        drop(lease);
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The closing recheck's lease revalidation: a publisher that
    /// answers the final proof and then crashes leaves the unchanged
    /// document beside a lease it no longer holds — the old proof plus
    /// the unchanged file must not mint the upgrade verdict for a
    /// holder that is already gone.
    #[test]
    fn a_verdict_dies_when_the_holder_exits_after_its_final_proof() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-final-proof");
        let peer_key = "c".repeat(64);
        // Answers both probes' challenges as the document's generation,
        // releasing the state-root lease as its final proof leaves —
        // the prove-then-exit sequence a crashed publisher performs.
        let (port, accepts, server) = proving_holder_then_exit(&root, &peer_key, 2);
        publish_oversized_keyed(&root, port);
        assert!(
            !foreign_holder_live(),
            "a proof that outlives its holder is not a verdict"
        );
        server.join().expect("the proving generation exits");
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "both proofs were answered before the holder exited"
        );

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The unauthenticated signature is compatibility, never ownership:
    /// with no live generation on the service lease, a squatter that
    /// answers the full pre-proof admission signature on an exited
    /// generation's port is still a peer nobody owns — the document's
    /// caller credential must never cross to it.
    #[test]
    fn a_credential_never_crosses_to_a_peer_the_lease_does_not_hold() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-unverified");
        // A squatter indistinguishable from the real boundary: the
        // admission signature, the health answer, even the document's
        // own credential discrimination ready to answer.
        let (port, accepts, bearers, halt, server) = legacy_boundary(
            Duration::ZERO,
            CredentialGate::Exact(legacy_bearer()),
            "204 No Content",
        );
        publish_legacy(&root, port);
        // The lock file exists — the generation created it — but
        // nothing holds it: the documented generation is gone.
        fs::write(root.join("service.lock"), b"").expect("lease file");
        assert!(
            !foreign_holder_live(),
            "a boundary nobody owns is indeterminate, never a verdict"
        );
        assert!(
            accepts.load(Ordering::SeqCst) > 0,
            "the probe did contact the endpoint"
        );
        assert_eq!(
            bearers.load(Ordering::SeqCst),
            0,
            "no caller credential crossed to the unverified peer"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// Contention with no record is a peer nothing verifies, and the
    /// verdict is actionable rather than silent: a generation that
    /// predates holder records holds the lease while a boundary on the
    /// document's port answers the full admission signature — no
    /// binding exists, so no credential crosses, and stop surfaces the
    /// unverified-peer direction instead of hanging or upgrading.
    #[test]
    fn an_unrecorded_holder_fails_stop_as_an_unverified_peer() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-unverified-peer");
        // Indistinguishable from the real boundary — signature, health
        // answer, the document's own credential — while the lease the
        // probe would check carries nothing that names it.
        let (port, _accepts, bearers, halt, server) = legacy_boundary(
            Duration::ZERO,
            CredentialGate::Exact(legacy_bearer()),
            "204 No Content",
        );
        publish_legacy(&root, port);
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
            "an unverifiable holder must not hang the stop"
        );
        let error = outcome
            .join()
            .expect("stop thread")
            .expect_err("the unverified peer fails with direction");
        assert!(
            error.to_string().starts_with("flr_service_peer_unverified"),
            "the verdict must direct the operator to the unverified peer"
        );
        assert_eq!(
            bearers.load(Ordering::SeqCst),
            0,
            "a held lease alone never authorizes a credential"
        );

        drop(lease);
        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The record is the binding, and only the binding: a successor
    /// holding the lease — still claiming, or already serving its own
    /// generation — sits on a contended slot just as the departed
    /// publisher's squatter-port scenario did, but the record says who
    /// the holder is, and it is not the document's generation. No
    /// credential crosses and the probe stays pending, never a verdict.
    #[test]
    fn a_successors_record_authorizes_no_credential() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-successor");
        // A squatter indistinguishable from the real boundary, ready to
        // answer everything — while a successor owns the slot.
        let (port, _accepts, bearers, halt, server) = legacy_boundary(
            Duration::ZERO,
            CredentialGate::Exact(legacy_bearer()),
            "204 No Content",
        );
        publish_legacy(&root, port);
        let lease = hold_lease_claiming(&root);
        assert!(
            !foreign_holder_live(),
            "a claiming successor's window is indeterminate, never a verdict"
        );
        declare_lease_holder(&lease, &"f".repeat(32), &fixture_endpoint(port))
            .expect("the successor serves its own generation");
        assert!(
            !foreign_holder_live(),
            "a record naming another generation is not this document's holder"
        );
        assert_eq!(
            bearers.load(Ordering::SeqCst),
            0,
            "lease contention without the binding never authorizes a credential"
        );

        drop(lease);
        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// Turnover under the final proof, without republication: the
    /// proved publisher's hold ends and a successor's begins before the
    /// last answer leaves, so every lease check the verdict performs is
    /// satisfied by *someone* — while nobody who proved the document
    /// still holds the slot. The final revalidation asks for the same
    /// generation, not any holder: the dead port the departed publisher
    /// left behind fails the re-prove, and the successor's bare hold
    /// never mints the verdict.
    #[test]
    fn a_verdict_dies_when_the_lease_changes_hands_unrepublished() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-handoff");
        let peer_key = "c".repeat(64);
        // Answers both proofs as the document's generation; the slot
        // changes hands under the second answer with no republication.
        let (port, accepts, halt, server) = proving_handoff_then_exit(&root, &peer_key, 2);
        publish_oversized_keyed(&root, port);
        assert!(
            !foreign_holder_live(),
            "a successor's hold never inherits the departed publisher's verdict"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "both proofs were answered before the slot changed hands"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The probe reads the holder record only through the marker, so a
    /// transition or cleanup in flight is waited out, never raced: while
    /// a cleaner holds the marker the probe cannot even ask who holds
    /// the lease — and once the marker releases, a held lease carrying
    /// no record is still an unverified peer, not a credential's
    /// destination.
    #[test]
    fn a_probe_waits_out_a_transition_before_judging_the_holder() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-marker-wait");
        let (port, accepts, bearers, halt, server) = legacy_boundary(
            Duration::ZERO,
            CredentialGate::Exact(legacy_bearer()),
            "204 No Content",
        );
        publish_legacy(&root, port);
        let housekeeping = housekeeping_lease(&root).expect("the marker is free");
        let lease = hold_lease(&root);

        let probe = thread::spawn(foreign_document_verdict);
        thread::sleep(Duration::from_millis(300));
        assert!(
            !probe.is_finished(),
            "the probe waits out the cleaner's marker hold"
        );
        assert_eq!(
            bearers.load(Ordering::SeqCst),
            0,
            "nothing crossed while the record could not be read"
        );
        drop(housekeeping);
        assert!(
            matches!(
                probe.join().expect("probe thread"),
                ForeignVerdict::Unverified
            ),
            "a held lease with no record resolves to the unverified peer"
        );
        assert_eq!(
            bearers.load(Ordering::SeqCst),
            0,
            "the unverified peer never saw a credential"
        );
        assert!(
            accepts.load(Ordering::SeqCst) > 0,
            "the endpoint answered the credential-free probe"
        );

        drop(lease);
        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A serve child spawned inside a housekeeping lock hold must not
    /// die on the cleaner: claiming the lease absorbs the brief hold and
    /// acquires the moment it ends — while a lease held past the
    /// absorption bound is still a running service's.
    #[test]
    fn a_transient_lease_hold_does_not_fail_the_claim() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("claim-contend");
        let lease = hold_lease(&root);
        let claim = thread::spawn({
            let root = root.clone();
            move || claim_service_lease(&root).map(|_| ())
        });
        thread::sleep(Duration::from_millis(150));
        assert!(
            !claim.is_finished(),
            "the claim waits out the housekeeping hold instead of dying"
        );
        drop(lease);
        claim
            .join()
            .expect("claim thread")
            .expect("the released lease is claimed");

        let lease = hold_lease(&root);
        let error = claim_service_lease(&root).expect_err("a held lease refuses");
        assert_eq!(
            error.to_string(),
            "mcp_service_already_running",
            "a lease held past the bound is still the running service's"
        );
        drop(lease);

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// Housekeeping declares its hold through the marker lease: a serve
    /// child spawned inside a cleanup that outlasts the absorption bound
    /// does not die on it — the claim waits out the declared hold and
    /// takes the slot the moment the cleaner releases it.
    #[test]
    fn a_slow_cleanup_does_not_fail_the_claim() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("claim-slow-cleanup");
        let housekeeping = housekeeping_lease(&root).expect("the marker is free");
        let lease = hold_lease(&root);
        let claim = thread::spawn({
            let root = root.clone();
            move || claim_service_lease(&root).map(|_| ())
        });
        // Well past the unmarked absorption bound the hold still reads
        // as housekeeping, so the child waits rather than failing — the
        // marker itself is what the claim is parked on.
        thread::sleep(Duration::from_millis(2500));
        assert!(
            !claim.is_finished(),
            "a declared cleanup's hold never trips the absorption bound"
        );
        drop(lease);
        drop(housekeeping);
        claim
            .join()
            .expect("claim thread")
            .expect("the claim acquires once the cleaner releases the slot");

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// Stale-foreign cleanup holds the lease across classification and
    /// removal: a replacement that already owns the state root must not
    /// lose its publication — or its pre-publication window — to a
    /// cleaner that released the lock before unlinking.
    #[test]
    fn a_held_lease_protects_discovery_from_stale_cleanup() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stale-clean-lease");
        let discovery = root.join("discovery.json");
        publish_legacy(&root, 9);

        // The replacement holds the lease but has not published yet:
        // cleanup must not touch the leftover document — or the live
        // holder's own record.
        let lease = hold_lease_as(&root, &"a".repeat(32), &fixture_endpoint(9));
        clean_stale_foreign_discovery();
        assert!(
            discovery.exists(),
            "cleanup must not unlink anything while a holder owns the lease"
        );
        assert_eq!(
            fs::read_to_string(root.join("service.lock")).expect("holder record"),
            "flr.holder.v1\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nhttp://127.0.0.1:9/mcp\n",
            "the live holder's record is not the cleaner's to erase"
        );
        drop(lease);

        // Lease free, the same inadmissible document is ordinary stale
        // discovery and is reclaimed — the dead holder's record with it.
        clean_stale_foreign_discovery();
        assert!(
            !discovery.exists(),
            "a holderless foreign document is reclaimed"
        );
        assert_eq!(
            fs::read_to_string(root.join("service.lock")).expect("lease file"),
            "",
            "the dead holder's record is reclaimed with its document"
        );

        // An admissible document is never this cleaner's to remove: the
        // classification is re-read under the held lease, so a
        // publication that lands before the delete survives.
        publish(&root, &fixture_document(9));
        clean_stale_foreign_discovery();
        assert!(discovery.exists(), "an admissible publication is untouched");

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The same document with no holder is ordinary stale discovery: stop
    /// reclaims it through lease liveness exactly like a readable
    /// document, so the next lifecycle command is not trapped by a
    /// generation that is already gone.
    #[test]
    fn a_stale_pre_upgrade_document_is_reclaimed() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-foreign-stale");
        publish_legacy(&root, 9);
        // The lock file exists — the generation created it — but nothing
        // holds it.
        fs::write(root.join("service.lock"), b"").expect("lease file");

        let value = stop().expect("stop resolves on the free lease");
        assert_eq!(value["state"], "stopped");
        assert!(
            !root.join("discovery.json").exists(),
            "the stale foreign document was reclaimed"
        );

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }
}
