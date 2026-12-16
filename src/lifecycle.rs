//! Local lifecycle control for this executable, independent of the host.
//!
//! `service start` spawns the same `flr serve` entry an operator may run in
//! the foreground; the OS lease under the state root proves which generation
//! is live, and `stop` delivers the control-token stop then drains without an
//! arbitrary deadline.

use crate::config;
use crate::private_state;
use crate::transport::{self, EmbeddedServiceSpec, HttpService};
use crate::{CallerContext, McpApplication};
use anyhow::{Result, anyhow};
use fs2::FileExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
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

fn approved_payload(key: &str) -> Result<Option<String>> {
    match env::var(key) {
        Err(env::VarError::NotPresent) => Ok(None),
        Ok(value) if !value.is_empty() => Ok(Some(value)),
        _ => Err(anyhow!("mcp_payload_not_approved")),
    }
}

fn check_approved_payload(key: &str) -> Result<()> {
    let Some(approved) = approved_payload(key)? else {
        return Ok(());
    };
    let executable = env::current_exe().map_err(|_| anyhow!("mcp_binary_unavailable"))?;
    let measured = digest_file(&executable)?;
    consent_holds(&measured, Some(&approved))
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

/// The verdict when the state root's own evidence cannot be read: a
/// lease, marker or record error that is not contention — a permanent
/// condition, so the command answers with it instead of waiting on a
/// verdict that can never land.
fn evidence_unavailable_error() -> anyhow::Error {
    anyhow!(
        "flr_service_evidence_unavailable: the state root's lease evidence \
         cannot be read; repair the state root's lock files, then retry"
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
    let Ok(Some(text)) =
        private_state::read_existing_private_text_bounded(&path, transport::MAX_DISCOVERY_BYTES)
    else {
        return false;
    };
    match serde_json::from_str::<transport::DiscoveryDocument>(&text) {
        Ok(document) => !transport::valid_discovery_document(&document),
        Err(_) => true,
    }
}

/// The state-root record a lease holder publishes for the service
/// lease it holds: `flr.holder.v1` names the record contract, then the
/// holder's generation and endpoint — or `-` while a fresh claim is
/// still starting and has neither. The record lives in its own file —
/// never inside the service lease, whose locked byte range a second
/// handle cannot read on Windows — and it is valid only while a live
/// owner holds the record lease: a claimant takes `holder.lock` for
/// its whole holding period and writes under the housekeeping marker,
/// so a probe that finds the record lease free knows the record is a
/// dead holder's leftover — never the current lock owner's record —
/// and a probe that finds it held reads a record the marker proves is
/// the live holder's.
const LEASE_RECORD_VERSION: &str = "flr.holder.v1";

/// The state-root file carrying the holder record.
const HOLDER_RECORD_FILE: &str = "service.holder";

/// The state-root lease file a record-protocol holder keeps for its
/// whole holding period: the record is owned only while this lock is
/// contended to outsiders.
const HOLDER_LOCK_FILE: &str = "holder.lock";

/// What the lease file's holder record says.
enum HolderRecord {
    /// Readable bytes that are no record — an incompatible version, a
    /// truncated write, or fields outside the writer's own shape. A
    /// generation that predates records never takes
    /// the record lease, so under a held record lease a live writer owns
    /// these bytes and will never repair them: a permanent condition,
    /// never a starting claim.
    Malformed,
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
    // The record is exactly what the writer emits — the version, the
    // generation and the endpoint, each its own newline-terminated line
    // and nothing more. Bytes that merely resemble the shape — a write
    // truncated at any point, or anything appended past it — are no
    // record at all: under a held record lease a live writer owns them
    // and will never repair them.
    let Some(body) = text
        .strip_prefix(LEASE_RECORD_VERSION)
        .and_then(|rest| rest.strip_prefix('\n'))
        .and_then(|rest| rest.strip_suffix('\n'))
    else {
        return HolderRecord::Malformed;
    };
    let mut fields = body.split('\n');
    let generation = fields.next().unwrap_or_default();
    let Some(endpoint) = fields.next() else {
        return HolderRecord::Malformed;
    };
    if fields.next().is_some() {
        return HolderRecord::Malformed;
    }
    if generation == "-" {
        return if endpoint.is_empty() {
            HolderRecord::Claiming
        } else {
            HolderRecord::Malformed
        };
    }
    // A serving record declares exactly what its writer publishes — the
    // minted generation shape and the canonical loopback endpoint.
    // Fields outside that contract are bytes no writer emitted: under a
    // held record lease they are malformed, never another holder's
    // declaration a wait could outlive.
    if !transport::valid_generation(generation) || !transport::valid_serving_endpoint(endpoint) {
        return HolderRecord::Malformed;
    }
    HolderRecord::Serving {
        generation: generation.to_owned(),
        endpoint: endpoint.to_owned(),
    }
}

/// Rewrite the holder record. The caller must hold the service lease
/// and the record lease and take the housekeeping marker around the
/// call, so no probe can read a record mid-transition.
fn write_holder_record(root: &Path, generation: &str, endpoint: &str) -> Result<()> {
    private_state::atomic_write_private_text_bounded(
        &root.join(HOLDER_RECORD_FILE),
        &format!("{LEASE_RECORD_VERSION}\n{generation}\n{endpoint}\n"),
        4 * 1024,
    )
}

/// Take the housekeeping marker, blocking until it is free. Cleaners
/// hold it across their work; claimants and probes hold it only for a
/// transition or a read — the marker serializes every holder-record
/// write against every read. A marker that cannot be opened or locked
/// is not contention: it surfaces as an error, never a silent wait —
/// and no holder record is trusted or written without it.
fn maintenance_marker(root: &Path) -> Result<fs::File> {
    let marker = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join("housekeeping.lock"))?;
    marker.lock_exclusive()?;
    Ok(marker)
}

/// Take the record ownership lease, blocking until it is free. A
/// record-protocol holder keeps it for its whole holding period, so
/// contention on it is what makes a holder record readable as the live
/// holder's — the previous holder's lock is released by the OS with its
/// exit, and only a service-lease owner ever holds it, so the wait can
/// never deadlock behind a stranger.
fn holder_lease(root: &Path) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let holder = options.open(root.join(HOLDER_LOCK_FILE))?;
    holder.lock_exclusive()?;
    Ok(holder)
}

/// Declare the serving generation and endpoint this lease belongs to,
/// under the marker, so a successor's claim stops being anonymous: a
/// probe can then tell a record naming another generation — the live
/// claimant's own declaration — from the document's stale publisher.
fn declare_lease_holder(root: &Path, generation: &str, endpoint: &str) -> Result<()> {
    let _marker = maintenance_marker(root)?;
    write_holder_record(root, generation, endpoint)
}

/// What the service lease says about the rejected document's publisher —
/// the evidence no probed listener can forge. Contention alone says
/// someone holds the slot; the record says who the claimant is: every
/// claimant writes its generation and endpoint under the marker, every
/// probe reads the record under the same marker, so the two can never
/// interleave. But a held record lease proves only that a writer is
/// alive — never that the writer owns the slot: a departed hold
/// lingers past the handoff, and an anonymous lock cannot tell it from
/// the live writer. So a record can only disqualify — naming another
/// generation is a successor's window — never bind the slot to the
/// document. A leftover record no live owner keeps — a crashed
/// holder's residue, or one a pre-record claimant inherited — is
/// reclaimed under the marker, never read. A held lease with no valid
/// record is a generation that predates records — present but
/// unverifiable, never evidence a credential may cross on. A record a
/// live writer owns but no reader can admit is not a generation that
/// predates records at all: it is a permanent state-root failure and
/// reports inconclusive, never the successor's window `Other` lends a
/// wait.
/// What a service-lease try-lock outcome proves: a granted lock means
/// the slot is free and `None` means the refusal is verified
/// contention — the lease is held. Any other lock error determines
/// nothing: it is inconclusive, never a held — or an unrecorded —
/// holder.
fn service_slot_evidence(attempt: std::io::Result<()>) -> Option<transport::HolderEvidence> {
    use transport::HolderEvidence;
    match attempt {
        Ok(()) => Some(HolderEvidence::Free),
        Err(error) if lock_contended(&error) => None,
        Err(_) => Some(HolderEvidence::Inconclusive),
    }
}

fn service_lease_evidence(generation: Option<&str>, endpoint: &str) -> transport::HolderEvidence {
    use transport::HolderEvidence;
    let Ok(root) = private_state::state_root_read_only() else {
        // A root that cannot resolve at all is the same permanent
        // evidence failure as an unopenable lock — never a free slot.
        return HolderEvidence::Inconclusive;
    };
    let lease = match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("service.lock"))
    {
        Ok(lease) => lease,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return HolderEvidence::Free;
        }
        Err(_) => return HolderEvidence::Inconclusive,
    };
    if let Some(evidence) = service_slot_evidence(lease.try_lock_exclusive()) {
        return evidence;
    }
    // Wait out any transition or cleanup in flight, then re-verify the
    // contention that brought us here: the record is only meaningful
    // while the lease it describes is still held. A marker that cannot
    // be taken is not contention — without it no record is trusted.
    let Ok(_marker) = maintenance_marker(&root) else {
        return HolderEvidence::Inconclusive;
    };
    if let Some(evidence) = service_slot_evidence(lease.try_lock_exclusive()) {
        return evidence;
    }
    let Ok(holder) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(HOLDER_LOCK_FILE))
    else {
        return HolderEvidence::Inconclusive;
    };
    match holder.try_lock_exclusive() {
        // No live owner holds the record lease, so whatever the record
        // file still says is a dead holder's leftover — reclaim it
        // under the marker and report the holder unrecorded.
        Ok(()) => {
            let _ = fs::remove_file(root.join(HOLDER_RECORD_FILE));
            HolderEvidence::Unknown
        }
        Err(error) if lock_contended(&error) => {
            // A held record lease proves its writer alive — never that
            // the writer still owns the slot: a departed hold lingers
            // while the OS finishes releasing it, and a successor that
            // already took the slot cannot be told apart from the live
            // writer by an anonymous lock. So a record can only ever
            // disqualify — one naming another generation is the live
            // claimant's own declaration, a successor's window — while
            // one naming this document's generation is an unverifiable
            // claim and reports the holder unrecorded, never bound.
            let text = match private_state::read_existing_private_text_bounded(
                &root.join(HOLDER_RECORD_FILE),
                4 * 1024,
            ) {
                Ok(Some(text)) => text,
                // The writer publishes its claiming record before
                // releasing the same marker this probe holds, so a held
                // record lease never legitimately pairs with a missing
                // record: a permanent state-root failure, never a
                // publication window.
                Ok(None) => return HolderEvidence::Inconclusive,
                Err(_) => return HolderEvidence::Inconclusive,
            };
            match lease_holder_record(&text) {
                HolderRecord::Serving {
                    generation: holder,
                    endpoint: held,
                } if Some(holder.as_str()) == generation && held == endpoint => {
                    HolderEvidence::Unknown
                }
                // A live writer owns the record lease, so bytes that are
                // no record are a permanent state-root failure the
                // holder will never repair — inconclusive evidence, not
                // a successor's window a wait can outlive.
                HolderRecord::Malformed => HolderEvidence::Inconclusive,
                _ => HolderEvidence::Other,
            }
        }
        Err(_) => HolderEvidence::Inconclusive,
    }
}

/// Whether a live writer's record currently declares this generation at
/// this endpoint — the pinned peer's own declaration, read under the
/// housekeeping marker exactly as the evidence probe reads it. The
/// coarse evidence flattens this answer into `Unknown`, which conflates
/// a live record naming the document — held while its writer holds the
/// record lease — with no live writer at all; a recordless successor's
/// anonymous hold reads exactly the same. Retained while it stands, the
/// declaration's later loss resolves a wait that anonymous hold would
/// otherwise trap: a record lease that frees, or a writer naming
/// someone else, ends the pinned peer's claim on the record whatever
/// now holds the slot. `None` when the state root's own evidence cannot
/// be read — a record lease held over a missing or malformed record,
/// a marker or lock error — never a resolution.
fn declared_holder(generation: &str, endpoint: &str) -> Option<bool> {
    let root = private_state::state_root_read_only().ok()?;
    let _marker = maintenance_marker(&root).ok()?;
    let holder = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(HOLDER_LOCK_FILE))
        .ok()?;
    match holder.try_lock_exclusive() {
        // No live writer owns the record lease: whatever the file still
        // says is residue — the pinned peer's declaration is gone.
        Ok(()) => Some(false),
        Err(error) if lock_contended(&error) => {
            let text = private_state::read_existing_private_text_bounded(
                &root.join(HOLDER_RECORD_FILE),
                4 * 1024,
            )
            .ok()??;
            match lease_holder_record(&text) {
                HolderRecord::Serving {
                    generation: holder,
                    endpoint: held,
                } => Some(holder == generation && held == endpoint),
                // A still-starting claim is a successor's own
                // declaration — not the pinned peer's, whatever
                // document still stands.
                HolderRecord::Claiming => Some(false),
                // Bytes no reader admits under a live writer are the
                // same permanent state-root failure the evidence probe
                // reports — inconclusive, never a resolution.
                HolderRecord::Malformed => None,
            }
        }
        Err(_) => None,
    }
}

/// What the verdict's closing observation answers: the lease evidence
/// and the holder record read under a single housekeeping-marker hold.
enum ClosingObservation {
    /// The slot still contends and the record read in the same
    /// observation is the live holder's declaration the proof ran on —
    /// or was, and still is, absent.
    Consistent,
    /// The proof's record changed mid-proof — erased, rewritten, or
    /// reduced to residue the observation itself reclaimed — or the
    /// slot's evidence no longer holds at all. A departed publisher's
    /// buffered answer lands no verdict.
    Changed,
    /// A lock or marker error that is not contention left the state
    /// root's own evidence unread.
    Inconclusive,
}

/// The verdict's closing observation: under one housekeeping-marker
/// hold it re-verifies the slot's contention, probes the record lease
/// and reads the holder record, then compares that record against
/// `proven_record` — the bytes the proof ran on. Splitting the read
/// from the lease probe is what let a departed publisher through: the
/// record could still compare equal while the probe that followed
/// reclaimed it as stale and reported the slot unrecorded. When the
/// observation itself must reclaim the record — the record lease
/// already free — and those are the bytes the proof used, the
/// publisher is gone and the verdict dies, never minted on a buffered
/// answer.
fn closing_lease_observation(
    generation: Option<&str>,
    endpoint: &str,
    proven_record: Option<&str>,
) -> ClosingObservation {
    use ClosingObservation::{Changed, Consistent, Inconclusive};
    let Ok(root) = private_state::state_root_read_only() else {
        // Nothing changed — the evidence simply cannot be read, which
        // is a permanent condition, not a transition.
        return Inconclusive;
    };
    let lease = match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("service.lock"))
    {
        Ok(lease) => lease,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Changed,
        Err(_) => return Inconclusive,
    };
    if let Some(evidence) = service_slot_evidence(lease.try_lock_exclusive()) {
        return match evidence {
            transport::HolderEvidence::Inconclusive => Inconclusive,
            _ => Changed,
        };
    }
    let Ok(_marker) = maintenance_marker(&root) else {
        return Inconclusive;
    };
    if let Some(evidence) = service_slot_evidence(lease.try_lock_exclusive()) {
        return match evidence {
            transport::HolderEvidence::Inconclusive => Inconclusive,
            _ => Changed,
        };
    }
    let Ok(holder) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(HOLDER_LOCK_FILE))
    else {
        return Inconclusive;
    };
    match holder.try_lock_exclusive() {
        // No live owner holds the record lease: whatever the file still
        // says is residue this observation reclaims — read it first.
        // When those are the bytes the proof ran on, the publisher
        // departed mid-proof and the verdict must not land on them.
        Ok(()) => {
            let observed = match private_state::read_existing_private_text_bounded(
                &root.join(HOLDER_RECORD_FILE),
                4 * 1024,
            ) {
                Ok(observed) => observed,
                Err(_) => return Inconclusive,
            };
            let _ = fs::remove_file(root.join(HOLDER_RECORD_FILE));
            match observed {
                None if proven_record.is_none() => Consistent,
                _ => Changed,
            }
        }
        Err(error) if lock_contended(&error) => {
            // A live writer still owns the record: the verdict stands
            // only while the same declaration the proof ran on still
            // names the document — anything else means the holder's
            // declared identity changed mid-proof.
            let observed = match private_state::read_existing_private_text_bounded(
                &root.join(HOLDER_RECORD_FILE),
                4 * 1024,
            ) {
                Ok(observed) => observed,
                Err(_) => return Inconclusive,
            };
            match observed {
                // The writer publishes its claiming record before
                // releasing the same marker this observation holds, so
                // a held record lease never legitimately pairs with a
                // missing record — nor with bytes no reader admits,
                // which a live writer owns and will never repair. Both
                // are permanent state-root failures, not transitions a
                // retry can outlive.
                None => Inconclusive,
                Some(text) => match lease_holder_record(&text) {
                    HolderRecord::Serving {
                        generation: holder,
                        endpoint: held,
                    } if Some(holder.as_str()) == generation
                        && held == endpoint
                        && Some(text.as_str()) == proven_record =>
                    {
                        Consistent
                    }
                    HolderRecord::Malformed => Inconclusive,
                    _ => Changed,
                },
            }
        }
        Err(_) => Inconclusive,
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
    /// The probe's own evidence could not be read: a lock or marker
    /// error that is not contention — a state-root condition no wait
    /// resolves, so the caller is answered with an error, never with a
    /// wait on a verdict that cannot land.
    Inconclusive,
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
/// only the peer key the document publishes can prove ownership — a
/// document too old to carry one is served by a boundary that can never
/// prove itself, so it earns the unverified-peer verdict instead, and
/// no caller credential ever crosses for it. Anything the probe cannot
/// tie — a dead port, a squatter's inconclusive reply — is
/// indeterminate, never a verdict. And because a probe takes real time,
/// the verdict is owed only to the generation that proved the document:
/// the file is re-read, the endpoint re-proved, and the state root
/// revalidated after the final exchange — the document unchanged, the
/// lease still held, the holder record unmoved — so a publisher that
/// answered and then lost the state root to a still-unpublished
/// successor cannot mint the verdict with its last buffered answer.
fn foreign_document_verdict() -> ForeignVerdict {
    let Ok(path) = transport::discovery_path_read_only() else {
        // The document path fails only with the state root itself — a
        // permanent condition, never a transition worth waiting on.
        return ForeignVerdict::Inconclusive;
    };
    let Ok(Some(text)) =
        private_state::read_existing_private_text_bounded(&path, transport::MAX_DISCOVERY_BYTES)
    else {
        // An absent or unreadable document is the startup window only
        // while the state root's own evidence still reads: a lock or
        // marker error that is not contention is a permanent condition
        // and surfaces as inconclusive — never as a wait on a
        // publication the broken state root can never serialize.
        if matches!(
            service_lease_evidence(None, ""),
            transport::HolderEvidence::Inconclusive
        ) {
            return ForeignVerdict::Inconclusive;
        }
        return ForeignVerdict::Pending;
    };
    if let Ok(document) = serde_json::from_str::<transport::DiscoveryDocument>(&text)
        && transport::valid_discovery_document(&document)
    {
        // An admissible document is the startup window only while the
        // state root's own evidence still reads: a live holder keeping
        // a record no reader admits — or any other unreadable evidence —
        // is a permanent condition the document cannot hide, never a
        // republish worth waiting on.
        if matches!(
            service_lease_evidence(Some(document.generation.as_str()), &document.endpoint),
            transport::HolderEvidence::Inconclusive
        ) {
            return ForeignVerdict::Inconclusive;
        }
        return ForeignVerdict::Pending;
    }
    let document = serde_json::from_str::<Value>(&text).unwrap_or_default();
    let endpoint = document
        .get("endpoint")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let generation = document.get("generation").and_then(Value::as_str);
    let peer_key = document.get("peerKey").and_then(Value::as_str);
    let inconclusive = Cell::new(false);
    let evidence = || {
        let evidence = service_lease_evidence(generation, endpoint);
        inconclusive
            .set(inconclusive.get() || matches!(evidence, transport::HolderEvidence::Inconclusive));
        evidence
    };
    // Pending is reserved for transitions that can resolve: a failed
    // evidence read — a lock or marker error that is not contention —
    // is a permanent state-root condition and must surface as such.
    let pending = || {
        if inconclusive.get() {
            ForeignVerdict::Inconclusive
        } else {
            ForeignVerdict::Pending
        }
    };
    // The record names the holder the verdict was earned on, so it must
    // be the same bytes when the verdict lands: a record erased or
    // rewritten mid-proof means the holder's declared identity changed
    // out from under the exchange — a bound publisher that yielded to
    // an unrecorded successor is not the verdict's owner.
    let record_snapshot = || {
        let Ok(root) = private_state::state_root_read_only() else {
            return None;
        };
        let Ok(_marker) = maintenance_marker(&root) else {
            return None;
        };
        private_state::read_existing_private_text_bounded(&root.join(HOLDER_RECORD_FILE), 4 * 1024)
            .ok()
            .flatten()
    };
    // Probe the state root's own evidence before the endpoint: an
    // unreachable endpoint or an answer outside the contract never
    // invokes the holder callback, and a state root whose lease
    // evidence cannot be read is inconclusive whatever the peer says.
    let _ = evidence();
    let first_record = record_snapshot();
    let first = transport::endpoint_contract(endpoint, peer_key, &evidence);
    if !matches!(
        first,
        transport::EndpointContract::Owned | transport::EndpointContract::UnverifiedPeer
    ) {
        return pending();
    }
    let verdict = match first {
        transport::EndpointContract::Owned => ForeignVerdict::Upgrade,
        _ => ForeignVerdict::Unverified,
    };
    let same_document = || {
        private_state::read_existing_private_text_bounded(&path, transport::MAX_DISCOVERY_BYTES)
            .ok()
            .flatten()
            .is_some_and(|current| current == text)
    };
    // The final ownership revalidation: for a keyed document the
    // publisher's live proof is its ownership — a generation cannot
    // answer and be gone from the lease at once — and the dead port a
    // departed holder leaves behind fails it however the slot
    // re-fills. For a pre-proof document no proof exists, so the
    // unverified verdict stands only while the state root still cannot
    // name the peer: a successor claiming the slot rewrites the record
    // and the verdict dies with it.
    let same_owner = || match verdict {
        ForeignVerdict::Upgrade => match peer_key {
            Some(key) => transport::prove_service_generation(endpoint, key),
            None => false,
        },
        ForeignVerdict::Unverified => {
            matches!(evidence(), transport::HolderEvidence::Unknown)
        }
        ForeignVerdict::Pending | ForeignVerdict::Inconclusive => false,
    };
    // After the final network exchange the answer could already be a
    // departed publisher's buffered reply: revalidate the document and
    // the lease evidence together before the verdict lands. The closing
    // observation reads the record and probes the lease evidence under
    // the same marker hold — a release landing after any earlier held
    // check reads Free and fails, a lease that can no longer be read is
    // inconclusive rather than a free slot, and a record the
    // observation itself must reclaim is the departed publisher's
    // residue the verdict may not land on.
    let held = || match service_lease_held() {
        Some(held) => held,
        None => {
            inconclusive.set(true);
            false
        }
    };
    let closing = || match closing_lease_observation(generation, endpoint, first_record.as_deref())
    {
        ClosingObservation::Consistent => true,
        ClosingObservation::Inconclusive => {
            inconclusive.set(true);
            false
        }
        ClosingObservation::Changed => false,
    };
    let confirmed = held()
        && same_document()
        && transport::endpoint_contract(endpoint, peer_key, &evidence) == first
        && same_document()
        && held()
        && same_owner()
        && same_document()
        && closing();
    if confirmed { verdict } else { pending() }
}

#[cfg(test)]
fn foreign_holder_live() -> bool {
    matches!(foreign_document_verdict(), ForeignVerdict::Upgrade)
}

/// Try the housekeeping marker: `Some` when taken, `None` while another
/// transition or cleanup holds it. The marker declares a hold on the
/// service lease: a serve child contending on `service.lock` can tell
/// a bounded cleaner — which signals through `housekeeping.lock` — from
/// a serving owner and waits the cleaner out however long the hold
/// runs. The marker is released by the OS if the holder dies, so the
/// signal can never go stale; the same marker serializes every
/// holder-record transition, so a probe reading the record under
/// service-lease contention takes the marker first and never observes
/// a record mid-handoff. A marker that cannot be opened or locked is a
/// permanent condition — not contention — and surfaces as an error so
/// a claimant fails fast instead of waiting forever on a hold that is
/// nobody's.
fn housekeeping_lease(root: &Path) -> std::io::Result<Option<fs::File>> {
    let mut options = fs::OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let housekeeping = options.open(root.join("housekeeping.lock"))?;
    match housekeeping.try_lock_exclusive() {
        Ok(()) => Ok(Some(housekeeping)),
        Err(error) if lock_contended(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Reclaim a document this binary cannot admit once the lease is
/// demonstrably free — the same stale-publication cleanup a readable
/// document earns, keyed on inadmissibility rather than generation. The
/// lease stays held across classification and deletion: a replacement
/// publishing between a lock-free check and the removal would otherwise
/// lose its fresh document to stale cleanup.
fn clean_stale_foreign_discovery() {
    let Ok(root) = private_state::state_root_read_only() else {
        return;
    };
    let Ok(Some(_housekeeping)) = housekeeping_lease(&root) else {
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
    // The slot was free, so the record a dead holder left behind is
    // residue — erase it under the marker.
    let _ = fs::remove_file(root.join(HOLDER_RECORD_FILE));
    if foreign_discovery_published()
        && let Ok(path) = transport::discovery_path_read_only()
    {
        let _ = fs::remove_file(path);
    }
}
/// The published document's readiness verdict, kept whole so a peer
/// that proves the generation but predates bound exchanges — live, yet
/// unable to carry this binary's requests — can be told apart from an
/// ordinary not-yet-ready instead of reading as a startup window.
fn service_readiness() -> (transport::ConnectorHealth, Option<String>) {
    let Some(document) = current() else {
        return (transport::ConnectorHealth::Unavailable, None);
    };
    let Some((caller, _)) = document.tokens.iter().next() else {
        return (transport::ConnectorHealth::Unavailable, None);
    };
    let caller = caller.clone();
    match document.for_caller(&caller) {
        Ok(identity) => (
            transport::connector_health(&identity),
            Some(identity.endpoint),
        ),
        Err(_) => (transport::ConnectorHealth::Unavailable, None),
    }
}

/// Whether the closing-socket peer's upgrade verdict still stands once
/// its own exchange ends. `connector_health` reports `PeerUpgrade` off
/// the reply it read, and that reply can be a departing holder's last
/// buffered answer — the proof takes real time, and the peer may have
/// released the slot between answering and the reply landing. The
/// verdict is owed only to a peer still bound to the state root: the
/// document it proved must still be published, the slot it proved
/// under still held, and the holder evidence still unable to name a
/// different claimant — a successor that claimed the slot before
/// publishing discovery declares itself in the claiming record, which
/// ends the departed peer's verdict even while its document is unmoved
/// and its slot still reads held. A peer that left with its answer
/// blocks no replacement — the freed or re-owned slot takes it
/// instead.
fn closing_peer_upgrade() -> bool {
    let Some(document) = current() else {
        return false;
    };
    let Some((caller, _)) = document.tokens.iter().next() else {
        return false;
    };
    let Ok(discovery) = transport::load_connector_discovery(caller) else {
        return false;
    };
    if !matches!(
        transport::connector_health(&discovery),
        transport::ConnectorHealth::PeerUpgrade
    ) {
        return false;
    }
    current().is_some_and(|now| {
        now.generation == document.generation
            && now.endpoint == document.endpoint
            && now.peer_key == document.peer_key
    }) && service_lease_held() == Some(true)
        && matches!(
            service_lease_evidence(Some(document.generation.as_str()), &document.endpoint),
            transport::HolderEvidence::Unknown
        )
}

#[derive(Debug)]
enum LifecycleStatus {
    Running(String),
    Stopped,
    UnverifiedHandoff,
}

impl LifecycleStatus {
    fn label(&self) -> &'static str {
        match self {
            Self::Running(_) => "running",
            _ => "stopped",
        }
    }

    fn json(&self, embedded: bool) -> Value {
        let mut value = if embedded {
            let endpoint = match self {
                Self::Running(endpoint) => Some(endpoint),
                _ => None,
            };
            json!({"ok":true,"status":self.label(),"endpoint":endpoint})
        } else {
            json!({"service":"flr","state":self.label()})
        };
        if matches!(self, Self::UnverifiedHandoff) {
            value["handoff"] = json!("unverified");
        }
        value
    }
}

fn status() -> LifecycleStatus {
    match service_readiness() {
        (transport::ConnectorHealth::Ready, Some(endpoint)) => LifecycleStatus::Running(endpoint),
        _ => LifecycleStatus::Stopped,
    }
}

/// The stopped result once `stop` is done: `stopped` alone while the
/// slot is free or verifiably re-owned — a published document or a live
/// declaring record both name their holder — and carrying the
/// unverified handoff when the lease still stands under an anonymous
/// hold: nothing published, no declaring record, so the new holder can
/// never be verified and a spawned child could never claim the slot.
/// `reload` reads the marker and reports the occupied, unverified slot
/// instead of waiting on a publication the anonymous holder may never
/// make. `document` is the pinned generation's own discovery while one
/// was pinned: a record still declaring it is a teardown in flight, not
/// a handoff — and a document naming another generation is a published
/// successor, never the anonymous one.
fn stopped_result(document: Option<&transport::DiscoveryDocument>) -> LifecycleStatus {
    let generation = document.map(|pinned| pinned.generation.as_str());
    let endpoint = document
        .map(|pinned| pinned.endpoint.as_str())
        .unwrap_or_default();
    let still_pinned_or_empty = match document {
        Some(pinned) => current().is_none_or(|now| now.generation == pinned.generation),
        None => current().is_none(),
    };
    if service_lease_held() == Some(true)
        && still_pinned_or_empty
        && !foreign_discovery_published()
        && declared_holder(generation.unwrap_or_default(), endpoint) != Some(true)
        && matches!(
            service_lease_evidence(generation, endpoint),
            transport::HolderEvidence::Unknown
        )
    {
        LifecycleStatus::UnverifiedHandoff
    } else {
        status()
    }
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
/// Whether the service slot is held: `Some(true)` for verified
/// contention, `Some(false)` for a granted try-lock — or a slot file
/// that does not exist at all, which nobody can hold — and `None` when
/// the slot's own state cannot be read: an open or lock error that is
/// not contention — or a state root that cannot resolve at all —
/// determines nothing and must never report a free slot.
fn service_lease_held() -> Option<bool> {
    let Ok(root) = private_state::state_root_read_only() else {
        return None;
    };
    let lease = match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("service.lock"))
    {
        Ok(lease) => lease,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(false),
        Err(_) => return None,
    };
    match lease.try_lock_exclusive() {
        Ok(()) => Some(false),
        Err(error) if lock_contended(&error) => Some(true),
        Err(_) => None,
    }
}

/// The pair of OS leases a serving generation holds: `service` is the
/// service slot itself, `holder` is the record ownership lease — kept
/// for the whole holding period so a probe can tell a live writer's
/// record from a dead one's leftover. Teardown order matters: the two
/// leases release one at a time, so the record lease passes before the
/// slot, and the record is invalidated under the marker before either
/// releases. A stale record that survives the erasure — a removal
/// failure, or an abrupt exit that never ran this teardown — names a
/// publisher nobody can verify once the record lease is free: the
/// probe's own hold check reclaims it as residue.
#[derive(Debug)]
struct ServiceLease {
    root: std::path::PathBuf,
    service: Option<fs::File>,
    holder: Option<fs::File>,
}

impl Drop for ServiceLease {
    fn drop(&mut self) {
        // The marker serializes the whole release against every probe
        // read exactly as it serializes every record write: erase the
        // record, then release the record lease, then the slot — a
        // successor probing the handoff can never meet the slot taken
        // while the departed record lease is still contended. A marker
        // that cannot be taken still leaves the release ordered.
        let _marker = maintenance_marker(&self.root).ok();
        let _ = fs::remove_file(self.root.join(HOLDER_RECORD_FILE));
        drop(self.holder.take());
        drop(self.service.take());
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
/// as before. A marker that cannot be opened or locked is not
/// contention: the error propagates so the child dies fast and the
/// detached starter sees the failure instead of waiting forever.
///
/// The claim also declares its hold: the moment the lease is won, the
/// record ownership lease is taken and the claiming record written —
/// generation and endpoint follow once the service binds them. The
/// whole acquire-and-declare step runs under the housekeeping marker,
/// so a probe reading the record under contention can never observe
/// the handoff.
fn claim_service_lease(root: &Path) -> Result<ServiceLease> {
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
        let Some(_marker) = housekeeping_lease(root)? else {
            thread::sleep(Duration::from_millis(25));
            continue;
        };
        match lease.try_lock_exclusive() {
            Ok(()) => {
                let holder = holder_lease(root)?;
                write_holder_record(root, "-", "")?;
                return Ok(ServiceLease {
                    root: root.to_path_buf(),
                    service: Some(lease),
                    holder: Some(holder),
                });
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
    let Ok(Some(_housekeeping)) = housekeeping_lease(&root) else {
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
    // The slot was free, so the record a dead holder left behind is
    // residue — erase it under the marker.
    let _ = fs::remove_file(root.join(HOLDER_RECORD_FILE));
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

fn start(config: &Path) -> Result<LifecycleStatus> {
    start_with(None, || serve_args(config))
}

fn start_with(
    approved_env: Option<&str>,
    args: impl FnOnce() -> Result<Vec<String>>,
) -> Result<LifecycleStatus> {
    let state = status();
    if matches!(state, LifecycleStatus::Running(_)) {
        return Ok(state);
    }
    // A peer that proves the published generation but closes the proven
    // socket predates this binary's bound exchanges: readiness can never
    // accept it, the valid document never turns foreign, and it keeps
    // the slot — so the upgrade verdict surfaces now instead of spawning
    // a child that can only die on the same held lease. The verdict is
    // owed only while that peer still holds the state root: a reply
    // that outlived its own lease blocks no replacement.
    if closing_peer_upgrade() {
        return Err(peer_upgrade_error());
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
        ForeignVerdict::Inconclusive => return Err(evidence_unavailable_error()),
        ForeignVerdict::Pending => {}
    }
    // A slot held under a record nobody keeps — the record lease free,
    // no live writer behind whatever bytes the record still carries —
    // is an anonymous hold the evidence cannot tell from a transient
    // liveness probe's or an unmarked cleanup's brief hold, so no
    // verdict is owed before the spawned child's own claim window
    // arbitrates them: the hold still standing when the claim dies
    // reports the unverified peer below, and one that releases takes
    // the ordinary claim. A failed evidence read needs no claim
    // attempt — the foreign probe above already surfaces it in every
    // document state.
    let executable = env::current_exe().map_err(|_| anyhow!("mcp_binary_unavailable"))?;
    let args = args()?;
    let mut command = Command::new(&executable);
    if let Some(key) = approved_env {
        let measured = digest_file(&executable)?;
        consent_holds(&measured, approved_payload(key)?.as_deref())?;
        command.env(key, measured);
    }
    // The standalone command inherits the external launcher's approval
    // unchanged. An embedded launcher additionally pins the bytes it spawns.
    let mut child = command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| anyhow!("mcp_start_failed"))?;
    loop {
        let state = status();
        if matches!(state, LifecycleStatus::Running(_)) {
            return Ok(state);
        }
        if child.try_wait()?.is_some() {
            // A simultaneous starter can win the exclusive service lease.
            let state = status();
            if matches!(state, LifecycleStatus::Running(_)) {
                return Ok(state);
            }
            match service_lease_held() {
                Some(true) => {}
                Some(false) => return Err(anyhow!("mcp_start_failed")),
                None => return Err(evidence_unavailable_error()),
            }
            // The child died on a slot a closing-socket peer still
            // holds: the same upgrade verdict as before the spawn, not
            // another wait on the valid document it can never move —
            // and not a departed peer's buffered reply either.
            if closing_peer_upgrade() {
                return Err(peer_upgrade_error());
            }
            match foreign_document_verdict() {
                ForeignVerdict::Upgrade => return Err(peer_upgrade_error()),
                ForeignVerdict::Unverified => return Err(peer_unverified_error()),
                ForeignVerdict::Inconclusive => return Err(evidence_unavailable_error()),
                ForeignVerdict::Pending => {}
            }
            // The child died on a slot the state root cannot name: a
            // lease held under a record nobody keeps is an anonymous
            // hold — the peer declares nothing a probe can bind and
            // publishes nothing a caller admits, so the claim can only
            // ever contend. Whether the hold took the slot mid-claim or
            // already stood when the spawn went out and outlasted the
            // child's claim window, the unverified verdict surfaces
            // here instead of waiting forever on a publication the
            // recordless holder never makes.
            match service_lease_evidence(None, "") {
                transport::HolderEvidence::Unknown => {
                    return Err(peer_unverified_error());
                }
                transport::HolderEvidence::Inconclusive => {
                    return Err(evidence_unavailable_error());
                }
                _ => {}
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
}
fn stop() -> Result<LifecycleStatus> {
    // Wait for the owned generation to publish and prove itself, then pin
    // the exchange to it: a refused stop is owed to the generation that
    // refused it, never retargeted at a replacement that acquired the
    // state root later.
    let mut pinned_declared;
    let document = loop {
        match current() {
            Some(document) => {
                // The lease is the liveness oracle: check it before
                // contacting what a possibly stale document names. A
                // generation that already exited abandoned its port to
                // any squatter, and no exchange is owed to a peer nobody
                // owns.
                match service_lease_held() {
                    Some(true) => {}
                    Some(false) => {
                        clean_stale_generation(&document.generation);
                        return Ok(stopped_result(Some(&document)));
                    }
                    None => return Err(evidence_unavailable_error()),
                }
                // Retain whether a live writer's record currently
                // declares this document's holder — resampled with the
                // document so the flag always belongs to the generation
                // the proof pins. Once a live record is observed its
                // later loss is definitive: under a recordless
                // successor's claim the anonymous `Unknown` hold reads
                // exactly like the pinned peer's own, and only the
                // retained declaration's loss can end the wait instead
                // of sending the exchange back to a departed endpoint
                // forever.
                pinned_declared = matches!(
                    declared_holder(&document.generation, &document.endpoint),
                    Some(true)
                );
                // Pin only the document the lease holder itself proves: a
                // crashed generation's stale discovery can outlive it
                // under a new holder that has not published yet, and
                // pinning that stale document would complete the stop the
                // moment the holder publishes — leaving the live service
                // running. Only a document whose endpoint answers the
                // generation proof belongs to the live holder; anything
                // else waits for the holder's own publication to replace
                // it. Before that wait runs again the holder record is
                // evidence on its own: a live holder keeping bytes no
                // reader admits is a permanent state-root failure, never
                // a publication window — so a dead endpoint the proof
                // cannot reach never hides it.
                if transport::prove_service_generation(&document.endpoint, &document.peer_key) {
                    break document;
                }
                if matches!(
                    service_lease_evidence(Some(document.generation.as_str()), &document.endpoint),
                    transport::HolderEvidence::Inconclusive
                ) {
                    return Err(evidence_unavailable_error());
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
            None => match service_lease_held() {
                Some(false) => {
                    clean_stale_foreign_discovery();
                    return Ok(stopped_result(None));
                }
                None => return Err(evidence_unavailable_error()),
                Some(true) => match foreign_document_verdict() {
                    ForeignVerdict::Upgrade => return Err(peer_upgrade_error()),
                    ForeignVerdict::Unverified => return Err(peer_unverified_error()),
                    ForeignVerdict::Inconclusive => return Err(evidence_unavailable_error()),
                    ForeignVerdict::Pending => thread::sleep(Duration::from_millis(25)),
                },
            },
        }
    };
    // The upgrade revalidation a proven-but-closing peer earned:
    // pending from the first closed-socket verdict until a follow-up
    // classifies the endpoint or the slot's own evidence resolves the
    // handoff — a transient exchange failure that retires the bound
    // attempt does not retire it.
    let mut upgrade_pending = false;
    loop {
        match service_lease_held() {
            Some(true) => {}
            Some(false) => {
                clean_stale_generation(&document.generation);
                return Ok(stopped_result(Some(&document)));
            }
            None => return Err(evidence_unavailable_error()),
        }
        // Discovery naming another generation — or a successor's document
        // this binary cannot admit at all — means the pinned one already
        // exited and a successor owns the state root: the pending stop
        // completes here — it must never be redirected at the successor.
        if current().is_some_and(|now| now.generation != document.generation)
            || foreign_discovery_published()
        {
            return Ok(stopped_result(Some(&document)));
        }
        // The control token crosses only the connection the generation
        // proved itself on — the bound exchange re-proves on its own
        // socket, so a peer that inherited an abandoned port never sees
        // the credential. While the reply waits, the watch is the
        // generation-loss oracle: the lease alone cannot see a successor
        // that already holds it, so the pinned generation's publication
        // leaving the state root ends the wait just as definitively —
        // the pending stop completes here and is never redirected at the
        // successor. The holder evidence is the watch's third leg: a
        // record that goes missing, malformed or unreadable while the
        // slot and the document stand still is a failed read no reply
        // resolves, so the wait ends on it instead of parking forever —
        // and a record naming another claimant is the successor's own
        // declaration of the handoff, which ends the wait just as
        // definitively whether or not an answer ever left the peer.
        let pinned_generation = document.generation.clone();
        // Keep the retained declaration current up to the exchange that
        // proves the peer: a live record observed here is what lets its
        // later loss resolve the wait below.
        pinned_declared |= matches!(
            declared_holder(&document.generation, &document.endpoint),
            Some(true)
        );
        match transport::bound_control_stop(&document, &|| {
            service_lease_held() != Some(true)
                || current().is_none_or(|now| now.generation != pinned_generation)
                || matches!(
                    service_lease_evidence(Some(pinned_generation.as_str()), &document.endpoint),
                    transport::HolderEvidence::Inconclusive | transport::HolderEvidence::Other
                )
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
                match service_lease_held() {
                    Some(true) => {}
                    Some(false) => {
                        clean_stale_generation(&document.generation);
                        return Ok(stopped_result(Some(&document)));
                    }
                    None => return Err(evidence_unavailable_error()),
                }
                match current() {
                    Some(now) if now.generation != document.generation => {
                        return Ok(stopped_result(Some(&document)));
                    }
                    Some(_)
                        if transport::prove_service_generation(
                            &document.endpoint,
                            &document.peer_key,
                        ) =>
                    {
                        return Err(anyhow!("mcp_stop_unauthorized"));
                    }
                    // The endpoint stopped proving itself: before the
                    // next wait the holder evidence decides whether
                    // that is a transition worth waiting on or a failed
                    // read no wait resolves.
                    _ => {
                        if matches!(
                            service_lease_evidence(
                                Some(document.generation.as_str()),
                                &document.endpoint,
                            ),
                            transport::HolderEvidence::Inconclusive
                        ) {
                            return Err(evidence_unavailable_error());
                        }
                        thread::sleep(Duration::from_millis(25))
                    }
                }
            }
            // The proven peer could not hold its connection for the stop:
            // an older generation speaking the same proof. It answered a
            // fresh challenge, so the verdict is genuinely that peer's —
            // an explicit upgrade requirement, never a silent retry on a
            // socket that never proved itself. The verdict is still owed
            // only to a peer that holds the state root when it lands: the
            // socket proof ran on the wire before this arm, and a buffered
            // answer can outlive its holder — the peer may have released
            // the slot and a successor claimed it before the proof arrived.
            // Revalidate the pinned document and the holder the same way
            // `closing_peer_upgrade` does for start: unmoved document, held
            // slot and holder evidence that still cannot name another
            // claimant keep the upgrade; a confirmed handoff completes the
            // pinned stop instead — nothing was sent, so there is no
            // exchange to carry past the successor's claim.
            transport::BoundControl::PeerUpgrade => {
                upgrade_pending = true;
                match service_lease_held() {
                    Some(true) => {}
                    Some(false) => {
                        clean_stale_generation(&document.generation);
                        return Ok(stopped_result(Some(&document)));
                    }
                    None => return Err(evidence_unavailable_error()),
                }
                if current().is_some_and(|now| now.generation != document.generation)
                    || foreign_discovery_published()
                {
                    return Ok(stopped_result(Some(&document)));
                }
                match service_lease_evidence(Some(document.generation.as_str()), &document.endpoint)
                {
                    // An unrecorded hold is ambiguous: the pinned peer
                    // itself without a record to read and a successor
                    // that writes no record both answer `Unknown`. The
                    // verdict stays owed to the peer that proved the
                    // document only while that peer still answers for
                    // it — re-prove it on a fresh challenge: a peer
                    // gone from its endpoint left the slot to whatever
                    // holds it now, so the buffered answer mints no
                    // verdict and the pending stop completes on the
                    // handoff the peer's own silence confirms. Silence
                    // alone is never that confirmation, though: a
                    // challenge that times out while the same peer
                    // still holds the lease and serves proves nothing,
                    // so only a conclusively departed endpoint — or the
                    // retained record's loss — completes the stop, and
                    // a fresh proof must survive the same holder
                    // recheck it ran to earn.
                    transport::HolderEvidence::Unknown => {
                        match transport::service_generation_proof(
                            &document.endpoint,
                            &document.peer_key,
                        ) {
                            // The peer still answers for the document —
                            // but the proof took real time, and its
                            // holder could have released the slot while
                            // the answer was in flight: the successor's
                            // claiming record lands before this
                            // verdict does. The buffered proof alone
                            // mints nothing; recheck the holder
                            // evidence the proof ran past before the
                            // upgrade lands.
                            transport::PeerProof::Proven => {
                                match service_lease_evidence(
                                    Some(document.generation.as_str()),
                                    &document.endpoint,
                                ) {
                                    transport::HolderEvidence::Other => {
                                        return Ok(stopped_result(Some(&document)));
                                    }
                                    transport::HolderEvidence::Free => {
                                        clean_stale_generation(&document.generation);
                                        return Ok(stopped_result(Some(&document)));
                                    }
                                    transport::HolderEvidence::Inconclusive => {
                                        return Err(evidence_unavailable_error());
                                    }
                                    // Still an anonymous hold: the
                                    // retained live record's loss is
                                    // the last evidence the handoff
                                    // completed — a recordless
                                    // successor's claim frees the
                                    // pinned writer's declaration the
                                    // same way the peer's own exit did.
                                    transport::HolderEvidence::Unknown => {
                                        if pinned_declared
                                            && declared_holder(
                                                &document.generation,
                                                &document.endpoint,
                                            ) == Some(false)
                                        {
                                            return Ok(stopped_result(Some(&document)));
                                        }
                                    }
                                }
                            }
                            // The endpoint conclusively is not the
                            // pinned peer — nothing listens, or the
                            // listener answered as someone else: the
                            // peer left the slot to whatever holds it
                            // now, and the pending stop completes on
                            // the handoff.
                            transport::PeerProof::Absent => {
                                return Ok(stopped_result(Some(&document)));
                            }
                            // No conclusive answer — a stalled or
                            // timed-out challenge. The peer can still
                            // hold the lease and keep serving, so
                            // nothing resolves on silence alone: only
                            // the retained record's loss ends the wait
                            // here, and the loop's lease rules carry it
                            // otherwise.
                            transport::PeerProof::Unanswered => {
                                if pinned_declared
                                    && declared_holder(&document.generation, &document.endpoint)
                                        == Some(false)
                                {
                                    return Ok(stopped_result(Some(&document)));
                                }
                                thread::sleep(Duration::from_millis(25));
                                continue;
                            }
                        }
                    }
                    // The claiming record names the successor: the
                    // handoff is established and the pending stop ends
                    // here, exactly as the acknowledged drain ends on
                    // the same declaration.
                    transport::HolderEvidence::Other => return Ok(stopped_result(Some(&document))),
                    transport::HolderEvidence::Free => {
                        clean_stale_generation(&document.generation);
                        return Ok(stopped_result(Some(&document)));
                    }
                    transport::HolderEvidence::Inconclusive => {
                        return Err(evidence_unavailable_error());
                    }
                }
                if current().is_some_and(|now| now.generation == document.generation) {
                    return Err(anyhow!("mcp_stop_peer_upgrade"));
                }
                // The document the proof ran on left the state root
                // while the slot still stands: the pinned generation's
                // own teardown is in flight — no verdict to land and no
                // handoff yet confirmed, so the loop's lease rules end
                // the wait exactly as they do after a dead transport.
                thread::sleep(Duration::from_millis(25));
            }
            // Any other outcome — a dead transport, a refused status, or
            // the watch reporting the generation definitively lost — is
            // not evidence the generation exited cleanly: the proven peer
            // answers this well-formed stop only with 202, so anything
            // else resolves through the same lease/stale rules.
            transport::BoundControl::Answered(_)
            | transport::BoundControl::Failed
            | transport::BoundControl::Lost => {
                match service_lease_held() {
                    Some(true) => {}
                    Some(false) => {
                        clean_stale_generation(&document.generation);
                        return Ok(stopped_result(Some(&document)));
                    }
                    None => return Err(evidence_unavailable_error()),
                }
                if current().is_some_and(|now| now.generation != document.generation) {
                    return Ok(stopped_result(Some(&document)));
                }
                // A holder keeping a record no reader admits is a
                // permanent state-root failure, not a transient refusal
                // worth another exchange — and a record naming another
                // claimant is the successor's own declaration: the
                // handoff is established, so the pending stop ends here
                // instead of retrying the departed endpoint forever.
                match service_lease_evidence(Some(document.generation.as_str()), &document.endpoint)
                {
                    transport::HolderEvidence::Inconclusive => {
                        return Err(evidence_unavailable_error());
                    }
                    transport::HolderEvidence::Other => return Ok(stopped_result(Some(&document))),
                    _ => {}
                }
                // The retained declaration's loss resolves the
                // anonymous hold that evidence alone cannot: the
                // pinned peer declared itself under the record lease
                // while it stood, and no live writer does now — a
                // recordless successor's bare hold reads exactly the
                // same as the pinned peer's own anonymous hold, so the
                // record's loss is what proves the slot changed hands
                // and ends the stop instead of sending it back to the
                // departed endpoint forever.
                if pinned_declared
                    && declared_holder(&document.generation, &document.endpoint) == Some(false)
                {
                    return Ok(stopped_result(Some(&document)));
                }
                // The pending upgrade revalidation survives the bound
                // exchange's loss: a closed endpoint earns every retry
                // the same connect failure — stale discovery and the
                // anonymous hold would otherwise strand the stop on
                // exchanges that can never classify the endpoint
                // again. The pending verdict's own challenge runs
                // here instead: an endpoint conclusively not this
                // generation's ends the stop the retries never could.
                if upgrade_pending
                    && matches!(
                        transport::service_generation_proof(&document.endpoint, &document.peer_key),
                        transport::PeerProof::Absent
                    )
                {
                    return Ok(stopped_result(Some(&document)));
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    // Drain acknowledged protocol calls, without an arbitrary task deadline.
    while current().is_some_and(|value| value.generation == document.generation) {
        match service_lease_held() {
            Some(true) => {}
            Some(false) => {
                clean_stale_generation(&document.generation);
                break;
            }
            None => return Err(evidence_unavailable_error()),
        }
        // A held slot whose record no reader admits is a permanent
        // state-root failure, not a drain still in flight — and one
        // whose record names another claimant is the successor's own
        // declaration: the lease already changed hands, so the drain
        // ends on the claiming record instead of waiting on the
        // successor's publication. A recordless successor declares
        // nothing, but the pinned peer's own declaration is already
        // gone from the record — the retained live record's loss ends
        // the drain on the same handoff.
        match service_lease_evidence(Some(document.generation.as_str()), &document.endpoint) {
            transport::HolderEvidence::Inconclusive => {
                return Err(evidence_unavailable_error());
            }
            transport::HolderEvidence::Other => break,
            _ => {}
        }
        if pinned_declared
            && declared_holder(&document.generation, &document.endpoint) == Some(false)
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    // The serving generation removes its discovery before it releases the
    // lease, so discovery disappearing is not yet the end of the
    // generation: a caller that replaces the service here can spawn a
    // child that loses the lease to the still-draining holder and reports
    // mcp_start_failed. The stop completes once the pinned holder's lease
    // ends — or a successor's own claim, which already proves the lease
    // changed hands: its claiming record declares it before discovery
    // does, whether or not this binary can admit the publication.
    loop {
        match service_lease_held() {
            Some(true) => {}
            Some(false) => break,
            None => return Err(evidence_unavailable_error()),
        }
        if current().is_some_and(|value| value.generation != document.generation)
            || foreign_discovery_published()
        {
            break;
        }
        match service_lease_evidence(Some(document.generation.as_str()), &document.endpoint) {
            // A held slot whose record no reader admits is a permanent
            // state-root failure, not a lease still draining.
            transport::HolderEvidence::Inconclusive => {
                return Err(evidence_unavailable_error());
            }
            // The stopped generation's lease is a successor's now:
            // its claiming record establishes the handoff without
            // waiting for the successor to publish.
            transport::HolderEvidence::Other => break,
            _ => {}
        }
        // A recordless successor's bare hold declares nothing the
        // evidence probe can name, but the pinned peer's own record is
        // already gone with it — the retained declaration's loss
        // proves the lease changed hands and ends the wait.
        if pinned_declared
            && declared_holder(&document.generation, &document.endpoint) == Some(false)
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    clean_stale_generation(&document.generation);
    Ok(stopped_result(Some(&document)))
}

/// The supervised entry: `flr serve --config <services.toml>` in the
/// foreground or as the detached child `service start` spawned. Consent
/// before serving — the process that answers callers is the approved
/// payload, or it does not come up at all.
pub fn serve(config: &Path) -> Result<Value> {
    serve_with(APPROVED_DIGEST_ENV, || {
        let (app, definition, context) = config::load_dispatcher(config)?;
        Ok(EmbeddedServiceSpec::from_dispatcher(
            app, definition, context,
        ))
    })
    .map(|state| state.json(false))
}

fn serve_with<A: McpApplication + 'static>(
    approved_env: &str,
    build: impl FnOnce() -> Result<EmbeddedServiceSpec<A>>,
) -> Result<LifecycleStatus>
where
    A::CallerContext: From<CallerContext>,
{
    check_approved_payload(approved_env)?;
    // Loading the registrations happens before the lease so a malformed file
    // fails fast instead of claiming the service slot.
    let spec = build()?;
    let root = private_state::state_root()?;
    private_state::ensure_private_dir(&root)?;
    let lease = claim_service_lease(&root)?;
    // Bind the holder's identity to the lease it claims — before
    // discovery publishes or the listener answers, so a probe that
    // finds this slot contended can tell the serving generation from an
    // anonymous one, and a declaration that fails is a startup failure
    // the detached starter sees rather than a published service that
    // tears itself down.
    let service = HttpService::start_declared(spec, |generation, endpoint| {
        declare_lease_holder(&root, generation, endpoint)
    })?;
    // Park until the generation's own signal: a control-stop request or the
    // listener thread ending. No poll loop — the signals fire exactly once.
    service.wait_exit();
    drop(service);
    drop(lease);
    Ok(LifecycleStatus::Stopped)
}

fn stop_for_reload() -> Result<()> {
    if matches!(stop()?, LifecycleStatus::UnverifiedHandoff) {
        return Err(peer_unverified_error());
    }
    Ok(())
}

/// Configuration shared by every invocation of an embedded single-binary
/// service. `serve_args` is literal argv (never a shell command); the host
/// must select the same private state root in launcher, child and connector.
pub struct EmbeddedLifecycleConfig {
    pub approved_digest_env: &'static str,
    pub serve_args: Vec<String>,
}

impl EmbeddedLifecycleConfig {
    /// Execute `start`, `stop`, `status`, `reload` or foreground `serve`.
    /// Only `serve` calls `build`, after verifying the executable digest.
    /// Successful results contain `ok`, `status`, `endpoint` (null if not
    /// running), and `handoff` when a stop observed an unverified successor.
    pub fn execute<A: McpApplication + 'static>(
        &self,
        action: &str,
        build: impl FnOnce() -> Result<EmbeddedServiceSpec<A>>,
    ) -> Result<Value>
    where
        A::CallerContext: From<CallerContext>,
    {
        if self.approved_digest_env.is_empty()
            || self.approved_digest_env.contains(['\0', '='])
            || self.serve_args.is_empty()
        {
            return Err(anyhow!("mcp_lifecycle_invalid"));
        }
        let start = || {
            start_with(Some(self.approved_digest_env), || {
                Ok(self.serve_args.clone())
            })
        };
        let state = match action {
            "start" => start()?,
            "stop" => stop()?,
            "reload" => {
                stop_for_reload()?;
                start()?
            }
            "status" => status(),
            "serve" => serve_with(self.approved_digest_env, build)?,
            _ => return Err(anyhow!("mcp_lifecycle_invalid")),
        };
        Ok(state.json(true))
    }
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
            stop_for_reload()?;
            // A stop that ended on the handoff to a holder nothing can
            // verify — an anonymous lease hold with no published
            // document and no declaring record — leaves the slot
            // occupied by an unverifiable peer: a spawned child could
            // never claim it, so the reload reports the verdict now
            // instead of waiting on a publication that may never come.
            start(config)
        }
        ("start" | "reload", None) => Err(anyhow!("flr_config_required")),
        _ => Err(anyhow!("mcp_lifecycle_invalid")),
    }
    .map(|state| state.json(false))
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
        assert_eq!(
            service_lease_held(),
            Some(true),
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
        assert_eq!(value.label(), "stopped");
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
            transport::MAX_DISCOVERY_BYTES,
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
            transport::MAX_DISCOVERY_BYTES,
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
            transport::MAX_DISCOVERY_BYTES,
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

    /// A peer on the previous socket contract: it answers the peer
    /// challenge correctly but closes the connection with its reply —
    /// the shape a generation that predates bound exchanges leaves live
    /// on the port. `halt` releases the fixture once the test ends.
    fn proving_closing_service(peer_key: &str) -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("address").port();
        let halt = Arc::new(AtomicBool::new(false));
        let handle = thread::spawn({
            let peer_key = peer_key.to_owned();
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
            }
        });
        (port, halt, handle)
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
    /// `declared` makes the successor a record-protocol claimant — it
    /// holds the record lease and publishes a claiming record — while a
    /// bare successor stands in for a pre-record claim. `accepts` counts
    /// the proofs answered; `halt` releases the parked thread, which
    /// keeps the successor's hold until then.
    fn proving_handoff_then_exit(
        root: &Path,
        peer_key: &str,
        requests: usize,
        declared: bool,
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
                let mut successor: Option<ServiceLease> = None;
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
                        if declared {
                            successor = Some(hold_lease_claiming(&root));
                        } else {
                            lease = Some(hold_lease(&root));
                        }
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
                drop(successor);
            }
        });
        (port, accepts, halt, handle)
    }

    /// `proving_handoff_then_exit` with a record-protocol publisher as
    /// the first holder: it owns the slot under a record bound to the
    /// document's own generation and endpoint, so every probe before
    /// the handoff reads the holder bound to this document. The last
    /// answer carries the handoff — listener, service lease and record
    /// lease all end — and `with_successor` decides what the slot shows
    /// afterward: a pre-record claimant's bare hold (the record lease
    /// left free, the bound holder's record now residue) or nobody.
    /// `crashed` makes the exit abrupt: the same holds end but no
    /// teardown runs, so the bound holder's record is left behind
    /// unerased — the shape a crash, not a clean exit, leaves. `accepts`
    /// counts the proofs answered; `halt` releases the parked thread,
    /// which keeps the successor's hold until then.
    fn proving_bound_handoff_then_exit(
        root: &Path,
        peer_key: &str,
        requests: usize,
        with_successor: bool,
        crashed: bool,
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
                let mut lease = Some(hold_lease_as(
                    &root,
                    &"a".repeat(32),
                    &fixture_endpoint(port),
                ));
                let mut successor: Option<fs::File> = None;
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
                        // The bound publisher's exit: every hold ends
                        // before the last answer leaves — the record
                        // lease with it — while a pre-record successor's
                        // bare hold may keep the slot contended. A crash
                        // ends the same holds but runs no teardown, so
                        // the record file outlives its owner as residue.
                        drop(listener.take());
                        if crashed {
                            let mut lease = lease.take().expect("bound lease");
                            let holder = lease.holder.take();
                            let service = lease.service.take();
                            std::mem::forget(lease);
                            drop(holder);
                            drop(service);
                        } else {
                            drop(lease.take());
                        }
                        if with_successor {
                            successor = Some(hold_lease(&root));
                        }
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
                drop(successor);
            }
        });
        (port, accepts, halt, handle)
    }

    /// A peer on the previous socket contract that answers the pin and
    /// bound proofs — closing each proven socket the way a generation
    /// that predates bound exchanges does — then stalls every follow-up
    /// challenge on a held-open socket: the live holder whose answer
    /// never arrives while its lease still stands. `accepts` counts
    /// connections; `release` drops the fixture's lease hold, `halt`
    /// ends the fixture.
    fn proving_closing_then_stall(
        root: &Path,
        peer_key: &str,
    ) -> (
        u16,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        Arc<AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("address").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(AtomicBool::new(false));
        let halt = Arc::new(AtomicBool::new(false));
        let handle = thread::spawn({
            let root = root.to_path_buf();
            let peer_key = peer_key.to_owned();
            let accepts = Arc::clone(&accepts);
            let release = Arc::clone(&release);
            let halt = Arc::clone(&halt);
            move || {
                let mut lease = Some(hold_lease(&root));
                let mut held = Vec::new();
                while !halt.load(Ordering::SeqCst) {
                    if release.load(Ordering::SeqCst) && lease.is_some() {
                        drop(lease.take());
                    }
                    let mut stream = match listener.accept() {
                        Ok((stream, _)) => stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(_) => break,
                    };
                    stream.set_nonblocking(false).expect("blocking stream");
                    if accepts.fetch_add(1, Ordering::SeqCst) >= 2 {
                        // The stall: the socket stays open and nothing
                        // is ever written — a live peer whose follow-up
                        // challenge can only ever time out.
                        held.push(stream);
                        continue;
                    }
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
            }
        });
        (port, accepts, release, halt, handle)
    }

    /// A bound peer that vanishes mid-stop: proves on a kept-open
    /// connection, reads the stop request off that same socket, then
    /// exits unteared-down — socket, listener and every hold ending the
    /// way a crash leaves them, the holder record left behind as
    /// residue — while a successor that keeps no holder record takes
    /// the slot before the socket's close reaches the caller.
    /// `accepts` counts connections, `stops` the stop requests read;
    /// `halt` releases the parked successor's hold.
    fn proving_bound_close_then_recordless_handoff(
        root: &Path,
        peer_key: &str,
    ) -> (
        u16,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        let halt = Arc::new(AtomicBool::new(false));
        let handle = thread::spawn({
            let root = root.to_path_buf();
            let peer_key = peer_key.to_owned();
            let accepts = Arc::clone(&accepts);
            let stops = Arc::clone(&stops);
            let halt = Arc::clone(&halt);
            move || {
                let mut listener = Some(listener);
                let mut lease = Some(hold_lease_as(
                    &root,
                    &"a".repeat(32),
                    &fixture_endpoint(port),
                ));
                let mut successor: Option<fs::File> = None;
                for index in 0..2 {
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
                    if index == 0 {
                        // The pinning proof: a single reply over a
                        // socket the proof itself closes.
                        let _ = write!(
                            stream,
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{proof}",
                            proof.len()
                        );
                        continue;
                    }
                    // The bound exchange: the proof keeps the socket
                    // open for exactly the request it was proven for.
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n{proof}",
                        proof.len()
                    );
                    // The stop request arrives on the proven socket;
                    // the peer exits with it unanswered — the crash
                    // leaves its record behind and a recordless
                    // successor's bare hold keeps the slot contended,
                    // all before the socket's close reaches the caller.
                    let Some(stop_request) = read_request_head(&mut stream) else {
                        break;
                    };
                    assert!(
                        stop_request.starts_with("POST /control/stop "),
                        "the bound follow-up is the stop request"
                    );
                    stops.fetch_add(1, Ordering::SeqCst);
                    drop(listener.take());
                    let mut lease = lease.take().expect("bound lease");
                    let holder = lease.holder.take();
                    let service = lease.service.take();
                    std::mem::forget(lease);
                    drop(holder);
                    drop(service);
                    // The recordless successor: a bare slot hold — no
                    // record lease, no record, no publication.
                    successor = Some(hold_lease(&root));
                    drop(stream);
                }
                while !halt.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(5));
                }
                drop(successor);
            }
        });
        (port, accepts, stops, halt, handle)
    }

    /// A recordless peer whose first follow-up can only ever time out:
    /// it answers the pin and bound proofs with `connection: close` —
    /// the upgrade verdict a generation that predates bound exchanges
    /// leaves — holds the follow-up challenge's socket silent past the
    /// proof's own bound while it still holds the lease, then exits
    /// with the port while a successor that keeps no holder record
    /// takes the slot on a bare hold and never publishes. `accepts`
    /// counts connections; `halt` releases the successor's hold.
    fn proving_stall_then_recordless_handoff(
        root: &Path,
        peer_key: &str,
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
                // A bare hold: the pinned peer predates holder records,
                // so its slot reads the same `Unknown` the recordless
                // successor's claim later will.
                let mut lease = Some(hold_lease(&root));
                let mut successor: Option<fs::File> = None;
                for index in 0..3 {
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
                    if index == 2 {
                        // The first follow-up: the socket stays held
                        // and silent past the proof's own bound — a
                        // live holder whose challenge only ever times
                        // out — then the peer exits with the port.
                        thread::sleep(Duration::from_secs(4));
                        // The slot changes hands before the stalled
                        // socket closes: the recordless successor's
                        // bare hold is already in place when the close
                        // reaches the caller, and it stays held until
                        // the test releases it — so no probe can ever
                        // sample the slot between owners.
                        drop(lease.take());
                        successor = Some(hold_lease(&root));
                        drop(listener.take());
                        drop(stream);
                        break;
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
                drop(successor);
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
    /// under the marker — and the record ownership lease a
    /// record-protocol holder keeps: the lease names `generation` at
    /// `endpoint`, so probes can bind the holder to the document it
    /// answers for.
    fn hold_lease_as(root: &Path, generation: &str, endpoint: &str) -> ServiceLease {
        let lease = hold_lease(root);
        let holder = holder_lease(root).expect("record lease");
        declare_lease_holder(root, generation, endpoint).expect("declare the holder");
        ServiceLease {
            root: root.to_path_buf(),
            service: Some(lease),
            holder: Some(holder),
        }
    }

    /// `hold_lease` plus the claiming record a fresh claimant writes the
    /// moment it wins the slot: the lease is owned, but the holder has
    /// not yet declared the generation it will publish.
    fn hold_lease_claiming(root: &Path) -> ServiceLease {
        hold_lease_as(root, "-", "")
    }

    /// The endpoint a fixture document on `port` publishes.
    fn fixture_endpoint(port: u16) -> String {
        format!("http://127.0.0.1:{port}/mcp")
    }

    /// A failed try-lock is contention only when the OS error proves it:
    /// every other lock error determines nothing, so the evidence probe
    /// reports an undetermined holder — never the unrecorded one a
    /// verdict could land on.
    #[test]
    fn an_unverified_lock_error_is_inconclusive() {
        assert!(
            matches!(
                service_slot_evidence(Ok(())),
                Some(transport::HolderEvidence::Free)
            ),
            "a granted try-lock proves the slot free"
        );
        assert!(
            service_slot_evidence(Err(fs2::lock_contended_error())).is_none(),
            "verified contention keeps the probe on the held path"
        );
        assert!(
            matches!(
                service_slot_evidence(Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "not contention"
                ))),
                Some(transport::HolderEvidence::Inconclusive)
            ),
            "a non-contention lock error is inconclusive, not an unrecorded holder"
        );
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
        assert_eq!(value.label(), "stopped");
        assert_eq!(
            stops_b.load(Ordering::SeqCst),
            0,
            "the pending stop was never redirected at the successor"
        );

        drop(lease);
        halt_a.store(true, Ordering::SeqCst);
        halt_b.store(true, Ordering::SeqCst);
        server_a.join().expect("initial fixture");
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
        assert_eq!(value.label(), "stopped");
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
        assert_eq!(value.label(), "stopped");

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
        assert_eq!(value.label(), "stopped");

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
        assert_eq!(value.label(), "stopped");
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
        assert_eq!(value.label(), "stopped");

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A document on the previous contract under a held lease is a
    /// definitive verdict, not a wait: the holder never republishes a
    /// document this binary can admit, and a previous-contract boundary
    /// cannot prove itself on a connection, so the verdict is the
    /// credential-free unverified peer — the operator is told to stop
    /// the peer with the binary that started it — and no credential
    /// crosses while it decides.
    #[test]
    fn a_pre_upgrade_document_fails_stop_with_direction() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-foreign");
        let (port, _accepts, bearers, halt, server) = legacy_boundary(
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
            error.to_string().starts_with("flr_service_peer_unverified"),
            "an unprovable peer earns the unverified direction, never the credential"
        );
        assert_eq!(
            bearers.load(Ordering::SeqCst),
            0,
            "the document's bearer never crossed to the unprovable peer"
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
        assert_eq!(value.label(), "stopped");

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
        // record keeps naming the document's own generation across every
        // subcase.
        let generation = "a".repeat(32);
        let lease = hold_lease_as(&root, &generation, &fixture_endpoint(0));
        let bind = |port: u16| {
            declare_lease_holder(&root, &generation, &fixture_endpoint(port)).expect("bind");
        };
        let dead_port = {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().expect("address").port();
            drop(listener);
            port
        };
        publish_legacy(&root, dead_port);
        bind(dead_port);
        assert!(
            !foreign_holder_live(),
            "a dead endpoint marks the document a stale leftover"
        );

        // The endpoint answers this contract's peer proof for a key the
        // document does not carry: a compatible holder already serving
        // but not yet republished.
        let (port, _stops, halt, server) = proving_service(&"c".repeat(64), "202 Accepted");
        publish_legacy(&root, port);
        bind(port);
        assert!(
            !foreign_holder_live(),
            "an endpoint proving this contract is a starting holder, not a foreign one"
        );

        // An unrelated listener reusing the port answers but owns
        // nothing the document names — indeterminate, never a verdict.
        let (refuse_port, halt_refuse, server_refuse) = fixed_reply("404 Not Found");
        publish_legacy(&root, refuse_port);
        bind(refuse_port);
        assert!(
            !foreign_holder_live(),
            "an inconclusive reply is indeterminate, not a foreign verdict"
        );
        let (squat_port, _accepts, halt_squat, server_squat) = silent_squatter();
        publish_legacy(&root, squat_port);
        bind(squat_port);
        assert!(
            !foreign_holder_live(),
            "an unanswered probe is indeterminate, not a foreign verdict"
        );

        // A boundary speaking the pre-proof signature — whatever its
        // bearer gate admits — can never prove it published the
        // document: the verdict is the unverified peer and no credential
        // ever crosses to it.
        let (mimic_port, _accepts_mimic, bearers_mimic, halt_mimic, server_mimic) =
            legacy_boundary(Duration::ZERO, CredentialGate::AnyBearer, "204 No Content");
        publish_legacy(&root, mimic_port);
        bind(mimic_port);
        assert!(
            matches!(foreign_document_verdict(), ForeignVerdict::Unverified),
            "a mimic of the signature is an unverified peer, never the document's owner"
        );
        assert_eq!(
            bearers_mimic.load(Ordering::SeqCst),
            0,
            "no credential crossed to the unverified peer"
        );

        let (format_port, _accepts_format, bearers_format, halt_format, server_format) =
            legacy_boundary(Duration::ZERO, CredentialGate::Format, "204 No Content");
        publish_legacy(&root, format_port);
        bind(format_port);
        assert!(
            matches!(foreign_document_verdict(), ForeignVerdict::Unverified),
            "a gate that knows the credential's shape is still an unverified peer"
        );
        assert_eq!(
            bearers_format.load(Ordering::SeqCst),
            0,
            "the probe never sent the bearer or a control to prove the gate"
        );

        // So is a compatible boundary that admits a stranger's token
        // but not the document's: it owns a different publication — but
        // it still cannot prove that on any connection.
        let (stranger_port, _accepts_stranger, bearers_stranger, halt_stranger, server_stranger) =
            legacy_boundary(
                Duration::ZERO,
                CredentialGate::Exact("e".repeat(64)),
                "204 No Content",
            );
        publish_legacy(&root, stranger_port);
        bind(stranger_port);
        assert!(
            matches!(foreign_document_verdict(), ForeignVerdict::Unverified),
            "a boundary that cannot prove the document is the unverified peer"
        );
        assert_eq!(
            bearers_stranger.load(Ordering::SeqCst),
            0,
            "no credential crossed"
        );

        // The same holds for the boundary holding the document's own
        // credential: the pre-proof signature alone never earns the
        // upgrade verdict — only a peer key can prove the holder.
        let (legacy_port, _accepts_legacy, bearers_legacy, halt_legacy, server_legacy) =
            legacy_boundary(
                Duration::ZERO,
                CredentialGate::Exact(legacy_bearer()),
                "204 No Content",
            );
        publish_legacy(&root, legacy_port);
        bind(legacy_port);
        assert!(
            matches!(foreign_document_verdict(), ForeignVerdict::Unverified),
            "a pre-proof boundary is reported unverified, never upgraded on credentials"
        );
        assert_eq!(
            bearers_legacy.load(Ordering::SeqCst),
            0,
            "the document's own bearer never crossed"
        );

        drop(lease);
        halt.store(true, Ordering::SeqCst);
        halt_refuse.store(true, Ordering::SeqCst);
        halt_squat.store(true, Ordering::SeqCst);
        halt_mimic.store(true, Ordering::SeqCst);
        halt_format.store(true, Ordering::SeqCst);
        halt_stranger.store(true, Ordering::SeqCst);
        halt_legacy.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        server_refuse.join().expect("fixture server");
        server_squat.join().expect("fixture server");
        server_mimic.join().expect("fixture server");
        server_format.join().expect("fixture server");
        server_stranger.join().expect("fixture server");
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
        declare_lease_holder(&root, &"f".repeat(32), &fixture_endpoint(port))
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
        let (port, accepts, halt, server) = proving_handoff_then_exit(&root, &peer_key, 2, false);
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

    /// Turnover inside the verdict's own final exchange: the proved
    /// publisher answers the last challenge and is already gone — a
    /// record-protocol successor holds the slot with its claiming
    /// record — when the buffered reply arrives. The document and the
    /// held lease alone must not mint the upgrade verdict: the
    /// revalidation after the final proof finds the holder record has
    /// moved to another claimant, and the departed publisher's last
    /// answer is not a verdict.
    #[test]
    fn a_verdict_dies_when_the_holder_changes_during_the_final_proof() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-final-handoff");
        let peer_key = "c".repeat(64);
        // Answers all three proofs as the document's generation; the
        // slot changes hands to a declaring successor under the last
        // answer — the probe's closing revalidation window.
        let (port, accepts, halt, server) = proving_handoff_then_exit(&root, &peer_key, 3, true);
        publish_oversized_keyed(&root, port);
        assert!(
            !foreign_holder_live(),
            "a record-era successor's claim ends the departed publisher's verdict"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            3,
            "the handoff landed inside the final generation proof"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The closing revalidation must not accept a released lease: the
    /// bound publisher proves the document under its record, then every
    /// hold — slot and record lease — ends as its last answer leaves.
    /// A bare held check earlier in the chain passed while the holder
    /// was still there; the verdict is owed only to a holder still
    /// present at the end, and a freed slot is not one.
    #[test]
    fn a_verdict_dies_when_the_bound_holder_exits_after_the_final_check() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-bound-exit");
        let peer_key = "c".repeat(64);
        // Answers all three proofs under the bound record; the slot
        // and the record lease die with the last answer.
        let (port, accepts, halt, server) =
            proving_bound_handoff_then_exit(&root, &peer_key, 3, false, false);
        publish_oversized_keyed(&root, port);
        assert!(
            !foreign_holder_live(),
            "a verdict that outlives its bound holder's lease is not a verdict"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            3,
            "all three proofs were answered before the bound holder exited"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A bound publisher succeeded by a pre-record claimant: the slot
    /// stays contended the whole time — every held check passes — but
    /// the record lease dies with the publisher, so the leftover record
    /// is residue and the closing evidence reads an unrecorded hold
    /// where a bound one stood. A generation the record once bound must
    /// remain bound: decayed evidence is not ownership.
    #[test]
    fn a_verdict_dies_when_the_bound_holder_yields_to_a_bare_successor() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-bound-bare-successor");
        let peer_key = "c".repeat(64);
        // Answers all three proofs under the bound record; the slot
        // changes hands to a recordless holder under the last answer.
        let (port, accepts, halt, server) =
            proving_bound_handoff_then_exit(&root, &peer_key, 3, true, false);
        publish_oversized_keyed(&root, port);
        assert!(
            !foreign_holder_live(),
            "a bound holder that decays to an unrecorded one is not the verdict's owner"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            3,
            "the handoff landed inside the final generation proof"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The same handoff through a crash instead of a clean exit: no
    /// teardown invalidates the record, so the leftover still compares
    /// equal to the bytes the proof ran on — but the closing
    /// observation is the probe that finds the record lease free, and
    /// reclaiming the record the proof used is itself proof the
    /// publisher is gone. The buffered last answer mints no verdict.
    #[test]
    fn a_departed_publishers_leftover_record_mints_no_verdict() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-bound-crash");
        let peer_key = "c".repeat(64);
        // Answers all three proofs under the bound record; the
        // publisher crashes under the last answer — its record left
        // behind — while a recordless successor keeps the slot
        // contended.
        let (port, accepts, halt, server) =
            proving_bound_handoff_then_exit(&root, &peer_key, 3, true, true);
        publish_oversized_keyed(&root, port);
        assert!(
            !foreign_holder_live(),
            "a record the closing observation reclaims is a departed publisher's, never a verdict's"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            3,
            "the crash landed inside the final generation proof"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The interval between a bound holder's two releases: the record
    /// is invalidated under the marker while both leases are still held,
    /// so a pre-record successor that grabs the service slot while the
    /// departed holder's record lease still looks contended finds no
    /// record to bind — the slot it owns can never carry the departed
    /// publisher's document into a verdict.
    #[test]
    fn a_successor_in_the_release_gap_inherits_no_verdict() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-release-gap");
        let peer_key = "c".repeat(64);
        // Answers the document's proof exactly once — the single
        // connection the verdict probe needs before the evidence
        // rejects it.
        let (port, accepts, server) = proving_service_then_exit(&peer_key, 1);
        publish_oversized_keyed(&root, port);
        // The bound holder: slot, record lease, and a record naming the
        // document's own generation and endpoint.
        let lease = hold_lease_as(&root, &"a".repeat(32), &fixture_endpoint(port));

        // The teardown waits on the marker before anything releases:
        // while a transition holds it, the record still binds and both
        // leases stay held — the erasure is not raced.
        let marker = maintenance_marker(&root).expect("the marker is free");
        let teardown = thread::spawn(move || drop(lease));
        thread::sleep(Duration::from_millis(150));
        assert!(
            !teardown.is_finished(),
            "the teardown invalidates the record under the marker first"
        );
        assert!(
            root.join(HOLDER_RECORD_FILE).exists(),
            "the record still binds while the teardown waits on the marker"
        );
        drop(marker);
        teardown.join().expect("teardown thread");
        assert!(
            !root.join(HOLDER_RECORD_FILE).exists(),
            "the record is invalidated before the service slot releases"
        );

        // The release interval, held open: the successor already owns
        // the slot while a record lease still reads contended — and no
        // record exists to bind the slot to the document. A live writer
        // always has its record under the marker, so the lingering
        // recordless hold reads as a failed evidence state, never a
        // binding and never a publication window.
        let _successor = hold_lease(&root);
        let _record_hold = holder_lease(&root).expect("record lease");
        assert!(
            matches!(
                service_lease_evidence(Some("a".repeat(32).as_str()), &fixture_endpoint(port)),
                transport::HolderEvidence::Inconclusive
            ),
            "a held record lease with no record is failed evidence, not a binding"
        );
        assert!(
            !foreign_holder_live(),
            "the departed publisher's answered proof mints no verdict on the successor's slot"
        );
        server.join().expect("fixture server");
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "the endpoint did prove the document before the verdict died"
        );

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A record is evidence only while a live owner holds the record
    /// lease: a crashed holder's leftover — or one a pre-record binary
    /// inherited with the slot — names a generation nobody owns, and a
    /// leftover that happens to name the document's own generation is
    /// just as dead. The probe erases the residue, reports the
    /// unverified peer, and no credential ever crosses.
    #[test]
    fn a_leftover_record_binds_no_holder() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-leftover-record");
        let (port, _accepts, bearers, halt, server) = legacy_boundary(
            Duration::ZERO,
            CredentialGate::Exact(legacy_bearer()),
            "204 No Content",
        );
        publish_legacy(&root, port);
        // The rollback: a holder that predates records claims the slot
        // — a bare service lock — while a crashed generation's record
        // still sits in the state root.
        let lease = hold_lease(&root);
        let record = |generation: &str, endpoint: &str| {
            private_state::atomic_write_private_text_bounded(
                &root.join(HOLDER_RECORD_FILE),
                &format!("{LEASE_RECORD_VERSION}\n{generation}\n{endpoint}\n"),
                4 * 1024,
            )
            .expect("leftover record");
        };
        record(&"d".repeat(32), &fixture_endpoint(9));
        assert!(
            matches!(foreign_document_verdict(), ForeignVerdict::Unverified),
            "a record no live owner holds is residue, not evidence"
        );
        assert!(
            !root.join(HOLDER_RECORD_FILE).exists(),
            "the dead holder's leftover record is reclaimed"
        );

        // Even a leftover naming the document's own generation and
        // endpoint binds nobody: the record lease is free, so the
        // record is nobody's — the peer is still unverified and still
        // sees no credential.
        record(&"a".repeat(32), &fixture_endpoint(port));
        assert!(
            matches!(foreign_document_verdict(), ForeignVerdict::Unverified),
            "a leftover record cannot bind a holder that holds no record lease"
        );
        assert!(
            !root.join(HOLDER_RECORD_FILE).exists(),
            "the forged-binding leftover is reclaimed too"
        );
        assert_eq!(
            bearers.load(Ordering::SeqCst),
            0,
            "no credential ever crossed to the unverified peer"
        );

        drop(lease);
        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A marker that cannot be taken is not contention: a state root
    /// whose `housekeeping.lock` cannot even be opened must fail the
    /// claim fast — a hung claim keeps the detached starter waiting on
    /// a child that can never serve — and leaves every holder record
    /// untrusted rather than silently skipped.
    #[test]
    fn a_broken_marker_fails_the_claim_fast() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("claim-marker-error");
        fs::create_dir(root.join("housekeeping.lock")).expect("marker directory");
        assert!(
            claim_service_lease(&root).is_err(),
            "a marker that cannot be opened is a permanent error, not a wait"
        );

        // The same broken marker withholds trust from every record: a
        // held lease probes as undetermined — never as the unrecorded
        // holder a verdict could land on.
        let lease = hold_lease(&root);
        assert!(
            matches!(
                service_lease_evidence(Some("a".repeat(32).as_str()), &fixture_endpoint(9)),
                transport::HolderEvidence::Inconclusive
            ),
            "no record is trusted when the marker cannot be taken"
        );
        drop(lease);

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A probe that cannot read the lease evidence is not a transition:
    /// with a live legacy holder and a marker that cannot even be
    /// opened, `service stop` and `service start` must surface the
    /// failure instead of waiting forever on a verdict that can never
    /// land — Pending is reserved for transitions that can resolve.
    #[test]
    fn a_broken_marker_fails_lifecycle_commands() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("lifecycle-broken-marker");
        let (port, _accepts, _bearers, halt, server) = legacy_boundary(
            Duration::ZERO,
            CredentialGate::Exact(legacy_bearer()),
            "204 No Content",
        );
        publish_legacy(&root, port);
        let _lease = hold_lease(&root);
        fs::create_dir(root.join("housekeeping.lock")).expect("broken marker");

        let outcome = thread::spawn(stop);
        for _ in 0..200 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let error = outcome
            .join()
            .expect("stop thread")
            .expect_err("stop cannot wait on unreadable evidence")
            .to_string();
        assert!(
            error.starts_with("flr_service_evidence_unavailable"),
            "stop surfaces the failed evidence read, got: {error}"
        );

        // The same live holder and broken marker must fail `start`
        // just as fast — before any child is spawned, and identically
        // after a spawned child dies on the same marker.
        let config = root.join("services.toml");
        fs::write(&config, b"").expect("config");
        let outcome = thread::spawn(move || start(&config));
        for _ in 0..200 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let error = outcome
            .join()
            .expect("start thread")
            .expect_err("start cannot wait on unreadable evidence")
            .to_string();
        assert!(
            error.starts_with("flr_service_evidence_unavailable"),
            "start surfaces the failed evidence read, got: {error}"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A document that is absent or unreadable is the startup window
    /// only while the state root's own evidence still reads: with the
    /// slot held and the housekeeping marker unopenable, the verdict
    /// surfaces the failed read instead of returning a transition no
    /// wait can resolve — and `service stop` answers the operator
    /// rather than waiting on a publication the broken marker can
    /// never serialize.
    #[test]
    fn a_missing_document_cannot_hide_unreadable_evidence() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-missing-document");
        let _lease = hold_lease(&root);
        fs::create_dir(root.join("housekeeping.lock")).expect("broken marker");

        assert!(
            matches!(foreign_document_verdict(), ForeignVerdict::Inconclusive),
            "an absent document does not turn unreadable evidence into a wait"
        );
        // The same answer when the file exists but cannot be read.
        fs::create_dir(root.join("discovery.json")).expect("unreadable document");
        assert!(
            matches!(foreign_document_verdict(), ForeignVerdict::Inconclusive),
            "an unreadable document does not turn unreadable evidence into a wait"
        );
        fs::remove_dir(root.join("discovery.json")).expect("remove document dir");

        // Stop surfaces the same failure instead of waiting forever on
        // a startup window that cannot resolve.
        let outcome = thread::spawn(stop);
        for _ in 0..200 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let error = outcome
            .join()
            .expect("stop thread")
            .expect_err("stop cannot wait on unreadable evidence")
            .to_string();
        assert!(
            error.starts_with("flr_service_evidence_unavailable"),
            "stop surfaces the failed evidence read, got: {error}"
        );

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A state root that cannot resolve at all — no override, no
    /// environment, no platform directory — is unavailable evidence,
    /// never a free slot: the lease helpers report it unread and the
    /// commands answer the operator with the failed read instead of
    /// reporting a stopped service on evidence nobody could see.
    #[test]
    fn an_unresolvable_state_root_is_unavailable_evidence() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let _denied = private_state::deny_state_root_resolution();

        assert_eq!(service_lease_held(), None);
        assert!(matches!(
            service_lease_evidence(None, ""),
            transport::HolderEvidence::Inconclusive
        ));
        assert!(matches!(
            closing_lease_observation(None, "", None),
            ClosingObservation::Inconclusive
        ));
        assert!(matches!(
            foreign_document_verdict(),
            ForeignVerdict::Inconclusive
        ));

        let error = stop()
            .expect_err("stop cannot report stopped on evidence nobody read")
            .to_string();
        assert!(
            error.starts_with("flr_service_evidence_unavailable"),
            "stop surfaces the failed evidence read, got: {error}"
        );
        let error = start(Path::new("services.toml"))
            .expect_err("start cannot spawn on evidence nobody read")
            .to_string();
        assert!(
            error.starts_with("flr_service_evidence_unavailable"),
            "start surfaces the failed evidence read, got: {error}"
        );
    }

    /// A peer that answers the peer challenge but closes its socket
    /// afterwards is a live older generation readiness can never
    /// accept: the document stays valid, the slot stays held, and the
    /// foreign classifier stays pending on both — so `service start`
    /// surfaces the upgrade requirement rather than spawning a child
    /// that can only die on the held lease and waiting forever.
    #[test]
    fn a_peer_that_closes_the_proven_socket_needs_upgrade() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("start-closing-peer");
        let peer_key = "c".repeat(64);
        let (port, halt, server) = proving_closing_service(&peer_key);
        publish(&root, &fixture_document(port));
        let _lease = hold_lease(&root);
        assert!(
            matches!(
                service_readiness().0,
                transport::ConnectorHealth::PeerUpgrade
            ),
            "readiness preserves the proven peer's upgrade verdict"
        );

        let config = root.join("services.toml");
        fs::write(&config, b"").expect("config");
        let outcome = thread::spawn(move || start(&config));
        for _ in 0..200 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let error = outcome
            .join()
            .expect("start thread")
            .expect_err("a closing peer must not hang the start")
            .to_string();
        assert!(
            error.starts_with("flr_service_peer_upgrade"),
            "start surfaces the upgrade requirement, got: {error}"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The closing peer's buffered reply must not outlive its own
    /// lease: a holder that proves the generation, closes the proven
    /// socket and releases the slot with its last answer leaves a free
    /// slot behind — the reply still reads `PeerUpgrade` on the wire,
    /// but the verdict is revalidated against the published document
    /// and the lease before it surfaces, so the freed slot takes the
    /// replacement attempt instead of a verdict nobody still owns.
    #[test]
    fn a_departed_closing_peer_blocks_no_replacement() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("start-departed-peer");
        let peer_key = "c".repeat(64);
        // Two proofs: the first serves the readiness probe while the
        // lease is still held; the second carries the departure — the
        // holder's lease ends before its closing answer leaves the
        // socket, so the buffered reply arrives over a freed slot.
        let (port, accepts, server) = proving_holder_then_exit(&root, &peer_key, 2);
        publish(&root, &fixture_document(port));

        let config = root.join("services.toml");
        fs::write(&config, b"").expect("config");
        let error = start(&config)
            .expect_err("the freed slot's replacement attempt fails its own way")
            .to_string();
        assert_eq!(
            error, "mcp_start_failed",
            "the freed slot took the replacement attempt, not the departed peer's verdict, got: {error}"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "both proofs were answered before the verdict was weighed"
        );

        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The closing peer's upgrade answer must not outlive the handoff
    /// either: its final proof can land after a successor claimed the
    /// slot but before the successor publishes discovery — the document
    /// unmoved, the slot still reading held — yet the claiming record
    /// names another holder, so the buffered reply is the departed
    /// peer's, never a verdict on the successor's window. Start takes
    /// the ordinary replacement path and reports the spawned child's
    /// own outcome, not the departed peer's upgrade requirement.
    #[test]
    fn a_departed_closing_peers_upgrade_dies_with_the_handoff() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("start-departed-handoff");
        let peer_key = "c".repeat(64);
        // Two proofs: the first serves the readiness probe while the
        // old holder still owns the slot; the second carries the
        // handoff — a record-protocol successor's claiming record owns
        // the slot by the time the closing answer lands.
        let (port, accepts, halt, server) = proving_handoff_then_exit(&root, &peer_key, 2, true);
        publish(&root, &fixture_document(port));

        let config = root.join("services.toml");
        fs::write(&config, b"").expect("config");
        let outcome = thread::spawn(move || start(&config));
        for _ in 0..200 {
            if accepts.load(Ordering::SeqCst) >= 2 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "both proofs were answered before the verdict was weighed"
        );
        // The successor's own claim resolves as every started claim
        // must: the freed slot ends the pending publication window.
        halt.store(true, Ordering::SeqCst);
        let error = outcome
            .join()
            .expect("start thread")
            .expect_err("the freed slot took the replacement attempt")
            .to_string();
        assert_eq!(
            error, "mcp_start_failed",
            "the departed peer's upgrade verdict minted nothing on the successor's slot, got: {error}"
        );

        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// Contention with no live record writer is an anonymous hold no
    /// start can wait out: the peer declares nothing a probe can bind
    /// and publishes nothing a caller admits — exactly the recordless
    /// successor a pinned stop can hand the slot to before `reload`
    /// enters `start`. The spawned child spends its own claim window on
    /// the same contended slot first, and the unverified-peer verdict
    /// surfaces once the child dies on the hold instead of waiting
    /// forever on a publication that never comes.
    #[test]
    fn an_unrecorded_holder_fails_start_as_an_unverified_peer() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("start-unverified-peer");
        // A bare hold: the slot is owned and nothing names the owner —
        // no record lease, no record, no publication.
        let _lease = hold_lease(&root);

        let config = root.join("services.toml");
        fs::write(&config, b"").expect("config");
        let outcome = thread::spawn(move || start(&config));
        for _ in 0..200 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let error = outcome
            .join()
            .expect("start thread")
            .expect_err("the anonymous hold must not hang the start")
            .to_string();
        assert_eq!(
            error,
            peer_unverified_error().to_string(),
            "the anonymous hold reports the unverified peer"
        );

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The anonymous hold a probe reports — a bare lease with no live
    /// record writer — is also what a concurrent liveness probe or an
    /// unmarked cleanup briefly takes: the evidence cannot tell a
    /// permanent squatter from a hold about to release, so no verdict
    /// is owed before the claim's own retry window arbitrates them. A
    /// recordless hold that releases inside the window takes the
    /// ordinary claim; only one still standing when the window ends —
    /// the persistent hold the start test above keeps — reports the
    /// unverified peer.
    #[test]
    fn a_transient_anonymous_hold_is_waited_out_by_the_claim() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("claim-transient-anonymous");
        // The transient anonymous hold: the slot owned with nothing
        // naming the owner — a liveness probe's or unmarked cleanup's
        // shape, released well inside the claim's absorption window.
        let probe = hold_lease(&root);
        let claim_root = root.clone();
        let claim = thread::spawn(move || claim_service_lease(&claim_root));
        thread::sleep(Duration::from_millis(200));
        drop(probe);
        let claimed = claim.join().expect("claim thread");
        assert!(
            claimed.is_ok(),
            "the claim waits a transient anonymous hold out instead of dying on it"
        );

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A holder record a live writer owns but no reader can admit — an
    /// incompatible version or a truncated write — is unavailable
    /// evidence, never a successor's pre-publication window: the peer
    /// keeps serving its incompatible document and the malformed record
    /// is never rewritten, so the lease probe, the verdict and both
    /// commands surface the failed read instead of waiting on a
    /// publication that cannot arrive.
    #[test]
    fn a_malformed_holder_record_is_unavailable_evidence() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-malformed-record");
        // The live peer that keeps serving the incompatible document —
        // indistinguishable from the real boundary — while its record
        // under the held record lease is bytes no reader admits.
        let (port, _accepts, _bearers, halt, server) = legacy_boundary(
            Duration::ZERO,
            CredentialGate::Exact(legacy_bearer()),
            "204 No Content",
        );
        publish_legacy(&root, port);
        let _lease = hold_lease(&root);
        let _record = holder_lease(&root).expect("record lease");
        fs::write(root.join(HOLDER_RECORD_FILE), b"flr.holder.v9\n").expect("malformed record");

        assert!(
            matches!(
                service_lease_evidence(Some("a".repeat(32).as_str()), &fixture_endpoint(port)),
                transport::HolderEvidence::Inconclusive
            ),
            "a malformed record under a live writer is inconclusive, not a successor's window"
        );
        assert!(
            matches!(foreign_document_verdict(), ForeignVerdict::Inconclusive),
            "the verdict surfaces the unreadable record, not a pending wait"
        );

        let outcome = thread::spawn(stop);
        for _ in 0..200 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let error = outcome
            .join()
            .expect("stop thread")
            .expect_err("stop cannot wait on a malformed record")
            .to_string();
        assert!(
            error.starts_with("flr_service_evidence_unavailable"),
            "stop surfaces the failed evidence read, got: {error}"
        );

        // `start` answers the same failure before any child is spawned.
        let config = root.join("services.toml");
        fs::write(&config, b"").expect("config");
        let error = start(&config)
            .expect_err("start cannot wait on a malformed record")
            .to_string();
        assert!(
            error.starts_with("flr_service_evidence_unavailable"),
            "start surfaces the failed evidence read, got: {error}"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The record is complete or it is no record at all: a v1 record
    /// truncated mid-endpoint used to read as another serving holder —
    /// bytes a live writer under the held record lease owns and will
    /// never repair — so both commands waited on a declaration that
    /// could never land. Only the writer's exact shape is a record now:
    /// truncation at any point, or bytes appended past it, is malformed
    /// and reports inconclusive evidence.
    #[test]
    fn a_truncated_holder_record_is_inconclusive_evidence() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-truncated-record");
        let generation = "a".repeat(32);
        let endpoint = fixture_endpoint(9);

        // The parser admits only the writer's exact three-line shape:
        // truncation at any point, a claiming record carrying an
        // endpoint, bytes past the record — or fields no writer emits —
        // are all malformed.
        assert!(matches!(
            lease_holder_record(&format!(
                "{LEASE_RECORD_VERSION}\n{generation}\n{endpoint}\n"
            )),
            HolderRecord::Serving { .. }
        ));
        assert!(matches!(
            lease_holder_record(&format!("{LEASE_RECORD_VERSION}\n-\n\n")),
            HolderRecord::Claiming
        ));
        for bytes in [
            format!("{LEASE_RECORD_VERSION}\n{generation}\nhttp://127.0.0.1:"),
            format!("{LEASE_RECORD_VERSION}\n{generation}\n"),
            format!("{LEASE_RECORD_VERSION}\n{}", &generation[..8]),
            format!("{LEASE_RECORD_VERSION}\n"),
            format!("{LEASE_RECORD_VERSION}\n-\n"),
            format!("{LEASE_RECORD_VERSION}\n-\n{endpoint}\n"),
            format!("{LEASE_RECORD_VERSION}\n{generation}\n{endpoint}\nextra\n"),
            format!("{LEASE_RECORD_VERSION}\n{generation}\n{endpoint}"),
            // Correctly terminated lines whose fields are not the
            // writer's shape: a generation no mint produces and
            // endpoints no publication names — a successor's window
            // only looks like another holder while these still parse.
            format!("{LEASE_RECORD_VERSION}\n{}\n{endpoint}\n", &generation[..8]),
            format!(
                "{LEASE_RECORD_VERSION}\n{}\n{endpoint}\n",
                generation.to_uppercase()
            ),
            format!("{LEASE_RECORD_VERSION}\n{generation}\nnot-an-endpoint\n"),
            format!("{LEASE_RECORD_VERSION}\n{generation}\nhttp://127.0.0.1:080/mcp\n"),
            format!("{LEASE_RECORD_VERSION}\n{generation}\nhttp://127.0.0.1:0/mcp\n"),
            format!("{LEASE_RECORD_VERSION}\n{generation}\nhttp://127.0.0.1:70000/mcp\n"),
        ] {
            assert!(
                matches!(lease_holder_record(&bytes), HolderRecord::Malformed),
                "bytes outside the writer's shape are no record: {bytes:?}"
            );
        }

        // End to end: the truncated record a live writer owns under the
        // held record lease is inconclusive evidence, never another
        // holder's declaration a wait can outlive.
        let _lease = hold_lease(&root);
        let _record = holder_lease(&root).expect("record lease");
        fs::write(
            root.join(HOLDER_RECORD_FILE),
            format!("{LEASE_RECORD_VERSION}\n{generation}\nhttp://127.0.0.1:"),
        )
        .expect("truncated record");
        assert!(
            matches!(
                service_lease_evidence(Some(generation.as_str()), &endpoint),
                transport::HolderEvidence::Inconclusive
            ),
            "a truncated record under a live writer is inconclusive evidence"
        );

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// An admissible document cannot hide unreadable evidence either:
    /// with a stale valid document naming a dead endpoint and a live
    /// holder keeping a record no reader admits, the foreign check
    /// would stay Pending forever — start spawning a child that can
    /// only die on the held lease and looping on it, stop probing the
    /// dead endpoint without ever reading the record. The holder
    /// evidence is consulted before either command waits again, so
    /// both surface the failed read.
    #[test]
    fn a_valid_document_cannot_hide_unreadable_holder_evidence() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("lifecycle-valid-stale");
        let dead_port = {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().expect("address").port();
            drop(listener);
            port
        };
        publish(&root, &fixture_document(dead_port));
        let _lease = hold_lease(&root);
        let _record = holder_lease(&root).expect("record lease");
        fs::write(root.join(HOLDER_RECORD_FILE), b"flr.holder.v9\n").expect("malformed record");

        assert!(
            matches!(foreign_document_verdict(), ForeignVerdict::Inconclusive),
            "an admissible document does not turn unreadable evidence into a wait"
        );

        let outcome = thread::spawn(stop);
        for _ in 0..200 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let error = outcome
            .join()
            .expect("stop thread")
            .expect_err("stop cannot probe the dead endpoint past unreadable evidence")
            .to_string();
        assert!(
            error.starts_with("flr_service_evidence_unavailable"),
            "stop surfaces the failed evidence read, got: {error}"
        );

        // `start` surfaces the same failure before a child is even
        // spawned: the foreign check reads the record, and a spawned
        // child could only die on the held lease to the same answer.
        let config = root.join("services.toml");
        fs::write(&config, b"").expect("config");
        let error = start(&config)
            .expect_err("start cannot spawn past unreadable evidence")
            .to_string();
        assert!(
            error.starts_with("flr_service_evidence_unavailable"),
            "start surfaces the failed evidence read, got: {error}"
        );

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A record is nobody's the moment its owner releases the record
    /// lease — even when the record file itself survives: teardown
    /// passes the record lease before the slot, and a probe that meets
    /// a record lease still contended while a successor already owns
    /// the slot cannot tell the departed hold from the live writer's.
    /// An anonymous lock supplies no ownership evidence, so a record
    /// under contention can never bind the slot to the document — no
    /// matter how long the departed hold outlasts.
    #[test]
    fn a_stale_record_cannot_bind_during_handoff() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-stale-handoff");
        let generation = "a".repeat(32);
        let endpoint = fixture_endpoint(9);
        // The residue an unerased teardown or an abrupt exit leaves: a
        // record still naming its departed publisher.
        write_holder_record(&root, &generation, &endpoint).expect("stale record");
        // The handoff interval, simulated: the slot already passed to a
        // pre-record successor while the departed holder's record lease
        // is still contended — and stays contended well past any
        // release window a probe might wait out.
        let departed = holder_lease(&root).expect("departed record lease");
        let _successor = hold_lease(&root);

        thread::sleep(Duration::from_millis(150));
        assert!(
            matches!(
                service_lease_evidence(Some(generation.as_str()), &endpoint),
                transport::HolderEvidence::Unknown
            ),
            "a record under an anonymous hold is unverifiable, never bound"
        );

        // Once the departed hold ends the leftover is provably residue:
        // the next probe reclaims it and still reports unrecorded.
        drop(departed);
        assert!(
            matches!(
                service_lease_evidence(Some(generation.as_str()), &endpoint),
                transport::HolderEvidence::Unknown
            ),
            "once the departed hold ends the stale record is reclaimed"
        );
        assert!(
            !root.join(HOLDER_RECORD_FILE).exists(),
            "the leftover record is reclaimed"
        );

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A record that cannot be read is not a missing record — and a
    /// missing record is not another holder's declaration. The writer
    /// publishes its claiming record before releasing the same marker
    /// the probe acquires, so under a held record lease neither an
    /// unreadable nor an absent `service.holder` is a publication
    /// window: both are inconclusive evidence a wait cannot outlive.
    #[test]
    fn a_missing_or_unreadable_record_is_inconclusive() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-unreadable-record");
        let generation = "a".repeat(32);
        let endpoint = fixture_endpoint(9);
        let _lease = hold_lease(&root);
        let _holder = holder_lease(&root).expect("record lease");

        // A record file that cannot be opened at all: the read error
        // must not collapse into an unrecorded or a different holder.
        fs::create_dir(root.join(HOLDER_RECORD_FILE)).expect("unreadable record");
        assert!(
            matches!(
                service_lease_evidence(Some(generation.as_str()), &endpoint),
                transport::HolderEvidence::Inconclusive
            ),
            "an unreadable holder record is inconclusive evidence"
        );
        fs::remove_dir(root.join(HOLDER_RECORD_FILE)).expect("remove record dir");
        assert!(
            matches!(
                service_lease_evidence(Some(generation.as_str()), &endpoint),
                transport::HolderEvidence::Inconclusive
            ),
            "an absent record under a held record lease is inconclusive evidence"
        );

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The endpoint's answer can never suppress a broken state root: a
    /// port nobody answers on skips the holder callback entirely, so a
    /// marker that cannot be taken is inconclusive evidence checked on
    /// its own — never a pending wait.
    #[test]
    fn a_dead_endpoint_cannot_hide_unreadable_evidence() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("foreign-dead-endpoint");
        let dead_port = {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().expect("address").port();
            drop(listener);
            port
        };
        publish_legacy(&root, dead_port);
        let _lease = hold_lease(&root);
        fs::create_dir(root.join("housekeeping.lock")).expect("broken marker");

        assert!(
            matches!(foreign_document_verdict(), ForeignVerdict::Inconclusive),
            "unreadable lease evidence surfaces without an endpoint reply"
        );

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A slot that cannot be read is not a free slot: with a live
    /// foreign boundary answering, `service stop` must surface the
    /// evidence failure instead of reporting the service stopped while
    /// a holder it cannot see keeps running.
    #[test]
    fn an_unreadable_service_slot_never_reports_stopped() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-broken-slot");
        let (port, _accepts, _bearers, halt, server) = legacy_boundary(
            Duration::ZERO,
            CredentialGate::Exact(legacy_bearer()),
            "204 No Content",
        );
        publish_legacy(&root, port);
        fs::create_dir(root.join("service.lock")).expect("unreadable slot");

        let outcome = thread::spawn(stop);
        for _ in 0..200 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let error = outcome
            .join()
            .expect("stop thread")
            .expect_err("stop cannot succeed on unreadable slot evidence")
            .to_string();
        assert!(
            error.starts_with("flr_service_evidence_unavailable"),
            "stop surfaces the failed slot read, got: {error}"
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
        let housekeeping = housekeeping_lease(&root)
            .expect("marker io")
            .expect("the marker is free");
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
        let housekeeping = housekeeping_lease(&root)
            .expect("marker io")
            .expect("the marker is free");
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
            fs::read_to_string(root.join("service.holder")).expect("holder record"),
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
        assert!(
            !root.join("service.holder").exists(),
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
        assert_eq!(value.label(), "stopped");
        assert!(
            !root.join("discovery.json").exists(),
            "the stale foreign document was reclaimed"
        );

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A blocked reply wait watches the holder evidence too, not only
    /// the lease and the document: if the record becomes missing,
    /// malformed or unreadable while the peer holds the proven socket
    /// open, the wait ends on the failed read instead of parking
    /// forever — the healthy drain keeps its unbounded window only
    /// while the evidence still reads.
    #[test]
    fn a_blocked_stop_surfaces_unreadable_holder_evidence() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-blocked-evidence");
        let peer_key = "c".repeat(64);
        // Proves on a kept-open connection, sees the stop request on
        // that same socket, then holds it without answering — a drain
        // that never finishes.
        let (port, stops, halt, server) =
            proving_service_with(&peer_key, |_| ("202 Accepted".to_owned(), true));
        publish(&root, &fixture_document(port));
        let _lease = hold_lease_as(&root, &"a".repeat(32), &fixture_endpoint(port));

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
            "a live generation's silent drain waits while the evidence reads"
        );

        // The record the bound writer owns becomes bytes no reader
        // admits while the slot and the document stand still: the
        // reply wait's evidence leg must end it.
        fs::write(root.join(HOLDER_RECORD_FILE), b"flr.holder.v9\n").expect("malformed record");
        for _ in 0..400 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            outcome.is_finished(),
            "unreadable holder evidence must end the blocked reply wait"
        );
        let error = outcome
            .join()
            .expect("stop thread")
            .expect_err("stop cannot wait on evidence nobody can read")
            .to_string();
        assert!(
            error.starts_with("flr_service_evidence_unavailable"),
            "stop surfaces the failed evidence read, got: {error}"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The closing-socket peer's upgrade verdict must not outlive the
    /// handoff: its buffered proof can land after the peer released the
    /// slot and a successor claimed it — the claiming record names the
    /// new holder, so the pending stop completes on the confirmed
    /// handoff instead of reporting an upgrade nobody still owns.
    #[test]
    fn a_departed_peers_upgrade_completes_the_pinned_stop() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-departed-upgrade");
        let peer_key = "c".repeat(64);
        // Answers the generation proof but closes the proven socket —
        // the buffered answer the departed peer leaves on the port
        // while the slot already belongs to a claiming successor.
        let (port, halt, server) = proving_closing_service(&peer_key);
        publish(&root, &fixture_document(port));
        let _successor = hold_lease_claiming(&root);

        let value = stop().expect("the confirmed handoff completes the pinned stop");
        assert_eq!(value.label(), "stopped");

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The same proof keeps its verdict while the peer it ran on still
    /// holds the state root: document unmoved, slot held, and the
    /// holder record still naming the pinned generation — the upgrade
    /// requirement surfaces exactly as before.
    #[test]
    fn a_bound_closing_peers_upgrade_still_surfaces() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-bound-upgrade");
        let peer_key = "c".repeat(64);
        let (port, halt, server) = proving_closing_service(&peer_key);
        publish(&root, &fixture_document(port));
        let _lease = hold_lease_as(&root, &"a".repeat(32), &fixture_endpoint(port));

        let error = stop()
            .expect_err("a closing peer still holding the root keeps its verdict")
            .to_string();
        assert_eq!(error, "mcp_stop_peer_upgrade");

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The acknowledged stop's drain ends on the successor's claim, not
    /// its publication: the stopped generation's slot is the
    /// successor's while discovery still names the pinned document —
    /// the claiming record already establishes the handoff, so waiting
    /// on a publication that has not happened yet would park the
    /// completed stop forever.
    #[test]
    fn an_acknowledged_stop_ends_the_drain_at_the_successors_claim() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-drain-successor");
        let peer_key = "c".repeat(64);
        let (port, stops, halt, server) = proving_service(&peer_key, "202 Accepted");
        publish(&root, &fixture_document(port));
        // The successor already owns the slot with only its claiming
        // record: discovery never advances for the drain to see.
        let _successor = hold_lease_claiming(&root);

        let value = stop().expect("the successor's claim completes the drain");
        assert_eq!(value.label(), "stopped");
        assert_eq!(
            stops.load(Ordering::SeqCst),
            1,
            "the pinned peer acknowledged the stop exactly once"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A record that goes missing or malformed under a held record
    /// lease is not a mid-proof transition: the writer publishes its
    /// record before releasing the same marker the closing observation
    /// holds, so a live writer never legitimately shows none. The
    /// observation reports inconclusive evidence — never the `Changed`
    /// that would downgrade to a wait and let `start` spawn a child
    /// against the broken state root.
    #[test]
    fn a_broken_record_under_a_live_writer_is_not_a_transition() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("closing-broken-record");
        let generation = "a".repeat(32);
        let endpoint = fixture_endpoint(9);
        let proven = format!("{LEASE_RECORD_VERSION}\n{generation}\n{endpoint}\n");
        let _lease = hold_lease(&root);
        let _record = holder_lease(&root).expect("record lease");

        // The record a live writer owns is gone entirely.
        assert!(
            matches!(
                closing_lease_observation(
                    Some(generation.as_str()),
                    &endpoint,
                    Some(proven.as_str())
                ),
                ClosingObservation::Inconclusive
            ),
            "a missing record under a live writer is inconclusive, not a transition"
        );

        // The same held lease carrying bytes no reader admits.
        fs::write(root.join(HOLDER_RECORD_FILE), b"flr.holder.v9\n").expect("malformed record");
        assert!(
            matches!(
                closing_lease_observation(
                    Some(generation.as_str()),
                    &endpoint,
                    Some(proven.as_str())
                ),
                ClosingObservation::Inconclusive
            ),
            "a malformed record under a live writer is inconclusive, not a transition"
        );

        // The declaration the proof ran on is still the consistent
        // case, and a record naming another claimant is still a real
        // transition — only the failed states moved.
        write_holder_record(&root, &generation, &endpoint).expect("serving record");
        assert!(
            matches!(
                closing_lease_observation(
                    Some(generation.as_str()),
                    &endpoint,
                    Some(proven.as_str())
                ),
                ClosingObservation::Consistent
            ),
            "the proven record remains the observation's consistent case"
        );
        write_holder_record(&root, &"f".repeat(32), &endpoint).expect("successor record");
        assert!(
            matches!(
                closing_lease_observation(
                    Some(generation.as_str()),
                    &endpoint,
                    Some(proven.as_str())
                ),
                ClosingObservation::Changed
            ),
            "a record naming another claimant stays a real transition"
        );

        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The pinned generation can exit with its stop still unanswered:
    /// the proven socket outlives the lease, and a successor claiming
    /// the slot before it publishes leaves nothing to wait for — the
    /// reply watch's evidence leg reads the claiming record and ends
    /// the wait, and the pending stop completes on the confirmed
    /// handoff instead of parking on a reply that cannot come.
    #[test]
    fn an_unanswered_stop_ends_at_the_successors_claim() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-unanswered-handoff");
        let peer_key = "c".repeat(64);
        // Proves on a kept-open connection, sees the stop request on
        // that same socket, then holds it without answering — the 202
        // that never leaves.
        let (port, stops, halt, server) =
            proving_service_with(&peer_key, |_| ("202 Accepted".to_owned(), true));
        publish(&root, &fixture_document(port));
        let mut lease = hold_lease_as(&root, &"a".repeat(32), &fixture_endpoint(port));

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

        // The generation dies with the reply still pending — its holds
        // end unteared-down — and a successor claims the slot, declaring
        // itself in the claiming record before publishing anything.
        let holder = lease.holder.take();
        let service = lease.service.take();
        std::mem::forget(lease);
        drop(holder);
        drop(service);
        let _successor = hold_lease_claiming(&root);

        for _ in 0..400 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            outcome.is_finished(),
            "the successor's claim must end the unanswered wait"
        );
        let value = outcome
            .join()
            .expect("stop thread")
            .expect("the confirmed handoff completes the pinned stop");
        assert_eq!(value.label(), "stopped");
        assert_eq!(
            stops.load(Ordering::SeqCst),
            1,
            "the departed endpoint was never retried"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The failed exchange resolves through the same successor claim:
    /// a refused status out of the proven peer is no cleaner evidence
    /// of a clean exit than a dead transport, and once the claiming
    /// record names another holder the pending stop ends on the
    /// handoff instead of retrying the departed endpoint forever.
    #[test]
    fn a_failed_stops_retry_ends_at_the_successors_claim() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-failed-handoff");
        let peer_key = "c".repeat(64);
        // Answers the bound exchange's proof and refuses the stop on
        // the same socket — the failed exchange the retry could
        // otherwise outlive forever.
        let (port, stops, halt, server) = proving_service(&peer_key, "503 Service Unavailable");
        publish(&root, &fixture_document(port));
        // The slot already belongs to a claiming successor — the
        // pinned document is the departed generation's leftover and
        // the successor never publishes for the retry to see.
        let _successor = hold_lease_claiming(&root);

        let value = stop().expect("the claiming record ends the retry");
        assert_eq!(value.label(), "stopped");
        assert_eq!(
            stops.load(Ordering::SeqCst),
            1,
            "the departed endpoint was retried exactly never past the claim"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The closing-socket peer's upgrade verdict must not outlive a
    /// recordless handoff either: the peer proves the document and
    /// closes the proven socket, then dies with the port while the slot
    /// passes to a successor that keeps no holder record — the
    /// anonymous hold still answers `Unknown` to the evidence probe, so
    /// the pinned peer's own liveness is the verdict's last
    /// revalidation. Its silence means the slot already changed hands,
    /// and the pending stop completes instead of minting the departed
    /// peer's verdict on a buffered proof.
    #[test]
    fn a_departed_peers_upgrade_dies_at_a_recordless_handoff() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-departed-recordless");
        let peer_key = "c".repeat(64);
        // Two proofs under the bound record: the first pins the
        // document, the second is the closing answer the departed peer
        // leaves — listener, service lease and record lease all end
        // with it (the crash leaves its record behind unerased) and a
        // successor's bare hold keeps the slot contended, never
        // publishing and never writing a record.
        let (port, accepts, halt, server) =
            proving_bound_handoff_then_exit(&root, &peer_key, 2, true, true);
        // The fixture takes its bound hold inside its own thread: wait
        // for the slot and the record to stand before the stop runs.
        for _ in 0..400 {
            if service_lease_held() == Some(true)
                && matches!(
                    service_lease_evidence(Some("a".repeat(32).as_str()), &fixture_endpoint(port)),
                    transport::HolderEvidence::Unknown
                )
            {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        publish(&root, &fixture_document(port));

        let value = stop().expect("the recordless handoff completes the pinned stop");
        assert_eq!(value.label(), "stopped");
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

    /// A follow-up challenge that never answers is not evidence the
    /// peer left: the closing-socket peer proves the pin and the bound
    /// challenge, then stalls every further challenge while it still
    /// holds the lease and serves. Before the repair the timed-out
    /// follow-up alone reported the stop; only the lease's actual
    /// release may end the wait.
    #[test]
    fn a_stalled_follow_up_challenge_reports_no_stop() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-stalled-follow-up");
        let peer_key = "c".repeat(64);
        let (port, accepts, release, halt, server) = proving_closing_then_stall(&root, &peer_key);
        // The fixture takes its bare hold inside its own thread: wait
        // for the slot to stand before the stop runs.
        for _ in 0..400 {
            if service_lease_held() == Some(true) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        publish(&root, &fixture_document(port));

        let outcome = thread::spawn(stop);
        for _ in 0..400 {
            if accepts.load(Ordering::SeqCst) >= 3 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            accepts.load(Ordering::SeqCst) >= 3,
            "the follow-up challenge reached the stalling peer"
        );
        // Outlive the proof's bound with margin: the stalled follow-up
        // expires after three seconds of silence, and the peer's lease
        // hold is the only evidence that can resolve the wait.
        thread::sleep(Duration::from_secs(5));
        assert!(
            !outcome.is_finished(),
            "a timed-out follow-up must not report the stop"
        );

        release.store(true, Ordering::SeqCst);
        for _ in 0..400 {
            if outcome.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            outcome.is_finished(),
            "the lease's own release ends the wait"
        );
        let value = outcome
            .join()
            .expect("stop thread")
            .expect("the released lease completes the stop");
        assert_eq!(value.label(), "stopped");

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The closing-socket peer's upgrade verdict must not mint on a
    /// proof that outlived its own lease: the peer answers the fresh
    /// challenge while the slot already passes to a successor writing
    /// its claiming record — discovery unmoved, the buffered proof
    /// still good. The evidence rechecked after that final proof sees
    /// the claim, so the pending stop completes on the handoff instead
    /// of reporting an upgrade nobody still owns.
    #[test]
    fn a_mid_proof_handoff_dies_the_upgrade_verdict() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-mid-proof-handoff");
        let peer_key = "c".repeat(64);
        // Three proofs over the bare hold: the pin, the bound challenge
        // that closes its socket, and the fresh re-proof — which the
        // departing peer answers as the lease passes to the claiming
        // successor, leaving discovery untouched.
        let (port, accepts, halt, server) = proving_handoff_then_exit(&root, &peer_key, 3, true);
        // The fixture takes its hold inside its own thread: wait for
        // the slot to stand before the stop runs.
        for _ in 0..400 {
            if service_lease_held() == Some(true) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        publish(&root, &fixture_document(port));

        let value = stop().expect("the mid-proof handoff completes the pinned stop");
        assert_eq!(value.label(), "stopped");
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            3,
            "the final proof ran against the departing holder"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The pinned peer can die with its stop still on the socket: the
    /// bound exchange proves, the stop request crosses, and the peer
    /// closes the connection without replying while a recordless
    /// successor takes the lease — stale discovery and the anonymous
    /// hold would otherwise retry the dead endpoint forever. The
    /// pinned peer's own record was live while it stood, so its loss
    /// ends the wait instead.
    #[test]
    fn a_closing_sockets_peer_ends_at_a_recordless_handoff() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-close-recordless");
        let peer_key = "c".repeat(64);
        let (port, accepts, stops, halt, server) =
            proving_bound_close_then_recordless_handoff(&root, &peer_key);
        // The fixture takes its bound hold inside its own thread: wait
        // for the slot and the record to stand before the stop runs.
        for _ in 0..400 {
            if declared_holder("a".repeat(32).as_str(), &fixture_endpoint(port)) == Some(true) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        publish(&root, &fixture_document(port));

        let value = stop().expect("the recordless handoff completes the pinned stop");
        assert_eq!(value.label(), "stopped");
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "the pin and the bound proof were the whole exchange"
        );
        assert_eq!(
            stops.load(Ordering::SeqCst),
            1,
            "the departed endpoint was never retried"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A timed-out first follow-up leaves the upgrade revalidation
    /// pending, not abandoned: the recordless peer proves the pin and
    /// bound challenges then closes both sockets, holds its first
    /// follow-up silent past the proof bound while its lease still
    /// stands, and exits with the port while a successor that keeps no
    /// holder record takes the slot on a bare hold — stale discovery
    /// and the anonymous `Unknown` hold answer every later exchange
    /// the same. Once the endpoint is conclusively gone, the pending
    /// revalidation's own proof ends the stop the bound retries could
    /// never reach again.
    #[test]
    fn a_timed_out_follow_up_ends_at_the_recordless_handoff() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("stop-stalled-then-recordless");
        let peer_key = "c".repeat(64);
        let (port, accepts, halt, server) = proving_stall_then_recordless_handoff(&root, &peer_key);
        // The fixture takes its bare hold inside its own thread: wait
        // for the slot to stand before the stop runs.
        for _ in 0..400 {
            if service_lease_held() == Some(true) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        publish(&root, &fixture_document(port));

        let value = stop().expect("the recordless handoff completes the pinned stop");
        assert_eq!(value.label(), "stopped");
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            3,
            "the pin, the bound proof and the stalled follow-up were the whole exchange"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// The recordless handoff a pinned stop ends on must survive into
    /// the stop result: `reload` proceeds to `start` on a plain
    /// `stopped`, and a child spawned under a successor that keeps the
    /// lease on a bare hold — no record, no publication — can never
    /// claim the slot, so the start would wait forever on a
    /// publication the recordless successor never makes. The preserved
    /// handoff fails the reload as the occupied, unverified peer
    /// instead.
    #[test]
    fn a_recordless_handoff_fails_the_reload_as_unverified() {
        let _serial = private_state::STATE_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let root = state_root("reload-recordless");
        let peer_key = "c".repeat(64);
        let (port, accepts, halt, server) = proving_stall_then_recordless_handoff(&root, &peer_key);
        // The fixture takes its bare hold inside its own thread: wait
        // for the slot to stand before the reload runs.
        for _ in 0..400 {
            if service_lease_held() == Some(true) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        publish(&root, &fixture_document(port));
        let (config_root, config) = fixture("reload-config", b"");

        let error = execute("reload", Some(&config))
            .expect_err("the occupied, unverified slot fails the reload");
        assert_eq!(
            error.to_string(),
            peer_unverified_error().to_string(),
            "the reload reports the occupied, unverified slot"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            3,
            "the pin, the bound proof and the stalled follow-up were the whole exchange"
        );

        halt.store(true, Ordering::SeqCst);
        server.join().expect("fixture server");
        private_state::clear_state_root_override();
        fs::remove_dir_all(&root).expect("cleanup");
        fs::remove_dir_all(&config_root).expect("cleanup");
    }
}
