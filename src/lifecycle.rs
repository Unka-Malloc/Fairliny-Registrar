//! Local lifecycle control for this executable, independent of the host.
//!
//! `service start` spawns the same `flr serve` entry an operator may run in
//! the foreground. The spawning side acts as credential custody: it projects
//! the caller/control/peer inventory into a closed `credential-lease`
//! handoff and passes that document over a private process-local stdin pipe.
//! The serving child rebuilds its process-bound lease from it. Starting a
//! new generation rotates the published epoch, so the previous generation's
//! lease is revoked on its next authentication decision; there is no
//! parallel file-lock lease or transport-owned token custody in this module.

use crate::config;
use crate::credentials::{
    CALLER_INVENTORY_DIGEST_ENV, HANDOFF_CHANNEL_ENV, caller_inventory_digest,
    configured_lease_duration, mint_handoff, receive_inherited_handoff,
};
use crate::state;
use crate::transport::{self, HttpService};
use anyhow::{Result, anyhow};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::Read,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};

/// The digest the launcher approved for the bytes it started.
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

fn service_readiness() -> transport::ConnectorHealth {
    let Some(document) = current() else {
        return transport::ConnectorHealth::Unavailable;
    };
    let Some((caller, _)) = document.tokens.iter().next() else {
        return transport::ConnectorHealth::Unavailable;
    };
    transport::load_connector_discovery(caller)
        .map(|discovery| transport::connector_health(&discovery))
        .unwrap_or(transport::ConnectorHealth::Unavailable)
}

fn status() -> Value {
    let running = matches!(service_readiness(), transport::ConnectorHealth::Ready);
    json!({"service":"flr","state":if running {"running"} else {"stopped"}})
}

fn stopped() -> Value {
    json!({"service":"flr","state":"stopped"})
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
    if let Some(home) = state::state_root_override() {
        args.push("--home".to_owned());
        args.push(home.to_string_lossy().into_owned());
    }
    Ok(args)
}

fn base_child_command(args: &[String]) -> Result<Command> {
    let executable = env::current_exe().map_err(|_| anyhow!("mcp_binary_unavailable"))?;
    let mut command = Command::new(executable);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(command)
}

/// Mint the credential handoff for exactly the caller set the configuration
/// admits. The parent parses the same closed configuration the child will
/// parse; if the file changes underneath the handoff, the child's inventory
/// count check fails startup closed rather than attributing a credential to
/// the wrong caller.
fn custody_handoff_document(config: &Path) -> Result<(credential_lease::HandoffDocument, String)> {
    let (application, _, _) =
        config::load_dispatcher(config).map_err(|_| anyhow!("mcp_start_failed"))?;
    let callers = application.caller_providers();
    let generation = uuid::Uuid::new_v4().to_string();
    let inventory_digest = caller_inventory_digest(&callers);
    let handoff = mint_handoff(&callers, &generation, configured_lease_duration()?)?;
    Ok((handoff.to_json()?, inventory_digest))
}

/// Spawn the serving child with the handoff document on a private stdin
/// pipe. The environment carries only the channel marker; the document
/// itself crosses memory owned by the two processes, never the filesystem.
fn spawn_serving_child(args: &[String], config: &Path) -> Result<Child> {
    use std::io::Write;
    let (document, inventory_digest) = custody_handoff_document(config)?;
    let mut command = base_child_command(args)?;
    command
        .stdin(Stdio::piped())
        .env(HANDOFF_CHANNEL_ENV, "stdin");
    // Carry a non-secret digest of the exact caller ordering the handoff
    // was minted from so a same-sized config swap during spawn cannot
    // reattribute a credential to a different caller. The serve entry
    // removes the variable before backends can inherit it.
    command.env(CALLER_INVENTORY_DIGEST_ENV, inventory_digest);
    let mut child = command.spawn().map_err(|_| anyhow!("mcp_start_failed"))?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("mcp_start_failed"))?;
    if input.write_all(document.expose_bytes()).is_err() {
        drop(input);
        let _ = child.kill();
        let _ = child.wait();
        return Err(anyhow!("mcp_start_failed"));
    }
    drop(input);
    Ok(child)
}

fn start(config: &Path) -> Result<Value> {
    if status()["state"] == "running" {
        return Ok(status());
    }
    let args = serve_args(config)?;
    let mut child = spawn_serving_child(&args, config)?;
    loop {
        if status()["state"] == "running" {
            return Ok(status());
        }
        if child.try_wait()?.is_some() {
            if status()["state"] == "running" {
                return Ok(status());
            }
            return Err(anyhow!("mcp_start_failed"));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn withdraw_if_current(document: &transport::DiscoveryDocument) {
    if let Ok(path) = transport::discovery_path_read_only() {
        transport::cleanup_discovery_generation(&path, &document.generation);
    }
}

fn endpoint_absent(document: &transport::DiscoveryDocument) -> bool {
    matches!(
        transport::service_generation_proof(&document.endpoint, &document.peer_key),
        transport::PeerProof::Absent
    )
}

fn stop() -> Result<Value> {
    // Pin the stop to the currently published generation. A proof failure or
    // closed endpoint is treated as a dead publisher and its publication is
    // withdrawn; anything still answering is asked to stop over the same
    // connection that proved the generation.
    let document = loop {
        let Some(document) = current() else {
            return Ok(stopped());
        };
        if endpoint_absent(&document) {
            withdraw_if_current(&document);
            return Ok(stopped());
        }
        let pinned_generation = document.generation.clone();
        let lost = move || current().is_none_or(|now| now.generation != pinned_generation);
        match transport::bound_control_stop(&document, &lost) {
            transport::BoundControl::Answered(202) => break document,
            // A lease-expired control credential can never authorize a stop.
            // Withdrawing the epoch publication completes the revocation the
            // lease already imposed: the process can no longer admit caller
            // traffic, so lifecycle custody reports the generation stopped.
            transport::BoundControl::Answered(401) => {
                withdraw_if_current(&document);
                return Ok(stopped());
            }
            transport::BoundControl::PeerUpgrade => {
                return Err(anyhow!("mcp_stop_peer_upgrade"));
            }
            transport::BoundControl::Answered(_)
            | transport::BoundControl::Failed
            | transport::BoundControl::Lost => {
                if endpoint_absent(&document) {
                    withdraw_if_current(&document);
                    return Ok(stopped());
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    };

    // The accepted stop answers only after the listener drained. Completion
    // is then the generation's own cleanup — discovery removed or replaced —
    // or the endpoint conclusively disappearing, in which case the pinned
    // leftover publication is withdrawn here.
    loop {
        match current() {
            None => break,
            Some(now) if now.generation != document.generation => break,
            _ => {
                if endpoint_absent(&document) {
                    withdraw_if_current(&document);
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    Ok(stopped())
}

/// The supervised entry: `flr serve --config <services.toml>` in the
/// foreground or as the detached child `service start` spawned. Consent
/// before serving — the process that answers callers is the approved
/// payload, or it does not come up at all.
pub fn serve(config: &Path) -> Result<Value> {
    check_approved_payload()?;
    let (application, definition, context_fields) = config::load_dispatcher(config)?;
    let root = state::state_root()?;
    state::ensure_private_dir(&root)?;

    let received = receive_inherited_handoff()?;
    let inventory_digest = env::var(CALLER_INVENTORY_DIGEST_ENV).ok();
    // SAFETY: this is still single-threaded process startup, so mutating
    // the environment cannot race another thread. The custody markers must
    // not leak into backend children as a stale grant.
    unsafe {
        env::remove_var(HANDOFF_CHANNEL_ENV);
        env::remove_var(CALLER_INVENTORY_DIGEST_ENV);
    }

    let callers = application.caller_providers();
    if received.is_some() {
        anyhow::ensure!(
            inventory_digest.as_deref() == Some(caller_inventory_digest(&callers).as_str()),
            "credential_lease_handoff_inventory_invalid"
        );
    }
    let (generation, handoff) = match received {
        Some(handoff) => (handoff.epoch().to_owned(), handoff),
        None => {
            let generation = uuid::Uuid::new_v4().to_string();
            let handoff = mint_handoff(&callers, &generation, configured_lease_duration()?)?;
            (generation, handoff)
        }
    };
    let service = HttpService::start_with_handoff(
        application,
        definition,
        context_fields,
        generation,
        handoff,
    )?;
    service.wait_exit();
    drop(service);
    Ok(stopped())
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
        assert!(consent_holds(&approved, Some(approved.as_str())).is_ok());
        assert!(consent_holds(&approved, None).is_ok());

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
            digest_file(&other).expect("measure")
        );
        fs::remove_dir_all(root).expect("cleanup");
        fs::remove_dir_all(other_root).expect("cleanup");
    }
}
