//! `credential-lease` issuance and validation for the loopback boundary.
//!
//! The service's caller bearers, control credential and peer-proof key are
//! one credential inventory: custody projects them into a closed handoff, the
//! serving runtime rebuilds a process-bound lease, and every authentication
//! decision resolves through that lease. Lease expiry and custody-epoch
//! rotation therefore fail closed on the very next request.

use anyhow::{Result, anyhow, ensure};
use credential_lease::{
    CredentialHandoff, CredentialKind, CredentialLease, LeaseEpochSource, LeasedCredential,
    SecretBytes,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env, fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// The credential kind family used inside this service's closed handoff.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum LoopbackCredentialKind {
    Caller,
    Control,
    Peer,
}

impl CredentialKind for LoopbackCredentialKind {
    const HANDOFF_SCHEMA: &'static str = "flr.loopback.credential-lease.v1";

    fn as_str(self) -> &'static str {
        match self {
            Self::Caller => "caller",
            Self::Control => "control",
            Self::Peer => "peer",
        }
    }

    fn from_str(value: &str) -> Option<Self> {
        match value {
            "caller" => Some(Self::Caller),
            "control" => Some(Self::Control),
            "peer" => Some(Self::Peer),
            _ => None,
        }
    }
}

/// Explicit test/operator control over the process-bound lease duration.
/// Production uses a day; the variable exists so lifecycle verification can
/// exercise real expiry without patching time.
pub(crate) const LEASE_DURATION_ENV: &str = "FLR_CREDENTIAL_LEASE_SECONDS";
const DEFAULT_LEASE_DURATION: Duration = Duration::from_secs(24 * 60 * 60);

pub(crate) fn configured_lease_duration() -> Result<Duration> {
    let Some(value) = env::var_os(LEASE_DURATION_ENV) else {
        return Ok(DEFAULT_LEASE_DURATION);
    };
    let value = value
        .into_string()
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| (1..=credential_lease::MAX_LEASE_DURATION_SECONDS).contains(seconds))
        .ok_or_else(|| anyhow!("flr_credential_lease_duration_invalid"))?;
    Ok(Duration::from_secs(value))
}

fn fresh_secret() -> Result<SecretBytes> {
    SecretBytes::try_from_string(format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    ))
    .map_err(|_| anyhow!("credential_lease_secret_invalid"))
}

fn leased_secret() -> Result<LeasedCredential> {
    LeasedCredential::new(uuid::Uuid::new_v4().to_string(), fresh_secret()?, None)
}

struct StaticEpoch(String);

impl LeaseEpochSource for StaticEpoch {
    fn active_epoch(&self) -> Result<Option<String>> {
        Ok(Some(self.0.clone()))
    }
}

/// Mint one closed credential handoff. Caller credentials are stored in the
/// caller list's deterministic order; that order is the only identity mapping
/// the runtime needs, and the lease itself supplies the validation rules.
pub(crate) fn mint_handoff(
    callers: &[String],
    generation: &str,
    lease_duration: Duration,
) -> Result<CredentialHandoff<LoopbackCredentialKind>> {
    let mut caller_credentials = Vec::with_capacity(callers.len());
    for _ in callers {
        caller_credentials.push(leased_secret()?);
    }
    let mut credentials = BTreeMap::new();
    if !caller_credentials.is_empty() {
        credentials.insert(LoopbackCredentialKind::Caller, caller_credentials);
    }
    credentials.insert(LoopbackCredentialKind::Control, vec![leased_secret()?]);
    credentials.insert(LoopbackCredentialKind::Peer, vec![leased_secret()?]);
    // Constructing a custody lease first keeps issuance on the same closed
    // inventory path as runtime reconstruction; the projection is the only
    // portable form in which the credentials leave custody.
    let custody = CredentialLease::new(
        credentials,
        lease_duration,
        generation.to_owned(),
        Arc::new(StaticEpoch(generation.to_owned())),
    )?;
    custody.handoff_projection()
}

/// The generation signal behind a serving lease. The discovery document is
/// the custody owner's published epoch: once publication has been observed,
/// removal or replacement revokes every resolution against the lease. During
/// the startup window — before the first publication can exist — the source
/// answers the generation it was built for so the service can project its
/// initial discovery document.
pub(crate) struct DiscoveryEpochSource {
    path: PathBuf,
    startup_generation: String,
    publication_observed: AtomicBool,
    revoked: AtomicBool,
}

impl DiscoveryEpochSource {
    fn mark_publication_observed(&self) {
        self.publication_observed.store(true, Ordering::Release);
    }

    pub(crate) fn starting(path: PathBuf, generation: String) -> Self {
        Self {
            path,
            startup_generation: generation,
            publication_observed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
        }
    }
}

#[derive(Deserialize)]
struct PublishedEpoch {
    generation: String,
}

impl LeaseEpochSource for DiscoveryEpochSource {
    fn active_epoch(&self) -> Result<Option<String>> {
        // Only the epoch field is materialized. The publication also carries
        // caller-facing credential projections, and an authentication hot
        // path must not keep deserializing those bytes into ordinary JSON
        // values just to read the generation.
        let published = fs::File::open(&self.path)
            .ok()
            .and_then(|file| serde_json::from_reader::<_, PublishedEpoch>(file).ok())
            .map(|value| value.generation);
        if self.revoked.load(Ordering::Acquire) {
            return Ok(None);
        }
        if let Some(generation) = published {
            let already_observed = self.publication_observed.swap(true, Ordering::AcqRel);
            // Epoch rotation is terminal for the runtime that observed it:
            // restoring the old generation afterwards is rollback, not a
            // resurrection of credentials already revoked.
            if already_observed && generation != self.startup_generation {
                self.revoked.store(true, Ordering::Release);
                return Ok(None);
            }
            return Ok(Some(generation));
        }
        if !self.publication_observed.load(Ordering::Acquire) {
            return Ok(Some(self.startup_generation.clone()));
        }
        self.revoked.store(true, Ordering::Release);
        Ok(None)
    }
}

/// The runtime lease plus the deterministic caller order needed to attribute
/// a matched caller credential back to its caller id.
pub(crate) struct LoopbackCredentials {
    lease: CredentialLease<LoopbackCredentialKind>,
    callers: Vec<String>,
    epoch_source: Arc<DiscoveryEpochSource>,
}

impl LoopbackCredentials {
    pub(crate) fn from_handoff(
        handoff: CredentialHandoff<LoopbackCredentialKind>,
        callers: Vec<String>,
        discovery_path: PathBuf,
    ) -> Result<Self> {
        let generation = handoff.epoch().to_owned();
        let source = Arc::new(DiscoveryEpochSource::starting(discovery_path, generation));
        let lease_source: Arc<dyn LeaseEpochSource> = source.clone();
        let lease = CredentialLease::from_handoff(handoff, lease_source)?;
        let resolved_callers = if callers.is_empty() {
            ensure!(
                !lease.contains_kind(LoopbackCredentialKind::Caller),
                "credential_lease_inventory_invalid"
            );
            0
        } else {
            lease
                .resolve_candidates(LoopbackCredentialKind::Caller)?
                .len()
        };
        ensure!(
            resolved_callers == callers.len(),
            "credential_lease_inventory_invalid"
        );
        Ok(Self {
            lease,
            callers,
            epoch_source: source,
        })
    }

    /// Startup projection is complete: missing or replaced discovery now
    /// means revocation rather than the pre-publication window.
    pub(crate) fn publication_observed(&self) {
        self.epoch_source.mark_publication_observed();
    }

    /// Constant-time byte equality for authentication decisions.
    fn same_secret_bytes(left: &[u8], right: &[u8]) -> bool {
        left.len() == right.len()
            && left
                .iter()
                .zip(right.iter())
                .fold(0_u8, |difference, (left, right)| {
                    difference | (left ^ right)
                })
                == 0
    }

    /// Attribute a presented bearer to an admitted caller. Resolution itself
    /// is the authentication gate: an expired lease or rotated generation
    /// yields no candidates and therefore no identity.
    pub(crate) fn authenticate_caller(&self, presented: &str) -> Option<String> {
        let candidates = self
            .lease
            .resolve_candidates(LoopbackCredentialKind::Caller)
            .ok()?;
        if candidates.len() != self.callers.len() {
            return None;
        }
        self.callers
            .iter()
            .zip(candidates.iter())
            .find_map(|(caller, secret)| {
                Self::same_secret_bytes(presented.as_bytes(), secret.expose_bytes())
                    .then(|| caller.clone())
            })
    }

    /// Whether the presented control credential is the lease's current one.
    pub(crate) fn control_matches(&self, presented: &str) -> bool {
        self.lease
            .resolve(LoopbackCredentialKind::Control)
            .ok()
            .is_some_and(|secret| {
                Self::same_secret_bytes(presented.as_bytes(), secret.expose_bytes())
            })
    }

    /// Resolve the current peer-proof key. The proof is recomputed against
    /// the lease on every challenge so revocation closes that surface too.
    pub(crate) fn peer_key(&self) -> Result<SecretBytes> {
        self.lease.resolve(LoopbackCredentialKind::Peer)
    }

    /// Project one caller's token, copying only the selected secret out of
    /// the lease's zeroizing representation.
    pub(crate) fn published_caller_token(&self, wanted: &str) -> Result<String> {
        let candidates = self
            .lease
            .resolve_candidates(LoopbackCredentialKind::Caller)?;
        ensure!(
            candidates.len() == self.callers.len(),
            "credential_lease_inventory_invalid"
        );
        self.callers
            .iter()
            .zip(candidates.iter())
            .find_map(|(caller, secret)| {
                (caller == wanted).then(|| {
                    secret
                        .expose_utf8()
                        .map(str::to_owned)
                        .map_err(|_| anyhow!("credential_lease_secret_invalid"))
                })
            })
            .transpose()?
            .ok_or_else(|| anyhow!("credential_lease_unavailable"))
    }

    /// Project the caller token map for initial discovery publication.
    pub(crate) fn published_caller_tokens(&self) -> Result<Vec<(String, String)>> {
        let candidates = self
            .lease
            .resolve_candidates(LoopbackCredentialKind::Caller)?;
        ensure!(
            candidates.len() == self.callers.len(),
            "credential_lease_inventory_invalid"
        );
        self.callers
            .iter()
            .zip(candidates.iter())
            .map(|(caller, secret)| {
                secret
                    .expose_utf8()
                    .map(|token| (caller.clone(), token.to_owned()))
                    .map_err(|_| anyhow!("credential_lease_secret_invalid"))
            })
            .collect()
    }

    /// Project one backend credential for initial discovery publication.
    pub(crate) fn published_secret(&self, kind: LoopbackCredentialKind) -> Result<String> {
        self.lease
            .resolve(kind)?
            .expose_utf8()
            .map(str::to_owned)
            .map_err(|_| anyhow!("credential_lease_secret_invalid"))
    }
}

/// The caller-inventory digest that binds a handoff to the exact caller
/// attribution list its custody side minted it for. The digest is not
/// credential material; it only makes a config swap during spawn fail
/// closed instead of attributing a caller credential to a different caller.
pub(crate) const CALLER_INVENTORY_DIGEST_ENV: &str = "FLR_CREDENTIAL_CALLER_INVENTORY_SHA256";

pub(crate) fn caller_inventory_digest(callers: &[String]) -> String {
    let mut hasher = Sha256::new();
    for caller in callers {
        hasher.update(caller.as_bytes());
        hasher.update([0]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// The process-local handoff channel marker used by `service start`.
/// The document itself crosses the child's stdin pipe; the environment
/// carries only the fact that this spawn uses that channel.
pub(crate) const HANDOFF_CHANNEL_ENV: &str = "SYSTEM_CREDENTIAL_HANDOFF_CHANNEL";
const HANDOFF_CHANNEL_STDIN: &str = "stdin";

/// Receive one closed handoff document from the private stdin pipe a
/// lifecycle spawn granted. The serve entry calls this before creating
/// worker threads or backend children, then removes the channel marker.
pub(crate) fn receive_inherited_handoff()
-> Result<Option<CredentialHandoff<LoopbackCredentialKind>>> {
    use credential_lease::handoff::MAX_HANDOFF_DOC_BYTES;
    use std::io::Read;
    use zeroize::Zeroizing;

    let Some(value) = env::var_os(HANDOFF_CHANNEL_ENV) else {
        return Ok(None);
    };
    if value != HANDOFF_CHANNEL_STDIN {
        return Err(anyhow!("credential_lease_handoff_channel_invalid"));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take((MAX_HANDOFF_DOC_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("credential_lease_handoff_channel_unavailable"))?;
    ensure!(
        bytes.len() <= MAX_HANDOFF_DOC_BYTES,
        "credential_lease_handoff_invalid"
    );
    CredentialHandoff::from_json(&bytes[..]).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minted_inventory_counts_every_caller_once() {
        let callers = vec!["alpha".to_owned(), "beta".to_owned()];
        let generation = uuid::Uuid::new_v4().to_string();
        let handoff = mint_handoff(&callers, &generation, Duration::from_secs(60)).unwrap();
        assert_eq!(handoff.epoch(), generation);
        let document = handoff.to_json().unwrap();
        let handoff = CredentialHandoff::from_json(document.expose_bytes()).unwrap();
        let root = env::temp_dir().join(format!(
            "flr-credential-count-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let credentials =
            LoopbackCredentials::from_handoff(handoff, callers, root.join("discovery.json"))
                .unwrap();
        let tokens = credentials.published_caller_tokens().unwrap();
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0].0, "alpha");
        assert_eq!(tokens[1].0, "beta");
        assert_eq!(
            credentials.authenticate_caller(&tokens[0].1).as_deref(),
            Some("alpha")
        );
        assert_eq!(
            credentials.authenticate_caller(&tokens[1].1).as_deref(),
            Some("beta")
        );
    }

    #[test]
    fn generation_rotation_is_terminal_even_if_bytes_roll_back() {
        let callers = vec!["alpha".to_owned()];
        let generation = uuid::Uuid::new_v4().to_string();
        let handoff = mint_handoff(&callers, &generation, Duration::from_secs(60)).unwrap();
        let root = env::temp_dir().join(format!(
            "flr-credential-revocation-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("discovery.json");
        fs::write(
            &path,
            serde_json::json!({"generation": generation}).to_string(),
        )
        .unwrap();
        let credentials =
            LoopbackCredentials::from_handoff(handoff, callers, path.clone()).unwrap();
        credentials.publication_observed();
        let token = credentials.published_caller_tokens().unwrap()[0].1.clone();
        assert_eq!(
            credentials.authenticate_caller(&token).as_deref(),
            Some("alpha")
        );

        fs::write(
            &path,
            serde_json::json!({"generation": uuid::Uuid::new_v4().to_string()}).to_string(),
        )
        .unwrap();
        assert!(credentials.authenticate_caller(&token).is_none());
        fs::write(
            &path,
            serde_json::json!({"generation": generation}).to_string(),
        )
        .unwrap();
        assert!(
            credentials.authenticate_caller(&token).is_none(),
            "restoring the old epoch must not resurrect a revoked lease"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn lease_resolution_fails_closed_after_time_expiry() {
        let callers = vec!["alpha".to_owned()];
        let generation = uuid::Uuid::new_v4().to_string();
        let handoff = mint_handoff(&callers, &generation, Duration::from_secs(1)).unwrap();
        let root = env::temp_dir().join(format!(
            "flr-credential-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let path = root.join("discovery.json");
        let credentials = LoopbackCredentials::from_handoff(handoff, callers, path).unwrap();
        assert_eq!(credentials.published_caller_tokens().unwrap().len(), 1);
        std::thread::sleep(Duration::from_millis(1100));
        assert!(credentials.authenticate_caller("anything").is_none());
    }
}
