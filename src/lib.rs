//! Fairliny-Registrar: the controlled internal-capability → MCP service boundary.
//!
//! The crate is four layers over one engine:
//!
//! * `wire` + `server` — the service-neutral MCP engine: JSON-RPC framing,
//!   initialization and protocol negotiation (2025-06-18 with 2025-11-25
//!   compat), tool listing, cancellation and calls, bounded frames, the stdio
//!   serve loop and JSON-RPC error discipline.
//! * `registry` + `capability` — the registration seam and its conversion
//!   helpers: each [`Registration`] binds a service name and version, an
//!   ordered tool catalog of closed schemas, an argument validator, one
//!   handler [`crate::registry::ToolHandler`] backend, a caller allowlist and
//!   an optional control-channel reservation. In-process Rust handlers,
//!   standard MCP stdio subservices and host channel primitives all converge
//!   on that contract. Tool-name collisions across registrations are a
//!   startup error. The [`Dispatcher`] implements [`McpApplication`] over the
//!   registry and exposes the dependency-free invocation-stats snapshot.
//! * `search` — the generic local retrieval core: Okapi BM25 + lightweight
//!   semantic scoring over any caller-supplied text-slice collection. The
//!   `tools/search` extension and the optional Top-K `tools/list` projection
//!   are adapters over it — natural-language retrieval over tool names,
//!   descriptions and declared schema prose, reranked by a
//!   character-trigram semantic pass, so a caller need not place the whole
//!   union catalog in its context first. The primitive is not mounted as a
//!   general document-retrieval tool surface: the MCP boundary stays scoped
//!   to the registered tool catalog.
//! * `transport` + `connector` + `lifecycle` + `credentials` + `state` — the
//!   authenticated numeric-loopback HTTP service (exact-Host check, Origin
//!   omission, per-caller ephemeral bearer tokens in owner-only discovery),
//!   the thin stdio connector bridging a caller process to that service, the
//!   local service lifecycle and the credential custody primitives.
//!
//! `config` is the `flr serve --config services.toml` composition root; the
//! same tuple is built in Rust by embedding hosts.

pub mod application;
pub mod backend;
pub mod capability;
pub mod config;
pub mod connector;
mod credentials;
pub mod lifecycle;
pub mod registry;
pub mod search;
mod server;
pub mod state;
pub mod transport;
pub mod wire;

/// The documented integration modes, included so the advertised SDK surface
/// is compiled as a doctest and can never silently rot.
#[doc(hidden)]
#[doc = include_str!("../docs/integration-modes.md")]
mod integration_modes {}

pub use application::{
    COMPATIBLE_PROTOCOL_REVISIONS, Dispatcher, MAX_MCP_FRAME_BYTES, PROTOCOL_REVISION,
    supports_protocol_revision,
};
pub use backend::{
    InProcessBackend, McpStdioBackend, McpStdioSpec, NativeBackend, NativeSpec, REQUEST_PLACEHOLDER,
};
pub use capability::{
    ChannelPrimitivesBackend, channel_primitive_registration, in_process_registration,
};
pub use registry::{
    CallerContext, ContextField, InvocationCounts, REGISTRY_STATS_SCHEMA, Registration,
    RegistrationStatsSnapshot, Registry, RegistryStatsSnapshot, RegistryStatsTotals, ToolSpec,
    ToolStatsSnapshot,
};
pub use search::{
    DEFAULT_PROJECTION_LIMIT, DEFAULT_SEARCH_LIMIT, MAX_SEARCH_LIMIT, MAX_SEARCH_QUERY_BYTES,
    ScoredMatch, SearchResults, TextIndex, TextSlice, ToolMatch, ToolProjection, ToolSearchIndex,
    semantic_similarity,
};
pub use server::*;
pub use wire::*;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Map, Value};
    mod server;
    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }
}
