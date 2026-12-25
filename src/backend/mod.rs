//! Handler backends: how a routed tool call reaches real work.
//!
//! Three backend families ship with the crate:
//!
//! * [`NativeBackend`] — a bounded pool of reusable child processes speaking
//!   one framed JSON line per request. A registration may reserve a separate
//!   control session so cancellation-class tools never queue behind slow
//!   ordinary calls. Accepted work carries no internal deadline — a viable
//!   request runs to completion and only a real transport failure ends it.
//! * [`InProcessBackend`] — the embedding host's own handler, a trait-object
//!   call performed in the dispatcher's process.
//! * [`McpStdioBackend`] — a pooled client of a standards-speaking MCP stdio
//!   subservice, discovered once and admitted under the same registry boundary.

mod in_process;
mod mcp_stdio;
mod native;

pub use in_process::InProcessBackend;
pub use mcp_stdio::{McpStdioBackend, McpStdioSpec};
pub use native::{NativeBackend, NativeSpec, REQUEST_PLACEHOLDER};
