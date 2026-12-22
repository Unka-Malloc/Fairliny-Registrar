//! A discovery child is single-use. Its budget never applies to tool calls.

use super::native::{NativeSpec, jsonrpc_reply, valid_pointer};
use crate::{CapabilityCatalog, CatalogSource, MAX_MCP_FRAME_BYTES};
use anyhow::{Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const DISCOVERY_ID: &str = "1";

impl NativeSpec {
    /// Discover once, outside the invocation pools, before serving a generation.
    pub fn discover_catalog(&self, source: &CatalogSource) -> Result<CapabilityCatalog> {
        self.validate()?;
        let timeout_ms = source.timeout_ms.unwrap_or(5_000);
        let pointer = source.catalog_pointer.as_deref().unwrap_or("");
        ensure!(
            (1..=60_000).contains(&timeout_ms) && valid_pointer(pointer),
            "flr_catalog_source_invalid"
        );
        let (args, input) = match (&source.args, &source.method) {
            (Some(args), None) if source.params.is_none() => {
                (args, source.stdin.clone().unwrap_or_default())
            }
            (None, Some(method)) if self.is_jsonrpc() && source.stdin.is_none() => {
                let params = source.params.as_ref().cloned().unwrap_or_else(|| json!({}));
                ensure!(
                    !method.trim().is_empty() && (params.is_object() || params.is_array()),
                    "flr_catalog_source_invalid"
                );
                let request =
                    json!({"jsonrpc":"2.0","id":DISCOVERY_ID,"method":method,"params":params});
                (&self.args, format!("{request}\n"))
            }
            _ => return Err(anyhow!("flr_catalog_source_invalid")),
        };
        let limit = self.max_frame_bytes.min(MAX_MCP_FRAME_BYTES);
        ensure!(input.len() <= limit, "flr_catalog_too_large");
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|_| anyhow!("flr_catalog_unavailable"))?;
        let result = discover(
            &mut child,
            input,
            source.method.is_some(),
            pointer,
            limit,
            deadline,
        );
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }
}

fn discover(
    child: &mut Child,
    input: String,
    rpc: bool,
    pointer: &str,
    limit: usize,
    deadline: Instant,
) -> Result<CapabilityCatalog> {
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("flr_catalog_unavailable"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("flr_catalog_unavailable"))?;
    let pointer = pointer.to_owned();
    // Keep the process handle on the supervising thread: even a blocked
    // stdin write, partial line, or child ignoring EOF must be interruptible.
    let (tx, rx) = mpsc::sync_channel(1);
    thread::Builder::new()
        .spawn(move || {
            let _ = tx.send(exchange(stdin, stdout, input, rpc, &pointer, limit));
        })
        .map_err(|_| anyhow!("flr_catalog_unavailable"))?;
    let catalog = rx
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| anyhow!("flr_catalog_timeout"))??;
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|_| anyhow!("flr_catalog_unavailable"))?
        {
            ensure!(status.success(), "flr_catalog_exit_failed");
            return Ok(catalog);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "flr_catalog_timeout");
        thread::sleep(remaining.min(Duration::from_millis(5)));
    }
}

fn exchange(
    mut stdin: ChildStdin,
    stdout: ChildStdout,
    input: String,
    rpc: bool,
    pointer: &str,
    limit: usize,
) -> Result<CapabilityCatalog> {
    stdin
        .write_all(input.as_bytes())
        .map_err(|_| anyhow!("flr_catalog_unavailable"))?;
    let mut output = BufReader::new(stdout.take(limit as u64 + 1));
    let mut bytes = Vec::new();
    let document = if rpc {
        // Notifications share the reply's byte budget; a stream of tiny
        // progress frames cannot keep discovery reading indefinitely.
        loop {
            bytes.clear();
            output
                .read_until(b'\n', &mut bytes)
                .map_err(|_| anyhow!("flr_catalog_unavailable"))?;
            ensure!(output.get_ref().limit() != 0, "flr_catalog_too_large");
            ensure!(bytes.last() == Some(&b'\n'), "flr_catalog_invalid");
            let frame: Value =
                serde_json::from_slice(&bytes).map_err(|_| anyhow!("flr_catalog_invalid"))?;
            if jsonrpc_reply(&frame, DISCOVERY_ID)?.is_some() {
                break frame;
            }
        }
    } else {
        drop(stdin);
        output
            .read_to_end(&mut bytes)
            .map_err(|_| anyhow!("flr_catalog_unavailable"))?;
        ensure!(bytes.len() <= limit, "flr_catalog_too_large");
        if pointer.is_empty() {
            return CapabilityCatalog::from_json(&bytes);
        }
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("flr_catalog_invalid"))?
    };
    let root = if rpc { &document["result"] } else { &document };
    let catalog = root
        .pointer(pointer)
        .ok_or_else(|| anyhow!("flr_catalog_pointer_missing"))?;
    CapabilityCatalog::deserialize(catalog).map_err(|_| anyhow!("flr_catalog_invalid"))
}
