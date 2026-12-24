//! `flr-stub-backend` — a deterministic framed-protocol fixture.
//!
//! By default this test/support binary echoes bounded-protocol requests over
//! stdio without touching the network. The process suite explicitly selects
//! `--embedded` to exercise an isolated downstream host composition instead.
//!
//! Fixture vocabulary for integration proofs (all synthetic):
//! * request `"name": "fixture_hold"`: when `hold` exists under `--stub-dir`,
//!   writes `hold-started` and answers only once `released` appears, so a
//!   proof can hold an ordinary call open;
//! * request `"name": "fixture_cancel"` — writes `released`, ending the
//!   hold, so a proof can show the control channel bypasses held work;
//! * request `"name": "fixture_drop"` — the child exits immediately without
//!   replying, so the parent sees EOF mid-call (a post-write transport
//!   failure whose outcome is unknown);
//! * every reply echoes `--marker` and reports whether Cargo's nonsecret
//!   package name survived the inherited environment.

use serde_json::{Value, json};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

#[path = "../../tests/support/embedded_host.rs"]
mod embedded_host;

fn request_envelope(args: &[Value]) -> Option<Value> {
    args.iter().rev().find_map(|arg| {
        arg.as_str()
            .and_then(|text| serde_json::from_str::<Value>(text).ok())
            .filter(|value| value.get("name").and_then(Value::as_str).is_some())
    })
}

fn record(root: &Path, event: &str) {
    let mut log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join(event))
        .unwrap();
    writeln!(log, "once").unwrap();
}

fn catalog(root: &Path) -> String {
    assert_eq!(
        env::var("CARGO_PKG_NAME").as_deref(),
        Ok(env!("CARGO_PKG_NAME"))
    );
    assert_eq!(env::var("CARGO_PKG_VERSION").as_deref(), Ok("overridden"));
    record(root, "discoveries");
    if root.join("stall").exists() {
        thread::sleep(Duration::from_secs(10));
    }
    fs::read_to_string(root.join("catalog.json")).unwrap()
}

fn drop_reply(root: Option<&Path>) -> ! {
    if let Some(root) = root {
        record(root, "drops");
    }
    std::process::exit(0)
}

fn wait_for_release(root: Option<&Path>) {
    let Some(root) = root else {
        return;
    };
    if !root.join("hold").exists() {
        return;
    }
    let _ = fs::write(root.join("hold-started"), "yes");
    // The fixture that armed the hold owns releasing it; no internal
    // deadline — a held call ends when its control call lands.
    while !root.join("released").exists() {
        thread::sleep(Duration::from_millis(10));
    }
}

fn execute(request: &Value, root: Option<&Path>, marker: &str) -> Value {
    let args = request["args"].as_array().cloned().unwrap_or_default();
    let envelope = request_envelope(&args);
    if let Some(name) = envelope
        .as_ref()
        .and_then(|envelope| envelope.get("name"))
        .and_then(Value::as_str)
    {
        match name {
            "fixture_hold" => wait_for_release(root),
            "fixture_cancel" => {
                if let Some(root) = root {
                    let _ = fs::write(root.join("released"), "yes");
                }
            }
            // The request was read and the child dies before answering:
            // exactly the post-write failure an effect call must never
            // replay after.
            "fixture_drop" => drop_reply(root),
            _ => {}
        }
    }
    json!({
        "args": args,
        "request": envelope.unwrap_or(Value::Null),
        "marker": marker,
        "inherited": env::var("CARGO_PKG_NAME").as_deref() == Ok(env!("CARGO_PKG_NAME")),
        "overridden": env::var("CARGO_PKG_VERSION").as_deref() == Ok("overridden"),
    })
}

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if let [mode, rest @ ..] = args.as_slice() {
        if mode == "--embedded" {
            return embedded_host::run(rest);
        }
        if let [root] = rest
            && mode.starts_with("--catalog")
        {
            let data = catalog(Path::new(root));
            match mode.as_str() {
                "--catalog" => println!("{data}"),
                "--catalog-stdin" => {
                    let request: Value = serde_json::from_reader(std::io::stdin().lock()).unwrap();
                    assert_eq!(request, json!({"wrapped":true}));
                    println!("{{\"data\":{data}}}");
                }
                "--catalog-fail" => {
                    println!("{data}");
                    return ExitCode::FAILURE;
                }
                _ => return ExitCode::FAILURE,
            }
            return ExitCode::SUCCESS;
        }
    }
    let (root, marker) = match args.as_slice() {
        [] => (None, ""),
        [dir_flag, root, marker_flag, marker]
            if dir_flag == "--stub-dir" && marker_flag == "--marker" =>
        {
            (Some(Path::new(root)), marker.as_str())
        }
        _ => return ExitCode::FAILURE,
    };
    let stdin = std::io::stdin();
    let mut output = std::io::stdout();
    for line in BufReader::new(stdin.lock()).lines() {
        let Ok(line) = line else {
            return ExitCode::FAILURE;
        };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(request) if request["jsonrpc"] == "2.0" => {
                writeln!(
                    output,
                    "{}",
                    json!({"jsonrpc":"2.0","method":"progress","params":{}})
                )
                .unwrap();
                let id = if request["method"] == "fixture.wrong_id" {
                    json!("wrong")
                } else {
                    request["id"].clone()
                };
                let result = match request["method"].as_str() {
                    Some("fixture.discover") => {
                        let document =
                            serde_json::from_str::<Value>(&catalog(root.unwrap())).unwrap();
                        match &request["params"] {
                            params if *params == json!({"wrapped":true}) => {
                                json!({"data":document})
                            }
                            params if *params == json!({}) => document,
                            _ => return ExitCode::FAILURE,
                        }
                    }
                    _ if request["params"]["name"] == "fixture_drop" => drop_reply(root),
                    _ => json!({"json":request}),
                };
                json!({"jsonrpc":"2.0","id":id,"result":result})
            }
            Ok(request) => json!({
                "protocol": request["protocol"],
                "id": request["id"],
                "workflowId": request["workflowId"],
                "ok": true,
                "result": execute(&request, root, marker),
            }),
            Err(_) => json!({
                "protocol": "flr.stdio.v1",
                "id": Value::Null,
                "workflowId": Value::Null,
                "ok": false,
            }),
        };
        if writeln!(output, "{reply}")
            .and_then(|()| output.flush())
            .is_err()
        {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
