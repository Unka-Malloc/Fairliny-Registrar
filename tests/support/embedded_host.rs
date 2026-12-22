//! Test-only composition root for the existing support binary. Exercised by
//! the process suite using only the surface available to a downstream crate.
use anyhow::Result;
use fairliny_registrar::{
    CallerContext, ContextField, McpApplication, McpApplicationError, McpServerDefinition,
    McpToolCallContext, connector, lifecycle::EmbeddedLifecycleConfig, private_state,
    transport::EmbeddedServiceSpec,
};
use serde_json::{Map, Value, json};
use std::{
    path::PathBuf,
    process::ExitCode,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Application(AtomicUsize);
struct Authenticated(CallerContext);

impl From<CallerContext> for Authenticated {
    fn from(value: CallerContext) -> Self {
        Self(value)
    }
}

impl McpApplication for Application {
    type CallerContext = Authenticated;
    fn tool_catalog(&self) -> Vec<Value> {
        ["inspect", "apply", "control"]
            .map(|name| {
                json!({"name":name, "inputSchema":{
            "type":"object","properties":{},"additionalProperties":false}})
            })
            .into()
    }
    fn validate_tool_arguments(&self, _: &str, args: &Map<String, Value>) -> bool {
        args.is_empty()
    }
    fn call_tool(
        &self,
        ctx: McpToolCallContext<'_, Authenticated>,
        name: &str,
        _: &Map<String, Value>,
    ) -> Result<Value, McpApplicationError> {
        if name == "apply" {
            self.0.fetch_add(1, Ordering::SeqCst);
            // The effect has happened; deliberately lose just this exchange,
            // leaving the service alive so an incorrect replay is observable.
            panic!("synthetic post-dispatch disconnect");
        }
        let caller = &ctx.caller.0;
        Ok(
            json!({"count":self.0.load(Ordering::SeqCst), "id":caller.provider_id,
            "authenticated":caller.authenticated, "attrs":caller.attributes}),
        )
    }
}

fn definition() -> McpServerDefinition {
    McpServerDefinition {
        protocol_revision: "2030-01-01",
        compatible_protocol_revisions: &[],
        server_name: "fixture",
        server_version: "1",
        max_message_bytes: 32 * 1024,
    }
}

fn build() -> Result<EmbeddedServiceSpec<Application>> {
    let mut spec = EmbeddedServiceSpec::new(
        Application(AtomicUsize::new(0)),
        definition(),
        vec!["seat".into()],
    );
    spec.context_headers
        .push(ContextField::new("tag", "x-fixture-tag", "CARGO_PKG_NAME")?);
    spec.effect_tools.push("apply".into());
    spec.control_tools.push("control".into());
    Ok(spec)
}

pub fn run(args: &[String]) -> ExitCode {
    let [home, root, args @ ..] = args else {
        return ExitCode::FAILURE;
    };
    if home != "--home" || root.is_empty() {
        return ExitCode::FAILURE;
    }
    if private_state::set_state_layout(private_state::StateLayout {
        root: PathBuf::from(root),
        discovery_filename: "fixture-listener.json",
    })
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    if let [cmd, action, rest @ ..] = args
        && cmd == "service"
    {
        let approved_digest = match rest {
            [] => None,
            [flag, digest] if flag == "--approved-digest" => Some(digest.as_str()),
            _ => return ExitCode::FAILURE,
        };
        let lifecycle = EmbeddedLifecycleConfig {
            serve_args: vec![
                "--embedded".into(),
                "--home".into(),
                root.clone(),
                "service".into(),
                "serve".into(),
            ],
        };
        return match lifecycle.execute(action, approved_digest, || {
            // A detached child must not rely on the direct-run exception.
            anyhow::ensure!(approved_digest.is_some(), "fixture_digest_missing");
            build()
        }) {
            Ok(status) => {
                println!("{status}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    connector::run_with_options(
        args,
        &connector::ConnectorOptions {
            diagnostic_prefix: "fixture-bridge",
            definition: definition(),
        },
    )
}
