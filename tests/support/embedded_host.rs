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
    env,
    path::PathBuf,
    process::ExitCode,
    sync::atomic::{AtomicUsize, Ordering},
};

const DIGEST: &str = "FIXTURE_PAYLOAD_SHA";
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
    // The launcher must have passed a commitment rather than relying on the
    // direct-developer-run exception for an absent digest.
    anyhow::ensure!(env::var_os(DIGEST).is_some(), "fixture_digest_missing");
    let mut spec = EmbeddedServiceSpec::new(
        Application(AtomicUsize::new(0)),
        definition(),
        vec!["seat".into()],
    );
    spec.context_headers
        .push(ContextField::new("tag", "x-fixture-tag", "FIXTURE_TAG")?);
    spec.effect_tools.push("apply".into());
    spec.control_tools.push("control".into());
    Ok(spec)
}

pub fn run() -> ExitCode {
    let Some(root) = env::var_os("FIXTURE_STATE") else {
        return ExitCode::FAILURE;
    };
    if private_state::set_state_layout(private_state::StateLayout {
        root: PathBuf::from(root),
        discovery_filename: "fixture-listener.json",
    })
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    let args = env::args().skip(2).collect::<Vec<_>>();
    if let [cmd, action] = args.as_slice()
        && cmd == "service"
    {
        let lifecycle = EmbeddedLifecycleConfig {
            approved_digest_env: DIGEST,
            serve_args: vec!["--embedded".into(), "service".into(), "serve".into()],
        };
        return match lifecycle.execute(action, build) {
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
            caller_env_var: "FIXTURE_SEAT",
            definition: definition(),
        },
    )
}
