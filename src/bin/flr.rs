//! `flr` — serve declaratively-registered tool services over authenticated
//! MCP, bridge callers to them over stdio, and control the local lifecycle.
//!
//! ```text
//! flr serve --config <services.toml> [--home <dir>] [--approved-digest <sha256:hex>]
//! flr service start --config <services.toml> [--home <dir>] [--approved-digest <sha256:hex>]
//! flr service stop|status [--home <dir>]
//! flr service reload --config <services.toml> [--home <dir>] [--approved-digest <sha256:hex>]
//! flr connector --caller <provider> [--home <dir>]
//! ```
//!
//! `serve` is the supervised entry: it checks the approved-payload consent,
//! claims the OS lease under the state root, publishes per-caller bearer
//! discovery and serves the union catalog on numeric loopback. `service
//! start` spawns that same entry detached. `connector` is the thin stdio
//! bridge an MCP caller process runs. The state root resolves as `--home`,
//! then the platform user-data directory.

use fairliny_registrar::{connector, lifecycle, private_state};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "usage:\n  \
         flr serve --config <services.toml> [--home <dir>] [--approved-digest <sha256:hex>]\n  \
         flr service start|reload --config <services.toml> [--home <dir>] [--approved-digest <sha256:hex>]\n  \
         flr service stop|status [--home <dir>]\n  \
         flr connector --caller <provider> [--home <dir>]"
    );
}

#[derive(Default)]
struct Flags<'a> {
    config: Option<PathBuf>,
    home: Option<PathBuf>,
    approved_digest: Option<&'a str>,
}

fn parse_flags(args: &[String]) -> Result<Flags<'_>, ()> {
    let mut flags = Flags::default();
    for pair in args.chunks(2) {
        let [flag, operand] = pair else {
            return Err(());
        };
        if operand.trim().is_empty() || operand.starts_with("--") {
            return Err(());
        }
        match flag.as_str() {
            "--config" if flags.config.is_none() => flags.config = Some(operand.into()),
            "--home" if flags.home.is_none() => flags.home = Some(operand.into()),
            "--approved-digest" if flags.approved_digest.is_none() => {
                flags.approved_digest = Some(operand)
            }
            _ => return Err(()),
        }
    }
    Ok(flags)
}

fn install_home(home: Option<PathBuf>) {
    if let Some(home) = home {
        private_state::set_state_root_override(home);
    }
}

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let Some(verb) = args.first() else {
        usage();
        return ExitCode::FAILURE;
    };
    match verb.as_str() {
        "serve" => {
            let Ok(flags) = parse_flags(&args[1..]) else {
                usage();
                return ExitCode::FAILURE;
            };
            let Some(config) = flags.config else {
                usage();
                return ExitCode::FAILURE;
            };
            install_home(flags.home);
            match lifecycle::serve_with_approval(&config, flags.approved_digest) {
                Ok(result) => {
                    println!("{result}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("flr: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        "service" => {
            let Some(action) = args.get(1) else {
                usage();
                return ExitCode::FAILURE;
            };
            let Ok(flags) = parse_flags(&args[2..]) else {
                usage();
                return ExitCode::FAILURE;
            };
            install_home(flags.home);
            match lifecycle::execute_with_approval(
                action,
                flags.config.as_deref(),
                flags.approved_digest,
            ) {
                Ok(result) => {
                    println!("{result}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("flr: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        "connector" => connector::main(&args[1..]),
        _ => {
            usage();
            ExitCode::FAILURE
        }
    }
}
