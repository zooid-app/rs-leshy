//! spec: openspec/changes/bootstrap-leshy/specs/configuration/spec.md
//! spec: openspec/changes/bootstrap-leshy/specs/observability/spec.md

use std::process::ExitCode;
use std::sync::Arc;

use rs_leshy::config::{Config, Mode};
use rs_leshy::hooks;
use rs_leshy::telemetry::{self, Metrics};

const KEY_BYTES: usize = 32;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("lures") => match lures() {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        },
        Some(_) => {
            eprintln!("usage: leshy [lures]");
            ExitCode::from(2)
        }
        None => match run_server().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        },
    }
}

fn environment() -> Vec<(String, String)> {
    std::env::vars().collect()
}

fn load_config() -> Result<Config, String> {
    Config::from_vars(environment()).map_err(|error| error.to_string())
}

fn resolve_key(config: &Config) -> Result<Vec<u8>, String> {
    if let Some(key) = &config.secret_key {
        return Ok(key.as_bytes().to_vec());
    }
    let mut buf = [0u8; KEY_BYTES];
    getrandom::fill(&mut buf).map_err(|error| format!("failed to generate secret key: {error}"))?;
    eprintln!(
        "warning: LESHY_SECRET_KEY is not set; using an ephemeral key, so minted secrets will not verify after restart"
    );
    Ok(buf.to_vec())
}

fn lures() -> Result<(), String> {
    let mut vars = environment();
    if !vars.iter().any(|(name, _)| name == "LESHY_UPSTREAM") {
        vars.push(("LESHY_UPSTREAM".to_owned(), "http://localhost:1".to_owned()));
    }
    let config = Config::from_vars(vars).map_err(|error| error.to_string())?;
    let key = resolve_key(&config)?;
    let origin = config
        .public_url
        .clone()
        .unwrap_or_else(|| format!("http://localhost:{}", config.listen.port()));
    for (name, content) in hooks::lures(&key, &origin, &config.prefix) {
        println!("=== {name} ===");
        print!("{content}");
        if !content.ends_with('\n') {
            println!();
        }
    }
    Ok(())
}

async fn run_server() -> Result<(), String> {
    let config = load_config()?;
    let key = resolve_key(&config)?;
    if config.mode == Mode::Block && config.trusted_proxy_hops == 0 {
        eprintln!(
            "warning: LESHY_MODE=block with LESHY_TRUSTED_PROXY_HOPS=0 will not block private or loopback clients"
        );
    }
    let metrics = Arc::new(Metrics::new());
    if let Some(addr) = config.metrics_listen {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|error| format!("LESHY_METRICS_LISTEN {addr}: {error}"))?;
        let metrics = Arc::clone(&metrics);
        tokio::spawn(async move {
            telemetry::serve_metrics(listener, metrics).await;
        });
    }
    rs_leshy::proxy::run(config, key, metrics)
        .await
        .map_err(|error| format!("listen: {error}"))
}
