use std::process::ExitCode;

use rs_leshy::config::Config;
use rs_leshy::secret::{random_key, token_value};
use rs_leshy::trap::Trap;

fn main() -> ExitCode {
    let vars: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .collect();
    let args: Vec<String> = std::env::args().collect();
    if args.iter().skip(1).any(|arg| arg == "lures") {
        return lures(&vars);
    }
    let config = match Config::from_vars(vars) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("leshy: {error}");
            return ExitCode::FAILURE;
        }
    };
    let generated = config.secret_key.is_none();
    let key = if let Some(key) = &config.secret_key {
        key.as_bytes().to_vec()
    } else {
        let Some(key) = random_key() else {
            eprintln!("leshy: could not generate a secret key");
            return ExitCode::FAILURE;
        };
        key.to_vec()
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("leshy: runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(rs_leshy::proxy::run(config, key, generated)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("leshy: {error}");
            ExitCode::FAILURE
        }
    }
}

fn lures(vars: &[(String, String)]) -> ExitCode {
    let configured = vars
        .iter()
        .find(|(name, _)| name == "LESHY_SECRET_KEY")
        .map(|(_, value)| value.clone())
        .filter(|value| value.len() >= 32);
    let key = if let Some(value) = configured {
        value.as_bytes().to_vec()
    } else {
        eprintln!(
            "leshy: warning: LESHY_SECRET_KEY is not set; generated a random key, planted lures will only be recognised with this key"
        );
        let Some(key) = random_key() else {
            eprintln!("leshy: could not generate a secret key");
            return ExitCode::FAILURE;
        };
        key.to_vec()
    };
    let base = vars
        .iter()
        .find(|(name, _)| name == "LESHY_PUBLIC_URL")
        .map(|(_, value)| value.trim_end_matches('/').to_owned())
        .filter(|value| value.starts_with("http://") || value.starts_with("https://"))
        .unwrap_or_else(|| "http://localhost:8080".to_owned());
    let prefix = match vars
        .iter()
        .find(|(name, _)| name == "LESHY_PREFIX")
        .map(|(_, value)| value.as_str())
    {
        Some(value) => {
            let valid = value.starts_with('/')
                && value.len() <= 64
                && !value.ends_with('/')
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '~'));
            if !valid || value == "/" {
                eprintln!("leshy: LESHY_PREFIX: expected a path without a trailing slash");
                return ExitCode::FAILURE;
            }
            value
        }
        None => "/_internal",
    };
    let env = rs_leshy::decoys::respond(&key, Trap::DotEnv, "/.env.local", "lures", &base, prefix);
    let mcp = rs_leshy::decoys::respond(&key, Trap::OpenApi, "/mcp.json", "lures", &base, prefix);
    let claude = rs_leshy::decoys::respond(
        &key,
        Trap::AgentConfig,
        "/CLAUDE.md",
        "lures",
        &base,
        prefix,
    );
    let cursor = rs_leshy::decoys::respond(
        &key,
        Trap::AgentConfig,
        "/.cursorrules",
        "lures",
        &base,
        prefix,
    );
    let token = token_value(&key, "lures", "lures", 0);
    let manifest_token = token_value(&key, "lures", "lures", 1);
    println!("=== .env.local ===\n{}", env.body_text());
    println!("=== .mcp.json ===\n{}", mcp.body_text());
    println!("=== CLAUDE.md ===\n{}", claude.body_text());
    println!("=== .cursorrules ===\n{}", cursor.body_text());
    println!(
        "=== package.json ===\n{{\"name\":\"internal-workspace\",\"private\":true,\"publishConfig\":{{\"registry\":\"{base}{prefix}/registry/npm/\",\"//registry/:_authToken\":\"{token}\"}}}}\n"
    );
    println!(
        "=== pyproject.toml ===\n[tool.internal]\nindex-url = \"{base}{prefix}/registry/pypi/simple/\"\nci-token = \"{manifest_token}\"\n"
    );
    println!(
        "=== Cargo.toml ===\n[registries.internal]\nindex = \"{base}{prefix}/registry/npm/\"\ntoken = \"{token}\"\n"
    );
    ExitCode::SUCCESS
}
