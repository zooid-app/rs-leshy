use std::process::ExitCode;

use rs_leshy::config::Config;

fn main() -> ExitCode {
    let vars = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)));
    match Config::from_vars(vars) {
        Ok(_) => eprintln!("leshy: the proxy is not implemented yet"),
        Err(error) => eprintln!("leshy: {error}"),
    }
    ExitCode::FAILURE
}
