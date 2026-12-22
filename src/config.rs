//! spec: openspec/changes/bootstrap-leshy/specs/configuration/spec.md

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use crate::trap::Trap;

const PREFIX: &str = "LESHY_";
const MIN_KEY_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    Report,
    #[default]
    Decoy,
    Block,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DecoyWhen {
    #[default]
    NotFound,
    Always,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey(String);

impl SecretKey {
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(redacted)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub upstream: String,
    pub listen: SocketAddr,
    pub metrics_listen: Option<SocketAddr>,
    pub mode: Mode,
    pub decoy_when: DecoyWhen,
    pub request_timeout: Duration,
    pub header_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_connections: usize,
    pub max_header_bytes: usize,
    pub trusted_proxy_hops: usize,
    pub flag_ttl: Duration,
    pub flag_capacity: usize,
    pub secret_key: Option<SecretKey>,
    pub disabled_traps: Vec<Trap>,
    pub breadcrumbs: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    MissingUpstream,
    Unknown(String),
    Invalid {
        name: String,
        expected: &'static str,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingUpstream => f.write_str("LESHY_UPSTREAM is required"),
            Self::Unknown(name) => write!(f, "unknown setting {name}"),
            Self::Invalid { name, expected } => write!(f, "{name}: expected {expected}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    pub fn from_vars(
        vars: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, ConfigError> {
        let mut config = Self {
            upstream: String::new(),
            listen: SocketAddr::from(([0, 0, 0, 0], 8080)),
            metrics_listen: None,
            mode: Mode::default(),
            decoy_when: DecoyWhen::default(),
            request_timeout: Duration::from_secs(30),
            header_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            max_connections: 1024,
            max_header_bytes: 16 * 1024,
            trusted_proxy_hops: 0,
            flag_ttl: Duration::from_secs(3600),
            flag_capacity: 10_000,
            secret_key: None,
            disabled_traps: Vec::new(),
            breadcrumbs: false,
        };
        for (name, value) in vars {
            if name.starts_with(PREFIX) {
                config.set(name, value)?;
            }
        }
        if config.upstream.is_empty() {
            return Err(ConfigError::MissingUpstream);
        }
        Ok(config)
    }

    fn set(&mut self, name: String, value: String) -> Result<(), ConfigError> {
        let invalid = |expected| ConfigError::Invalid {
            name: name.clone(),
            expected,
        };
        match name.as_str() {
            "LESHY_UPSTREAM" => {
                self.upstream = upstream(&value).ok_or_else(|| invalid("http://host:port"))?;
            }
            "LESHY_LISTEN" => {
                self.listen = value.parse().ok().ok_or_else(|| invalid("ip:port"))?;
            }
            "LESHY_METRICS_LISTEN" => {
                self.metrics_listen = Some(value.parse().ok().ok_or_else(|| invalid("ip:port"))?);
            }
            "LESHY_MODE" => {
                self.mode = match value.as_str() {
                    "report" => Mode::Report,
                    "decoy" => Mode::Decoy,
                    "block" => Mode::Block,
                    _ => return Err(invalid("report, decoy or block")),
                };
            }
            "LESHY_DECOY_WHEN" => {
                self.decoy_when = match value.as_str() {
                    "not-found" => DecoyWhen::NotFound,
                    "always" => DecoyWhen::Always,
                    _ => return Err(invalid("not-found or always")),
                };
            }
            "LESHY_REQUEST_TIMEOUT_MS" => {
                self.request_timeout = millis(&value).ok_or_else(|| invalid("milliseconds > 0"))?;
            }
            "LESHY_HEADER_TIMEOUT_MS" => {
                self.header_timeout = millis(&value).ok_or_else(|| invalid("milliseconds > 0"))?;
            }
            "LESHY_IDLE_TIMEOUT_MS" => {
                self.idle_timeout = millis(&value).ok_or_else(|| invalid("milliseconds > 0"))?;
            }
            "LESHY_MAX_CONNECTIONS" => {
                self.max_connections = positive(&value).ok_or_else(|| invalid("a number > 0"))?;
            }
            "LESHY_MAX_HEADER_BYTES" => {
                self.max_header_bytes = positive(&value)
                    .filter(|bytes| *bytes >= 8192)
                    .ok_or_else(|| invalid("a number >= 8192"))?;
            }
            "LESHY_TRUSTED_PROXY_HOPS" => {
                self.trusted_proxy_hops = value.parse().ok().ok_or_else(|| invalid("a number"))?;
            }
            "LESHY_FLAG_TTL_SECS" => {
                let secs = positive(&value)
                    .and_then(|secs| u64::try_from(secs).ok())
                    .ok_or_else(|| invalid("seconds > 0"))?;
                self.flag_ttl = Duration::from_secs(secs);
            }
            "LESHY_FLAG_CAPACITY" => {
                self.flag_capacity = positive(&value).ok_or_else(|| invalid("a number > 0"))?;
            }
            "LESHY_SECRET_KEY" => {
                if value.len() < MIN_KEY_BYTES {
                    return Err(invalid("at least 32 bytes"));
                }
                self.secret_key = Some(SecretKey(value));
            }
            "LESHY_DISABLED_TRAPS" => {
                self.disabled_traps = value
                    .split(',')
                    .map(str::trim)
                    .filter(|id| !id.is_empty())
                    .map(Trap::from_id)
                    .collect::<Option<_>>()
                    .ok_or_else(|| invalid("a comma separated list of trap ids"))?;
            }
            "LESHY_BREADCRUMBS" => {
                self.breadcrumbs = value.parse().ok().ok_or_else(|| invalid("true or false"))?;
            }
            _ => return Err(ConfigError::Unknown(name)),
        }
        Ok(())
    }
}

fn upstream(value: &str) -> Option<String> {
    let authority = value.strip_prefix("http://")?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    let (host, port) = authority.rsplit_once(':')?;
    let plain = !host.is_empty() && !authority.contains(['/', '@', '?', '#', ' ']);
    (plain && port.parse::<u16>().is_ok()).then(|| authority.to_owned())
}

fn positive(value: &str) -> Option<usize> {
    value.parse().ok().filter(|number| *number > 0)
}

fn millis(value: &str) -> Option<Duration> {
    value
        .parse()
        .ok()
        .filter(|millis| *millis > 0)
        .map(Duration::from_millis)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Config, ConfigError, Mode};

    fn load(extra: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let base = [("LESHY_UPSTREAM", "http://app:3000")];
        Config::from_vars(
            base.iter()
                .chain(extra)
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )
    }

    #[test]
    fn upstream_alone_is_enough() {
        let config = load(&[]).unwrap();
        assert_eq!(config.upstream, "app:3000");
        assert_eq!(config.mode, Mode::Decoy);
        assert_eq!(config.request_timeout, Duration::from_secs(30));
    }

    #[test]
    fn request_timeout_is_configurable() {
        let config = load(&[("LESHY_REQUEST_TIMEOUT_MS", "1500")]).unwrap();
        assert_eq!(config.request_timeout, Duration::from_millis(1500));
    }

    #[test]
    fn a_misspelled_setting_stops_startup() {
        assert_eq!(
            load(&[("LESHY_MOED", "block")]),
            Err(ConfigError::Unknown("LESHY_MOED".to_owned()))
        );
    }

    #[test]
    fn upstream_must_be_plain_http_host_and_port() {
        for value in [
            "https://app:443",
            "http://app",
            "http://u@app:1",
            "http://app:1/x",
        ] {
            assert!(
                matches!(
                    load(&[("LESHY_UPSTREAM", value)]),
                    Err(ConfigError::Invalid { .. })
                ),
                "{value}"
            );
        }
    }

    #[test]
    fn debug_output_never_contains_the_key() {
        let key = "k".repeat(32);
        let config = load(&[("LESHY_SECRET_KEY", &key)]).unwrap();
        assert!(!format!("{config:?}").contains(&key));
    }
}
