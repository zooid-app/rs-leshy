//! spec: openspec/changes/bootstrap-leshy/specs/configuration/spec.md

use std::cmp::Ordering;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::routes;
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Aggressiveness {
    #[default]
    Safe,
    Balanced,
    Aggressive,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey(String);

impl SecretKey {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(redacted)")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

impl Cidr {
    pub fn parse(value: &str) -> Option<Self> {
        let (addr, prefix) = value.split_once('/')?;
        let addr: IpAddr = addr.trim().parse().ok()?;
        let prefix: u8 = prefix.trim().parse().ok()?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max {
            return None;
        }
        Some(Self { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let net = net.octets();
                let ip = ip.octets();
                masked_eq(&net, &ip, self.prefix)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let net = net.octets();
                let ip = ip.octets();
                masked_eq(&net, &ip, self.prefix)
            }
            _ => false,
        }
    }
}

impl fmt::Debug for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

const MASKS: [u8; 9] = [0x00, 0x80, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff];

fn masked_eq(net: &[u8], ip: &[u8], prefix: u8) -> bool {
    let full = usize::from(prefix.checked_shr(3).unwrap_or(0));
    let partial = prefix & 7;
    for (index, (a, b)) in net.iter().zip(ip.iter()).enumerate() {
        match index.cmp(&full) {
            Ordering::Less => {
                if a != b {
                    return false;
                }
            }
            Ordering::Equal => {
                let Some(mask) = MASKS.get(usize::from(partial)) else {
                    return false;
                };
                return (a & mask) == (b & mask);
            }
            Ordering::Greater => break,
        }
    }
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switches {
    pub breadcrumbs: bool,
    pub inject_links: bool,
    pub disruption: bool,
}

impl Default for Switches {
    fn default() -> Self {
        Self {
            breadcrumbs: false,
            inject_links: false,
            disruption: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Actions {
    pub isolate: bool,
    pub shadow_writes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sequence {
    pub first: String,
    pub second: String,
    pub window: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub upstream: String,
    pub listen: SocketAddr,
    pub metrics_listen: Option<SocketAddr>,
    pub mode: Mode,
    pub decoy_when: DecoyWhen,
    pub aggressiveness: Aggressiveness,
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
    pub switches: Switches,
    pub wave_threshold: usize,
    pub wave_window: Duration,
    pub allow_cidrs: Vec<Cidr>,
    pub allow_paths: Vec<String>,
    pub allow_token: Option<String>,
    pub block_cidrs: Vec<Cidr>,
    pub ja4_header: Option<String>,
    pub tarpit: Option<Duration>,
    pub inject_links: bool,
    pub decoy_hosts: Vec<String>,
    pub actions: Actions,
    pub public_url: Option<String>,
    pub prefix: String,
    pub app_paths: Vec<String>,
    pub openapi_url: Option<String>,
    pub openapi_refresh: Duration,
    pub protected_writes: Vec<String>,
    pub form_routes: Vec<String>,
    pub sequences: Vec<Sequence>,
    pub shadow_upstream: Option<String>,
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
            aggressiveness: Aggressiveness::default(),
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
            switches: Switches::default(),
            wave_threshold: 15,
            wave_window: Duration::from_secs(60),
            allow_cidrs: Vec::new(),
            allow_paths: Vec::new(),
            allow_token: None,
            block_cidrs: Vec::new(),
            ja4_header: None,
            tarpit: None,
            inject_links: false,
            decoy_hosts: Vec::new(),
            actions: Actions::default(),
            public_url: None,
            prefix: "/_internal".to_owned(),
            app_paths: Vec::new(),
            openapi_url: None,
            openapi_refresh: Duration::from_secs(60),
            protected_writes: Vec::new(),
            form_routes: Vec::new(),
            sequences: Vec::new(),
            shadow_upstream: None,
        };
        for (name, value) in vars {
            if name.starts_with(PREFIX) {
                config.set(&name, &value)?;
            }
        }
        if config.upstream.is_empty() {
            return Err(ConfigError::MissingUpstream);
        }
        Ok(config)
    }

    fn set(&mut self, name: &str, value: &str) -> Result<(), ConfigError> {
        let handled = self.set_addresses(name, value)?
            || self.set_limits(name, value)?
            || self.set_detection(name, value)?
            || self.set_deception(name, value)?
            || self.set_routes(name, value)?
            || self.set_writes(name, value)?
            || self.set_secrets(name, value)?;
        if handled {
            Ok(())
        } else {
            Err(ConfigError::Unknown(name.to_owned()))
        }
    }

    fn set_addresses(&mut self, name: &str, value: &str) -> Result<bool, ConfigError> {
        match name {
            "LESHY_UPSTREAM" => {
                self.upstream = parse_value(name, value, "http://host:port", upstream)?;
            }
            "LESHY_LISTEN" => {
                self.listen = parse_value(name, value, "ip:port", |v| v.parse().ok())?;
            }
            "LESHY_METRICS_LISTEN" => {
                self.metrics_listen =
                    Some(parse_value(name, value, "ip:port", |v| v.parse().ok())?);
            }
            "LESHY_TRUSTED_PROXY_HOPS" => {
                self.trusted_proxy_hops = parse_value(name, value, "a number", |v| v.parse().ok())?;
            }
            "LESHY_JA4_HEADER" => {
                self.ja4_header = Some(parse_value(name, value, "a header name", |v| {
                    let header = v.trim().to_ascii_lowercase();
                    is_header_name(&header).then_some(header)
                })?);
            }
            "LESHY_PUBLIC_URL" => {
                self.public_url = Some(parse_value(name, value, "http(s)://host[:port]", origin)?);
            }
            "LESHY_PREFIX" => {
                self.prefix = parse_value(name, value, "an absolute path", prefix)?;
            }
            "LESHY_SHADOW_UPSTREAM" => {
                self.shadow_upstream =
                    Some(parse_value(name, value, "http://host:3000", upstream)?);
            }
            "LESHY_DECOY_HOSTS" => {
                self.decoy_hosts = parse_value(name, value, "comma separated hosts", hosts)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn set_limits(&mut self, name: &str, value: &str) -> Result<bool, ConfigError> {
        match name {
            "LESHY_REQUEST_TIMEOUT_MS" => {
                self.request_timeout = parse_value(name, value, "milliseconds > 0", millis)?;
            }
            "LESHY_HEADER_TIMEOUT_MS" => {
                self.header_timeout = parse_value(name, value, "milliseconds > 0", millis)?;
            }
            "LESHY_IDLE_TIMEOUT_MS" => {
                self.idle_timeout = parse_value(name, value, "milliseconds > 0", millis)?;
            }
            "LESHY_MAX_CONNECTIONS" => {
                self.max_connections = parse_value(name, value, "a number > 0", positive)?;
            }
            "LESHY_MAX_HEADER_BYTES" => {
                self.max_header_bytes = parse_value(name, value, "a number >= 8192", |v| {
                    positive(v).filter(|bytes| *bytes >= 8192)
                })?;
            }
            "LESHY_FLAG_TTL_SECS" => {
                self.flag_ttl = parse_value(name, value, "seconds > 0", seconds)?;
            }
            "LESHY_FLAG_CAPACITY" => {
                self.flag_capacity = parse_value(name, value, "a number > 0", positive)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn set_detection(&mut self, name: &str, value: &str) -> Result<bool, ConfigError> {
        match name {
            "LESHY_ALLOW_CIDRS" => {
                self.allow_cidrs = parse_value(name, value, "comma separated CIDRs", cidrs)?;
            }
            "LESHY_ALLOW_PATHS" => {
                self.allow_paths = parse_value(name, value, "comma separated paths", paths)?;
            }
            "LESHY_BLOCK_CIDRS" => {
                self.block_cidrs = parse_value(name, value, "comma separated CIDRs", cidrs)?;
            }
            "LESHY_WAVE_THRESHOLD" => {
                self.wave_threshold = parse_value(name, value, "a number > 0", positive)?;
            }
            "LESHY_WAVE_WINDOW_SECS" => {
                self.wave_window = parse_value(name, value, "seconds > 0", seconds)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn set_deception(&mut self, name: &str, value: &str) -> Result<bool, ConfigError> {
        match name {
            "LESHY_MODE" => {
                self.mode = parse_value(name, value, "report, decoy or block", |v| match v {
                    "report" => Some(Mode::Report),
                    "decoy" => Some(Mode::Decoy),
                    "block" => Some(Mode::Block),
                    _ => None,
                })?;
            }
            "LESHY_DECOY_WHEN" => {
                self.decoy_when = parse_value(name, value, "not-found or always", |v| match v {
                    "not-found" => Some(DecoyWhen::NotFound),
                    "always" => Some(DecoyWhen::Always),
                    _ => None,
                })?;
            }
            "LESHY_AGGRESSIVENESS" => {
                self.aggressiveness =
                    parse_value(name, value, "safe, balanced or aggressive", |v| match v {
                        "safe" => Some(Aggressiveness::Safe),
                        "balanced" => Some(Aggressiveness::Balanced),
                        "aggressive" => Some(Aggressiveness::Aggressive),
                        _ => None,
                    })?;
            }
            "LESHY_DISABLED_TRAPS" => {
                self.disabled_traps =
                    parse_value(name, value, "a comma separated list of trap ids", |v| {
                        v.split(',')
                            .map(str::trim)
                            .filter(|id| !id.is_empty())
                            .map(Trap::from_id)
                            .collect::<Option<Vec<_>>>()
                    })?;
            }
            "LESHY_BREADCRUMBS" => {
                self.switches.breadcrumbs = parse_value(name, value, "true or false", parse_bool)?;
            }
            "LESHY_INJECT_LINKS" => {
                self.switches.inject_links = parse_value(name, value, "true or false", parse_bool)?;
            }
            "LESHY_DISRUPTION" => {
                self.switches.disruption = parse_value(name, value, "true or false", parse_bool)?;
            }
            "LESHY_ISOLATE" => {
                self.actions.isolate = parse_value(name, value, "true or false", parse_bool)?;
            }
            "LESHY_TARPIT_MS" => {
                self.tarpit = Some(parse_value(name, value, "milliseconds > 0", millis)?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn set_routes(&mut self, name: &str, value: &str) -> Result<bool, ConfigError> {
        match name {
            "LESHY_APP_PATHS" => {
                self.app_paths =
                    parse_value(name, value, "comma separated path patterns", route_patterns)?;
            }
            "LESHY_OPENAPI_URL" => {
                self.openapi_url = Some(parse_value(
                    name,
                    value,
                    "an absolute http:// URL",
                    openapi_url,
                )?);
            }
            "LESHY_OPENAPI_REFRESH_SECS" => {
                self.openapi_refresh = parse_value(name, value, "seconds > 0", seconds)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn set_writes(&mut self, name: &str, value: &str) -> Result<bool, ConfigError> {
        match name {
            "LESHY_SHADOW_WRITES" => {
                self.actions.shadow_writes = parse_value(name, value, "true or false", parse_bool)?;
            }
            "LESHY_PROTECTED_WRITES" => {
                self.protected_writes = parse_value(name, value, "comma separated paths", paths)?;
            }
            "LESHY_FORM_ROUTES" => {
                self.form_routes = parse_value(name, value, "comma separated paths", paths)?;
            }
            "LESHY_SEQUENCES" => {
                self.sequences = parse_value(name, value, "first>second:seconds pairs", sequences)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn set_secrets(&mut self, name: &str, value: &str) -> Result<bool, ConfigError> {
        match name {
            "LESHY_SECRET_KEY" => {
                if value.len() < MIN_KEY_BYTES {
                    return Err(ConfigError::Invalid {
                        name: name.to_owned(),
                        expected: "at least 32 bytes",
                    });
                }
                self.secret_key = Some(SecretKey(value.to_owned()));
            }
            "LESHY_ALLOW_TOKEN" => {
                if value.len() < 16 {
                    return Err(ConfigError::Invalid {
                        name: name.to_owned(),
                        expected: "at least 16 characters",
                    });
                }
                self.allow_token = Some(value.to_owned());
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

fn parse_value<T>(
    name: &str,
    value: &str,
    expected: &'static str,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Result<T, ConfigError> {
    parse(value).ok_or_else(|| ConfigError::Invalid {
        name: name.to_owned(),
        expected,
    })
}

fn seconds(value: &str) -> Option<Duration> {
    positive(value)
        .and_then(|secs| u64::try_from(secs).ok())
        .map(Duration::from_secs)
}
fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn upstream(value: &str) -> Option<String> {
    let authority = value.strip_prefix("http://")?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    let (host, port) = authority.rsplit_once(':')?;
    let plain = !host.is_empty() && !authority.contains(['/', '@', '?', '#', ' ']);
    (plain && port.parse::<u16>().is_ok()).then(|| authority.to_owned())
}

fn origin(value: &str) -> Option<String> {
    let trimmed = value.trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    if rest.is_empty() || rest.contains(['/', '@', '?', '#', ' ']) {
        return None;
    }
    let host = rest.rsplit_once(':').map_or(rest, |(host, port)| {
        if port.parse::<u16>().is_ok() {
            host
        } else {
            ""
        }
    });
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return None;
    }
    let valid = host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':'));
    valid.then(|| trimmed.to_owned())
}

fn prefix(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if !trimmed.starts_with('/') || trimmed.len() > 128 {
        return None;
    }
    let trimmed = trimmed.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let valid = trimmed
        .chars()
        .all(|c| !c.is_control() && !c.is_whitespace() && !matches!(c, '?' | '#' | '"'));
    valid.then(|| trimmed.to_owned())
}

fn cidrs(value: &str) -> Option<Vec<Cidr>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(Cidr::parse)
        .collect()
}

fn route_patterns(value: &str) -> Option<Vec<String>> {
    let list: Vec<String> = value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect();
    if list.len() > routes::MAX_PATTERNS {
        return None;
    }
    list.iter()
        .all(|pattern| routes::parse_pattern(pattern).is_some())
        .then_some(list)
}

fn openapi_url(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains(['@', '?', '#'])
    {
        return None;
    }
    let uri: http::Uri = trimmed.parse().ok()?;
    (uri.scheme_str() == Some("http")
        && uri.authority().is_some()
        && uri.host().is_some()
        && uri.path().starts_with('/'))
    .then(|| trimmed.to_owned())
}

fn paths(value: &str) -> Option<Vec<String>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            let valid = part.starts_with('/') && !part.chars().any(char::is_whitespace);
            valid.then(|| part.to_owned())
        })
        .collect()
}

fn hosts(value: &str) -> Option<Vec<String>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            let host = part.to_ascii_lowercase();
            let valid = !host.is_empty()
                && host.len() <= 253
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
            valid.then_some(host)
        })
        .collect()
}

fn sequences(value: &str) -> Option<Vec<Sequence>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (pair, window) = part.rsplit_once(':')?;
            let (first, second) = pair.split_once('>')?;
            let first = first.trim();
            let second = second.trim();
            let window: u64 = window.trim().parse().ok()?;
            if window == 0
                || !first.starts_with('/')
                || !second.starts_with('/')
                || first.chars().any(char::is_whitespace)
                || second.chars().any(char::is_whitespace)
            {
                return None;
            }
            Some(Sequence {
                first: first.to_owned(),
                second: second.to_owned(),
                window: Duration::from_secs(window),
            })
        })
        .collect()
}

fn is_header_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.chars().all(|c| {
            c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || matches!(
                    c,
                    '!' | '#'
                        | '$'
                        | '%'
                        | '&'
                        | '\''
                        | '*'
                        | '+'
                        | '-'
                        | '.'
                        | '^'
                        | '_'
                        | '`'
                        | '|'
                        | '~'
                )
        })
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
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use super::{Aggressiveness, Cidr, Config, ConfigError, Mode};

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
        assert_eq!(config.aggressiveness, Aggressiveness::Safe);
        assert_eq!(config.request_timeout, Duration::from_secs(30));
        assert_eq!(config.wave_threshold, 15);
        assert_eq!(config.wave_window, Duration::from_secs(60));
        assert_eq!(config.prefix, "/_internal");
        assert!(config.switches.disruption);
        assert!(!config.actions.isolate);
        assert!(config.tarpit.is_none());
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

    #[test]
    fn detection_and_trust_settings_parse() {
        let config = load(&[
            ("LESHY_WAVE_THRESHOLD", "30"),
            ("LESHY_WAVE_WINDOW_SECS", "120"),
            ("LESHY_ALLOW_CIDRS", "10.0.0.0/8, ::1/128"),
            ("LESHY_ALLOW_PATHS", "/health, /status"),
            ("LESHY_ALLOW_TOKEN", "0123456789abcdef"),
            ("LESHY_BLOCK_CIDRS", "192.0.2.0/24"),
            ("LESHY_JA4_HEADER", "X-JA4-Fingerprint"),
        ])
        .unwrap();
        assert_eq!(config.wave_threshold, 30);
        assert_eq!(config.wave_window, Duration::from_secs(120));
        assert_eq!(config.allow_cidrs.len(), 2);
        assert_eq!(config.allow_paths, vec!["/health", "/status"]);
        assert_eq!(config.allow_token.as_deref(), Some("0123456789abcdef"));
        assert_eq!(config.block_cidrs.len(), 1);
        assert_eq!(config.ja4_header.as_deref(), Some("x-ja4-fingerprint"));
    }

    #[test]
    fn deception_settings_parse() {
        let config = load(&[
            ("LESHY_TARPIT_MS", "500"),
            ("LESHY_INJECT_LINKS", "true"),
            ("LESHY_DECOY_HOSTS", "staging.internal,qa.internal"),
            ("LESHY_DISRUPTION", "false"),
            ("LESHY_ISOLATE", "true"),
            ("LESHY_PUBLIC_URL", "https://decoy.example.net/"),
            ("LESHY_PREFIX", "/reserved/"),
        ])
        .unwrap();
        assert_eq!(config.tarpit, Some(Duration::from_millis(500)));
        assert!(config.switches.inject_links);
        assert_eq!(config.decoy_hosts, vec!["staging.internal", "qa.internal"]);
        assert!(!config.switches.disruption);
        assert!(config.actions.isolate);
        assert_eq!(
            config.public_url.as_deref(),
            Some("https://decoy.example.net")
        );
        assert_eq!(config.prefix, "/reserved");
    }

    #[test]
    fn route_ownership_settings_parse() {
        let config = load(&[
            ("LESHY_APP_PATHS", "/api/users/{id}, /static/*"),
            ("LESHY_OPENAPI_URL", "http://127.0.0.1:9001/openapi.json"),
            ("LESHY_OPENAPI_REFRESH_SECS", "30"),
        ])
        .unwrap();
        assert_eq!(config.app_paths, vec!["/api/users/{id}", "/static/*"]);
        assert_eq!(
            config.openapi_url.as_deref(),
            Some("http://127.0.0.1:9001/openapi.json")
        );
        assert_eq!(config.openapi_refresh, Duration::from_secs(30));
    }

    #[test]
    fn write_and_routing_settings_parse() {
        let config = load(&[
            ("LESHY_SHADOW_WRITES", "true"),
            ("LESHY_PROTECTED_WRITES", "/account/email, /account/payout"),
            ("LESHY_FORM_ROUTES", "/account/edit"),
            ("LESHY_SEQUENCES", "/account/email>/account/payout:300"),
            ("LESHY_SHADOW_UPSTREAM", "http://shadow:9000"),
        ])
        .unwrap();
        assert!(config.actions.shadow_writes);
        assert_eq!(config.protected_writes.len(), 2);
        assert_eq!(config.form_routes, vec!["/account/edit"]);
        assert_eq!(config.sequences.len(), 1);
        assert_eq!(config.sequences[0].first, "/account/email");
        assert_eq!(config.sequences[0].window, Duration::from_secs(300));
        assert_eq!(config.shadow_upstream.as_deref(), Some("shadow:9000"));
    }

    #[test]
    fn cidr_contains_matches_network_and_prefix() {
        let v4 = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(v4.contains(IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7))));
        assert!(!v4.contains(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))));
        let partial = Cidr::parse("192.168.1.0/25").unwrap();
        assert!(partial.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 127))));
        assert!(!partial.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 128))));
        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains(IpAddr::V6("2001:db8:1::1".parse::<Ipv6Addr>().unwrap())));
        assert!(!v6.contains(IpAddr::V6("2001:db9::1".parse::<Ipv6Addr>().unwrap())));
        assert!(v4.contains(IpAddr::V6("::ffff:10.0.0.1".parse::<Ipv6Addr>().unwrap())));
        assert!(Cidr::parse("10.0.0.0/33").is_none());
    }

    #[test]
    fn invalid_values_are_rejected() {
        for (name, value) in [
            ("LESHY_MAX_HEADER_BYTES", "100"),
            ("LESHY_WAVE_THRESHOLD", "0"),
            ("LESHY_ALLOW_CIDRS", "not-a-cidr"),
            ("LESHY_ALLOW_PATHS", "relative"),
            ("LESHY_ALLOW_TOKEN", "short"),
            ("LESHY_JA4_HEADER", "bad header"),
            ("LESHY_PUBLIC_URL", "ftp://app"),
            ("LESHY_PREFIX", "/"),
            ("LESHY_SHADOW_UPSTREAM", "https://shadow:1"),
            ("LESHY_SEQUENCES", "/a>/b:0"),
            ("LESHY_APP_PATHS", "relative"),
            ("LESHY_APP_PATHS", "/api/{id"),
            ("LESHY_OPENAPI_URL", "https://docs.internal/openapi.json"),
            (
                "LESHY_OPENAPI_URL",
                "http://user@docs.internal/openapi.json",
            ),
            (
                "LESHY_OPENAPI_URL",
                "http://docs.internal/openapi.json?token=1",
            ),
            ("LESHY_OPENAPI_REFRESH_SECS", "0"),
        ] {
            assert!(
                matches!(load(&[(name, value)]), Err(ConfigError::Invalid { .. })),
                "{name}={value}"
            );
        }
    }
    #[test]
    fn aggressiveness_parses_all_levels_and_rejects_unknown() {
        assert_eq!(
            load(&[("LESHY_AGGRESSIVENESS", "balanced")])
                .unwrap()
                .aggressiveness,
            Aggressiveness::Balanced
        );
        assert_eq!(
            load(&[("LESHY_AGGRESSIVENESS", "aggressive")])
                .unwrap()
                .aggressiveness,
            Aggressiveness::Aggressive
        );
        assert_eq!(
            load(&[("LESHY_AGGRESSIVENESS", "safe")])
                .unwrap()
                .aggressiveness,
            Aggressiveness::Safe
        );
        assert!(matches!(
            load(&[("LESHY_AGGRESSIVENESS", "loud")]),
            Err(ConfigError::Invalid { name, .. }) if name == "LESHY_AGGRESSIVENESS"
        ));
    }
}
