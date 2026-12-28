//! spec: openspec/specs/configuration/spec.md

use std::cmp::Ordering;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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
pub struct SequenceRule {
    pub first: String,
    pub second: String,
    pub window: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeceptionSwitches {
    pub breadcrumbs: bool,
    pub inject_links: bool,
    pub disruption: bool,
}

impl Default for DeceptionSwitches {
    fn default() -> Self {
        Self {
            breadcrumbs: false,
            inject_links: false,
            disruption: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ActionSwitches {
    pub isolate: bool,
    pub shadow_writes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub upstream: String,
    pub listen: SocketAddr,
    pub metrics_listen: Option<SocketAddr>,
    pub dashboard_listen: Option<SocketAddr>,
    pub dashboard_retention: Duration,
    pub dashboard_capacity: usize,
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
    pub deception: DeceptionSwitches,
    pub wave_threshold: usize,
    pub wave_window: Duration,
    pub allow_cidrs: Vec<Cidr>,
    pub allow_paths: Vec<String>,
    pub allow_token: Option<String>,
    pub block_cidrs: Vec<Cidr>,
    pub ja4_header: Option<String>,
    pub tarpit: Option<Duration>,
    pub decoy_hosts: Vec<String>,
    pub actions: ActionSwitches,
    pub public_url: Option<String>,
    pub prefix: String,
    pub app_paths: Vec<String>,
    pub openapi_url: Option<String>,
    pub openapi_refresh: Duration,
    pub protected_writes: Vec<String>,
    pub form_routes: Vec<String>,
    pub sequences: Vec<SequenceRule>,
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
            dashboard_listen: None,
            dashboard_retention: Duration::from_hours(168),
            dashboard_capacity: 1000,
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
            deception: DeceptionSwitches::default(),
            wave_threshold: 15,
            wave_window: Duration::from_secs(60),
            allow_cidrs: Vec::new(),
            allow_paths: Vec::new(),
            allow_token: None,
            block_cidrs: Vec::new(),
            ja4_header: None,
            tarpit: None,
            decoy_hosts: Vec::new(),
            actions: ActionSwitches::default(),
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
        if self.set_basic(name, value)?
            || self.set_security(name, value)?
            || self.set_detection(name, value)?
            || self.set_deception(name, value)?
            || self.set_routes(name, value)?
            || self.set_actions(name, value)?
        {
            return Ok(());
        }
        Err(ConfigError::Unknown(name.to_owned()))
    }

    fn set_basic(&mut self, name: &str, value: &str) -> Result<bool, ConfigError> {
        let invalid = |expected| ConfigError::Invalid {
            name: name.to_owned(),
            expected,
        };
        match name {
            "LESHY_UPSTREAM" => {
                self.upstream = upstream(value).ok_or_else(|| invalid("http://host:port"))?;
            }
            "LESHY_LISTEN" => {
                self.listen = value.parse().ok().ok_or_else(|| invalid("ip:port"))?;
            }
            "LESHY_METRICS_LISTEN" => {
                self.metrics_listen = Some(value.parse().ok().ok_or_else(|| invalid("ip:port"))?);
            }
            "LESHY_DASHBOARD_LISTEN" => {
                self.dashboard_listen = Some(value.parse().ok().ok_or_else(|| invalid("ip:port"))?);
            }
            "LESHY_DASHBOARD_RETENTION_DAYS" => {
                let days = positive(value)
                    .and_then(|days| u64::try_from(days).ok())
                    .and_then(|days| days.checked_mul(86_400))
                    .ok_or_else(|| invalid("days > 0"))?;
                self.dashboard_retention = Duration::from_secs(days);
            }
            "LESHY_DASHBOARD_CAPACITY" => {
                self.dashboard_capacity = positive(value).ok_or_else(|| invalid("a number > 0"))?;
            }
            "LESHY_MODE" => {
                self.mode = match value {
                    "report" => Mode::Report,
                    "decoy" => Mode::Decoy,
                    "block" => Mode::Block,
                    _ => return Err(invalid("report, decoy or block")),
                };
            }
            "LESHY_DECOY_WHEN" => {
                self.decoy_when = match value {
                    "not-found" => DecoyWhen::NotFound,
                    "always" => DecoyWhen::Always,
                    _ => return Err(invalid("not-found or always")),
                };
            }
            "LESHY_AGGRESSIVENESS" => {
                self.aggressiveness = match value {
                    "safe" => Aggressiveness::Safe,
                    "balanced" => Aggressiveness::Balanced,
                    "aggressive" => Aggressiveness::Aggressive,
                    _ => return Err(invalid("safe, balanced or aggressive")),
                };
            }
            "LESHY_REQUEST_TIMEOUT_MS" => {
                self.request_timeout = millis(value).ok_or_else(|| invalid("milliseconds > 0"))?;
            }
            "LESHY_HEADER_TIMEOUT_MS" => {
                self.header_timeout = millis(value).ok_or_else(|| invalid("milliseconds > 0"))?;
            }
            "LESHY_IDLE_TIMEOUT_MS" => {
                self.idle_timeout = millis(value).ok_or_else(|| invalid("milliseconds > 0"))?;
            }
            "LESHY_MAX_CONNECTIONS" => {
                self.max_connections = positive(value).ok_or_else(|| invalid("a number > 0"))?;
            }
            "LESHY_MAX_HEADER_BYTES" => {
                self.max_header_bytes = positive(value)
                    .filter(|bytes| *bytes >= 8192)
                    .ok_or_else(|| invalid("a number >= 8192"))?;
            }
            "LESHY_TRUSTED_PROXY_HOPS" => {
                self.trusted_proxy_hops = value.parse().ok().ok_or_else(|| invalid("a number"))?;
            }
            "LESHY_FLAG_TTL_SECS" => {
                let secs = positive(value)
                    .and_then(|secs| u64::try_from(secs).ok())
                    .ok_or_else(|| invalid("seconds > 0"))?;
                self.flag_ttl = Duration::from_secs(secs);
            }
            "LESHY_FLAG_CAPACITY" => {
                self.flag_capacity = positive(value).ok_or_else(|| invalid("a number > 0"))?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn set_security(&mut self, name: &str, value: &str) -> Result<bool, ConfigError> {
        let invalid = |expected| ConfigError::Invalid {
            name: name.to_owned(),
            expected,
        };
        match name {
            "LESHY_SECRET_KEY" => {
                if value.len() < MIN_KEY_BYTES {
                    return Err(invalid("at least 32 bytes"));
                }
                self.secret_key = Some(SecretKey(value.to_owned()));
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
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn set_detection(&mut self, name: &str, value: &str) -> Result<bool, ConfigError> {
        let invalid = |expected| ConfigError::Invalid {
            name: name.to_owned(),
            expected,
        };
        match name {
            "LESHY_WAVE_THRESHOLD" => {
                self.wave_threshold = positive(value).ok_or_else(|| invalid("a number > 0"))?;
            }
            "LESHY_WAVE_WINDOW_SECS" => {
                let secs = positive(value)
                    .and_then(|secs| u64::try_from(secs).ok())
                    .ok_or_else(|| invalid("seconds > 0"))?;
                self.wave_window = Duration::from_secs(secs);
            }
            "LESHY_ALLOW_CIDRS" => {
                self.allow_cidrs = parse_list(value, Cidr::parse)
                    .ok_or_else(|| invalid("a comma separated list of CIDRs"))?;
            }
            "LESHY_ALLOW_PATHS" => {
                self.allow_paths = parse_list(value, path)
                    .ok_or_else(|| invalid("a comma separated list of paths"))?;
            }
            "LESHY_ALLOW_TOKEN" => {
                if value.len() < 16 || value.chars().any(char::is_whitespace) {
                    return Err(invalid("at least 16 characters without spaces"));
                }
                self.allow_token = Some(value.to_owned());
            }
            "LESHY_BLOCK_CIDRS" => {
                self.block_cidrs = parse_list(value, Cidr::parse)
                    .ok_or_else(|| invalid("a comma separated list of CIDRs"))?;
            }
            "LESHY_JA4_HEADER" => {
                if !header_token(value) {
                    return Err(invalid("a header name"));
                }
                self.ja4_header = Some(value.to_ascii_lowercase());
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn set_deception(&mut self, name: &str, value: &str) -> Result<bool, ConfigError> {
        let invalid = |expected| ConfigError::Invalid {
            name: name.to_owned(),
            expected,
        };
        match name {
            "LESHY_BREADCRUMBS" => {
                self.deception.breadcrumbs =
                    parse_bool(value).ok_or_else(|| invalid("true or false"))?;
            }
            "LESHY_TARPIT_MS" => {
                let millis = value
                    .parse::<u64>()
                    .map_err(|_error| invalid("milliseconds > 0"))?;
                if millis == 0 {
                    return Err(invalid("milliseconds > 0"));
                }
                self.tarpit = Some(Duration::from_millis(millis));
            }
            "LESHY_INJECT_LINKS" => {
                self.deception.inject_links =
                    parse_bool(value).ok_or_else(|| invalid("true or false"))?;
            }
            "LESHY_DECOY_HOSTS" => {
                self.decoy_hosts = parse_list(value, decoy_host)
                    .ok_or_else(|| invalid("a comma separated list of host names"))?;
            }
            "LESHY_DISRUPTION" => {
                self.deception.disruption =
                    parse_bool(value).ok_or_else(|| invalid("true or false"))?;
            }
            "LESHY_PUBLIC_URL" => {
                self.public_url =
                    Some(public_url(value).ok_or_else(|| invalid("http://host[:port]"))?);
            }
            "LESHY_PREFIX" => {
                self.prefix = prefix(value).ok_or_else(|| invalid("an absolute path"))?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn set_routes(&mut self, name: &str, value: &str) -> Result<bool, ConfigError> {
        let invalid = |expected| ConfigError::Invalid {
            name: name.to_owned(),
            expected,
        };
        match name {
            "LESHY_APP_PATHS" => {
                self.app_paths = route_patterns(value)
                    .ok_or_else(|| invalid("comma separated path patterns"))?;
            }
            "LESHY_OPENAPI_URL" => {
                self.openapi_url =
                    Some(openapi_url(value).ok_or_else(|| invalid("an absolute http:// URL"))?);
            }
            "LESHY_OPENAPI_REFRESH_SECS" => {
                self.openapi_refresh = seconds(value).ok_or_else(|| invalid("seconds > 0"))?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn set_actions(&mut self, name: &str, value: &str) -> Result<bool, ConfigError> {
        let invalid = |expected| ConfigError::Invalid {
            name: name.to_owned(),
            expected,
        };
        match name {
            "LESHY_ISOLATE" => {
                self.actions.isolate = parse_bool(value).ok_or_else(|| invalid("true or false"))?;
            }
            "LESHY_SHADOW_WRITES" => {
                self.actions.shadow_writes =
                    parse_bool(value).ok_or_else(|| invalid("true or false"))?;
            }
            "LESHY_PROTECTED_WRITES" => {
                self.protected_writes = parse_list(value, path)
                    .ok_or_else(|| invalid("a comma separated list of paths"))?;
            }
            "LESHY_FORM_ROUTES" => {
                self.form_routes = parse_list(value, path)
                    .ok_or_else(|| invalid("a comma separated list of paths"))?;
            }
            "LESHY_SEQUENCES" => {
                self.sequences = parse_list(value, sequence)
                    .ok_or_else(|| invalid("comma separated pairs like /a>/b@60"))?;
            }
            "LESHY_SHADOW_UPSTREAM" => {
                self.shadow_upstream =
                    Some(upstream(value).ok_or_else(|| invalid("http://host:port"))?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_list<T>(value: &str, parse_item: fn(&str) -> Option<T>) -> Option<Vec<T>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(parse_item)
        .collect()
}

fn path(value: &str) -> Option<String> {
    let ok = value.starts_with('/')
        && value.len() <= 128
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '~'));
    ok.then(|| value.to_owned())
}

fn header_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn decoy_host(value: &str) -> Option<String> {
    let value = value.to_ascii_lowercase();
    let ok = !value.is_empty()
        && value.len() <= 253
        && !value.starts_with('.')
        && !value.ends_with('.')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    ok.then_some(value)
}

fn public_url(value: &str) -> Option<String> {
    let trimmed = value.trim_end_matches('/');
    let (scheme, rest) = trimmed
        .strip_prefix("https://")
        .map(|rest| ("https", rest))
        .or_else(|| trimmed.strip_prefix("http://").map(|rest| ("http", rest)))?;
    let ok = !rest.is_empty()
        && rest.len() <= 253
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    ok.then(|| format!("{scheme}://{rest}"))
}

fn sequence(value: &str) -> Option<SequenceRule> {
    let (pair, window) = match value.rsplit_once('@') {
        Some((pair, secs)) => {
            let secs = secs.parse::<u64>().ok().filter(|secs| *secs > 0)?;
            (pair, Duration::from_secs(secs))
        }
        None => match value.rsplit_once(':') {
            Some((pair, secs)) => {
                let secs = secs.parse::<u64>().ok().filter(|secs| *secs > 0)?;
                (pair, Duration::from_secs(secs))
            }
            None => (value, Duration::from_secs(60)),
        },
    };
    let (first, second) = pair.split_once('>')?;
    Some(SequenceRule {
        first: path(first)?,
        second: path(second)?,
        window,
    })
}

fn seconds(value: &str) -> Option<Duration> {
    positive(value)
        .and_then(|secs| u64::try_from(secs).ok())
        .map(Duration::from_secs)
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

pub fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_private() || v4.is_loopback())
        }
    }
}

pub fn is_loopback_or_private(addr: SocketAddr) -> bool {
    is_private_or_loopback(addr.ip())
}

pub fn parse_ip(value: &str) -> Option<IpAddr> {
    value.trim().parse().ok()
}

pub fn unspecified_v4() -> Ipv4Addr {
    Ipv4Addr::UNSPECIFIED
}

pub fn unspecified_v6() -> Ipv6Addr {
    Ipv6Addr::UNSPECIFIED
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::Duration;

    use super::{Aggressiveness, Cidr, Config, ConfigError, Mode, is_private_or_loopback};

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
        assert_eq!(config.dashboard_retention, Duration::from_hours(168));
        assert_eq!(config.dashboard_capacity, 1000);
        assert_eq!(config.prefix, "/_internal");
        assert_eq!(config.openapi_refresh, Duration::from_secs(60));
        assert!(config.deception.disruption);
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

    #[test]
    fn invalid_route_and_prefix_values_are_rejected() {
        for (name, value) in [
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
            ("LESHY_PREFIX", "/"),
            ("LESHY_ALLOW_TOKEN", "short"),
        ] {
            assert!(
                matches!(load(&[(name, value)]), Err(ConfigError::Invalid { .. })),
                "{name}={value}"
            );
        }
    }

    #[test]
    fn cidr_contains_mapped_v4_and_parses_strictly() {
        let v4 = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(v4.contains("::ffff:10.0.0.1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0/33").is_none());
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
    fn cidrs_match_their_prefix() {
        let cidr = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(cidr.contains("10.1.2.3".parse::<IpAddr>().unwrap()));
        assert!(!cidr.contains("11.0.0.1".parse::<IpAddr>().unwrap()));
        let zero = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(zero.contains("192.0.2.1".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn private_and_loopback_are_detected() {
        assert!(is_private_or_loopback("127.0.0.1".parse().unwrap()));
        assert!(is_private_or_loopback("10.0.0.5".parse().unwrap()));
        assert!(is_private_or_loopback("::1".parse().unwrap()));
        assert!(is_private_or_loopback("fd00::1".parse().unwrap()));
        assert!(!is_private_or_loopback("203.0.113.7".parse().unwrap()));
    }

    #[test]
    fn accepts_robots_disabled_trap_alias() {
        let config = load(&[("LESHY_DISABLED_TRAPS", "robots")]).unwrap();
        assert!(config.disabled_traps.contains(&crate::trap::Trap::Robots));
    }

    #[test]
    fn sequences_and_lists_parse() {
        let config = load(&[
            ("LESHY_SEQUENCES", "/email>/payout@30,/a>/b"),
            ("LESHY_ALLOW_CIDRS", "10.0.0.0/8,192.168.1.0/24"),
            ("LESHY_DECOY_HOSTS", "staging.internal,admin.internal"),
            ("LESHY_TARPIT_MS", "500"),
        ])
        .unwrap();
        assert_eq!(config.sequences.len(), 2);
        assert_eq!(config.sequences[0].window, Duration::from_secs(30));
        assert_eq!(config.sequences[1].window, Duration::from_secs(60));
        assert_eq!(config.allow_cidrs.len(), 2);
        assert_eq!(config.decoy_hosts.len(), 2);
        assert_eq!(config.tarpit, Some(Duration::from_millis(500)));
    }
}
