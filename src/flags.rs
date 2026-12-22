//! spec: openspec/changes/bootstrap-leshy/specs/detection-response/spec.md
//! spec: openspec/changes/bootstrap-leshy/specs/attack-detection/spec.md

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::config::{Sequence, normalize_ip};

const CADENCE_REQUESTS: usize = 10;
const CADENCE_WINDOW: Duration = Duration::from_secs(5);
const MAZE_DEPTH_FLAG: u8 = 4;
const BREADTH_THRESHOLD: usize = 5;
const BREADTH_CAPACITY: usize = 1024;
const RECENT_ROUTES: usize = 16;
const MAX_TIMESTAMPS: usize = 32;
const SUSPICIOUS_TOKENS: [&str; 41] = [
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "nuclei",
    "dirbuster",
    "gobuster",
    "feroxbuster",
    "ffuf",
    "wfuzz",
    "zgrab",
    "acunetix",
    "nessus",
    "openvas",
    "wpscan",
    "whatweb",
    "gptbot",
    "chatgpt-user",
    "oai-searchbot",
    "claudebot",
    "anthropic-ai",
    "ccbot",
    "bytespider",
    "google-extended",
    "perplexitybot",
    "cohere-ai",
    "ai2bot",
    "meta-externalagent",
    "imagesiftbot",
    "diffbot",
    "claude-user",
    "claude-searchbot",
    "perplexity-user",
    "mistralai-user",
    "amazonbot",
    "applebot-extended",
    "duckassistbot",
    "timpibot",
    "youbot",
    "pangubot",
    "kangaroobot",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorClass {
    AiAgent,
    Script,
    Browser,
    Unknown,
}

impl ActorClass {
    pub const ALL: [Self; 4] = [Self::AiAgent, Self::Script, Self::Browser, Self::Unknown];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::AiAgent => "ai_agent",
            Self::Script => "script",
            Self::Browser => "browser",
            Self::Unknown => "unknown",
        }
    }

    pub fn index(self) -> usize {
        match self {
            Self::AiAgent => 0,
            Self::Script => 1,
            Self::Browser => 2,
            Self::Unknown => 3,
        }
    }

    pub fn is_agent(self) -> bool {
        matches!(self, Self::AiAgent | Self::Script)
    }
}

pub fn is_private_or_loopback(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(addr) => addr.is_private() || addr.is_loopback() || addr.is_link_local(),
        IpAddr::V6(addr) => {
            let first = addr.segments().first().copied().unwrap_or(0);
            addr.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    let haystack = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let Some(first) = needle.first() else {
        return false;
    };
    haystack.windows(needle.len()).any(|window| {
        window
            .first()
            .is_some_and(|byte| byte.eq_ignore_ascii_case(first))
            && window.eq_ignore_ascii_case(needle)
    })
}

pub fn suspicious_user_agent(user_agent: Option<&str>) -> bool {
    let Some(agent) = user_agent else {
        return false;
    };
    SUSPICIOUS_TOKENS
        .iter()
        .any(|token| contains_ignore_ascii_case(agent, token))
}

fn ai_user_agent(agent: &str) -> bool {
    const TOKENS: [&str; 33] = [
        "gptbot",
        "chatgpt",
        "openai",
        "oai-searchbot",
        "claude",
        "anthropic",
        "perplexity",
        "cohere",
        "bytespider",
        "ccbot",
        "google-extended",
        "ai2bot",
        "meta-externalagent",
        "llm",
        "agent",
        "crawler",
        "mistralai-user",
        "amazonbot",
        "applebot-extended",
        "duckassistbot",
        "timpibot",
        "youbot",
        "pangubot",
        "kangaroobot",
        "cursor",
        "windsurf",
        "aider",
        "cline",
        "codex",
        "devin",
        "goose",
        "opencode",
        "claude-code",
    ];
    TOKENS
        .iter()
        .any(|token| contains_ignore_ascii_case(agent, token))
}

fn browser_claim(agent: &str) -> bool {
    contains_ignore_ascii_case(agent, "mozilla")
        || contains_ignore_ascii_case(agent, "chrome")
        || contains_ignore_ascii_case(agent, "firefox")
        || contains_ignore_ascii_case(agent, "safari")
        || contains_ignore_ascii_case(agent, "edg/")
}

fn script_user_agent(agent: &str) -> bool {
    const TOKENS: [&str; 25] = [
        "curl",
        "wget",
        "python",
        "requests",
        "httpx",
        "aiohttp",
        "go-http-client",
        "java",
        "okhttp",
        "httpie",
        "postman",
        "node",
        "axios",
        "ruby",
        "perl",
        "scrapy",
        "playwright",
        "puppeteer",
        "selenium",
        "webdriver",
        "headlesschrome",
        "browser-use",
        "skyvern",
        "stagehand",
        "browserbase",
    ];
    TOKENS
        .iter()
        .any(|token| contains_ignore_ascii_case(agent, token))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hints(u8);

impl Hints {
    const BROWSER: u8 = 1;
    const FETCH: u8 = 2;
    const CADENCE: u8 = 4;
    const AGENT_TRAP: u8 = 8;
    const AI_PROTOCOL: u8 = 16;

    #[must_use]
    pub fn browser_hints(self) -> Self {
        Self(self.0 | Self::BROWSER)
    }

    #[must_use]
    pub fn fetch_metadata(self) -> Self {
        Self(self.0 | Self::FETCH)
    }

    #[must_use]
    pub fn cadence(self) -> Self {
        Self(self.0 | Self::CADENCE)
    }

    #[must_use]
    pub fn agent_trap(self) -> Self {
        Self(self.0 | Self::AGENT_TRAP)
    }

    #[must_use]
    pub fn agent_protocol(self) -> Self {
        Self(self.0 | Self::AI_PROTOCOL)
    }

    fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }
}

pub fn classify(user_agent: Option<&str>, hints: Hints) -> ActorClass {
    classify_with_suspicious(user_agent, hints, suspicious_user_agent(user_agent))
}

pub fn classify_with_suspicious(
    user_agent: Option<&str>,
    hints: Hints,
    suspicious: bool,
) -> ActorClass {
    let has_browser_hints = hints.has(Hints::BROWSER);
    let has_fetch_metadata = hints.has(Hints::FETCH);
    let cadence_fast = hints.has(Hints::CADENCE);
    let used_agent_trap = hints.has(Hints::AGENT_TRAP);
    let ai_protocol = hints.has(Hints::AI_PROTOCOL);
    let agent = user_agent.unwrap_or("");
    if agent.is_empty() {
        return if ai_protocol {
            ActorClass::AiAgent
        } else if used_agent_trap || cadence_fast {
            ActorClass::Script
        } else {
            ActorClass::Unknown
        };
    }
    if ai_user_agent(agent)
        || (ai_protocol && !browser_claim(agent) && !has_browser_hints && !has_fetch_metadata)
    {
        return ActorClass::AiAgent;
    }
    if browser_claim(agent) {
        return if has_browser_hints || has_fetch_metadata {
            ActorClass::Browser
        } else {
            ActorClass::Script
        };
    }
    if suspicious || script_user_agent(agent) || used_agent_trap {
        return ActorClass::Script;
    }
    if cadence_fast {
        return ActorClass::Script;
    }
    ActorClass::Unknown
}

#[derive(Debug, Clone)]
struct FlagEntry {
    expires_at: Instant,
    first_seen: Instant,
    class: ActorClass,
    seq: u64,
}

#[derive(Debug, Default)]
struct ProbeState {
    first_seen: Option<Instant>,
    hits: VecDeque<Instant>,
    requests: VecDeque<Instant>,
    max_depth: u8,
    recent_routes: Vec<(String, Instant)>,
    total_requests: u64,
    seq: u64,
}

#[derive(Debug)]
struct BreadthState {
    window_start: Instant,
    addresses: Vec<IpAddr>,
    reported: bool,
    seq: u64,
}

pub struct Observed {
    pub cadence: bool,
    pub flagged: bool,
    pub class: Option<ActorClass>,
    pub requests: u64,
    pub first_seen: Option<Instant>,
}

pub struct Detection {
    ttl: Duration,
    capacity: usize,
    flags: HashMap<IpAddr, FlagEntry>,
    flag_order: VecDeque<(IpAddr, u64)>,
    probes: HashMap<IpAddr, ProbeState>,
    probe_order: VecDeque<(IpAddr, u64)>,
    breadth: HashMap<String, BreadthState>,
    breadth_order: VecDeque<(String, u64)>,
    next_seq: u64,
}

impl Detection {
    pub fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            ttl,
            capacity: capacity.max(1),
            flags: HashMap::new(),
            flag_order: VecDeque::new(),
            probes: HashMap::new(),
            probe_order: VecDeque::new(),
            breadth: HashMap::new(),
            breadth_order: VecDeque::new(),
            next_seq: 1,
        }
    }

    fn next_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    pub fn is_flagged(&mut self, ip: IpAddr, now: Instant) -> bool {
        match self.flags.get(&ip) {
            Some(entry) if now < entry.expires_at => true,
            Some(_) => {
                self.flags.remove(&ip);
                false
            }
            None => false,
        }
    }

    pub fn flag_class(&self, ip: IpAddr, now: Instant) -> Option<ActorClass> {
        self.flags
            .get(&ip)
            .filter(|entry| now < entry.expires_at)
            .map(|entry| entry.class)
    }

    pub fn first_seen(&self, ip: IpAddr) -> Option<Instant> {
        self.probes
            .get(&ip)
            .and_then(|state| state.first_seen)
            .or_else(|| self.flags.get(&ip).map(|entry| entry.first_seen))
    }

    pub fn flag(&mut self, ip: IpAddr, class: ActorClass, now: Instant) {
        if let Some(entry) = self.flags.get_mut(&ip) {
            entry.expires_at = now.checked_add(self.ttl).unwrap_or(now);
            entry.class = class;
            return;
        }
        if self.flags.len() >= self.capacity {
            self.evict_flag();
        }
        let seq = self.next_seq();
        self.flags.insert(
            ip,
            FlagEntry {
                expires_at: now.checked_add(self.ttl).unwrap_or(now),
                first_seen: now,
                class,
                seq,
            },
        );
        self.flag_order.push_back((ip, seq));
        self.compact_flag_order();
    }

    fn evict_flag(&mut self) {
        while let Some((ip, seq)) = self.flag_order.pop_front() {
            if self.flags.get(&ip).is_some_and(|entry| entry.seq == seq) {
                self.flags.remove(&ip);
                return;
            }
        }
        if let Some(ip) = self.flags.keys().next().copied() {
            self.flags.remove(&ip);
        }
    }

    fn compact_flag_order(&mut self) {
        if self.flag_order.len() > self.capacity.saturating_mul(2) {
            let flags = &self.flags;
            self.flag_order
                .retain(|(ip, seq)| flags.get(ip).is_some_and(|entry| entry.seq == *seq));
        }
    }

    fn probe_state(&mut self, ip: IpAddr, now: Instant) -> Option<&mut ProbeState> {
        if !self.probes.contains_key(&ip) {
            if self.probes.len() >= self.capacity {
                self.evict_probe();
            }
            let seq = self.next_seq();
            self.probes.insert(
                ip,
                ProbeState {
                    first_seen: Some(now),
                    hits: VecDeque::new(),
                    requests: VecDeque::new(),
                    max_depth: 0,
                    recent_routes: Vec::new(),
                    total_requests: 0,
                    seq,
                },
            );
            self.probe_order.push_back((ip, seq));
            self.compact_probe_order();
        }
        self.probes.get_mut(&ip)
    }

    fn evict_probe(&mut self) {
        while let Some((ip, seq)) = self.probe_order.pop_front() {
            if self.probes.get(&ip).is_some_and(|state| state.seq == seq) {
                self.probes.remove(&ip);
                return;
            }
        }
        if let Some(ip) = self.probes.keys().next().copied() {
            self.probes.remove(&ip);
        }
    }

    fn compact_probe_order(&mut self) {
        if self.probe_order.len() > self.capacity.saturating_mul(2) {
            let probes = &self.probes;
            self.probe_order
                .retain(|(ip, seq)| probes.get(ip).is_some_and(|state| state.seq == *seq));
        }
    }

    pub fn observe_request(&mut self, ip: IpAddr, now: Instant) -> bool {
        let Some(state) = self.probe_state(ip, now) else {
            return false;
        };
        while let Some(oldest) = state.requests.front() {
            if now.saturating_duration_since(*oldest) > CADENCE_WINDOW {
                state.requests.pop_front();
            } else {
                break;
            }
        }
        if state.requests.len() >= MAX_TIMESTAMPS {
            state.requests.pop_front();
        }
        state.requests.push_back(now);
        state.total_requests = state.total_requests.saturating_add(1);
        state.requests.len() >= CADENCE_REQUESTS
    }

    pub fn observe(&mut self, ip: IpAddr, now: Instant) -> Observed {
        let (cadence, requests, probe_first) = {
            let Some(state) = self.probe_state(ip, now) else {
                return Observed {
                    cadence: false,
                    flagged: false,
                    class: None,
                    requests: 0,
                    first_seen: None,
                };
            };
            while let Some(oldest) = state.requests.front() {
                if now.saturating_duration_since(*oldest) > CADENCE_WINDOW {
                    state.requests.pop_front();
                } else {
                    break;
                }
            }
            if state.requests.len() >= MAX_TIMESTAMPS {
                state.requests.pop_front();
            }
            state.requests.push_back(now);
            state.total_requests = state.total_requests.saturating_add(1);
            (
                state.requests.len() >= CADENCE_REQUESTS,
                state.total_requests,
                state.first_seen,
            )
        };
        let (flagged, class, flag_first) = match self.flags.get(&ip) {
            Some(entry) if now < entry.expires_at => {
                (true, Some(entry.class), Some(entry.first_seen))
            }
            Some(_) => {
                self.flags.remove(&ip);
                (false, None, None)
            }
            None => (false, None, None),
        };
        Observed {
            cadence,
            flagged,
            class,
            requests,
            first_seen: probe_first.or(flag_first),
        }
    }

    pub fn request_count(&self, ip: IpAddr) -> u64 {
        self.probes.get(&ip).map_or(0, |state| state.total_requests)
    }

    pub fn record_wave(
        &mut self,
        ip: IpAddr,
        now: Instant,
        threshold: usize,
        window: Duration,
    ) -> bool {
        let Some(state) = self.probe_state(ip, now) else {
            return false;
        };
        while let Some(oldest) = state.hits.front() {
            if now.saturating_duration_since(*oldest) > window {
                state.hits.pop_front();
            } else {
                break;
            }
        }
        if state.hits.len() < threshold {
            state.hits.push_back(now);
        }
        state.hits.len() >= threshold
    }

    pub fn record_maze_depth(&mut self, ip: IpAddr, depth: u8, now: Instant) -> bool {
        let Some(state) = self.probe_state(ip, now) else {
            return false;
        };
        if depth > state.max_depth {
            state.max_depth = depth;
        }
        state.max_depth >= MAZE_DEPTH_FLAG
    }

    pub fn check_sequences(
        &mut self,
        ip: IpAddr,
        path: &str,
        sequences: &[Sequence],
        now: Instant,
    ) -> Vec<String> {
        let Some(state) = self.probe_state(ip, now) else {
            return Vec::new();
        };
        let mut matched = Vec::new();
        for sequence in sequences {
            if sequence.second == path {
                let first_seen = state.recent_routes.iter().any(|(route, when)| {
                    route == &sequence.first
                        && now.saturating_duration_since(*when) <= sequence.window
                });
                if first_seen {
                    matched.push(format!("{}>{}", sequence.first, sequence.second));
                }
            }
        }
        state.recent_routes.push((path.to_owned(), now));
        while state.recent_routes.len() > RECENT_ROUTES {
            state.recent_routes.remove(0);
        }
        matched
    }

    pub fn record_fingerprint(
        &mut self,
        fingerprint: &str,
        ip: IpAddr,
        now: Instant,
        window: Duration,
    ) -> bool {
        if !self.breadth.contains_key(fingerprint) {
            if self.breadth.len() >= BREADTH_CAPACITY {
                self.evict_breadth();
            }
            let seq = self.next_seq();
            self.breadth.insert(
                fingerprint.to_owned(),
                BreadthState {
                    window_start: now,
                    addresses: Vec::new(),
                    reported: false,
                    seq,
                },
            );
            self.breadth_order.push_back((fingerprint.to_owned(), seq));
        }
        let Some(state) = self.breadth.get_mut(fingerprint) else {
            return false;
        };
        if now.saturating_duration_since(state.window_start) > window {
            state.window_start = now;
            state.addresses.clear();
            state.reported = false;
        }
        if state.addresses.len() < 64 && !state.addresses.contains(&ip) {
            state.addresses.push(ip);
        }
        if state.addresses.len() >= BREADTH_THRESHOLD && !state.reported {
            state.reported = true;
            return true;
        }
        false
    }

    fn evict_breadth(&mut self) {
        while let Some((key, seq)) = self.breadth_order.pop_front() {
            if self.breadth.get(&key).is_some_and(|state| state.seq == seq) {
                self.breadth.remove(&key);
                return;
            }
        }
        if let Some(key) = self.breadth.keys().next().cloned() {
            self.breadth.remove(&key);
        }
    }

    pub fn flag_count(&self) -> usize {
        self.flags.len()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    use super::{ActorClass, Detection, Hints, classify, is_private_or_loopback};

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    #[test]
    fn classes_follow_user_agent_and_headers() {
        assert_eq!(
            classify(Some("Mozilla/5.0 Chrome/120"), Hints::default()),
            ActorClass::Script
        );
        assert_eq!(
            classify(
                Some("Mozilla/5.0 Chrome/120"),
                Hints::default().browser_hints().fetch_metadata()
            ),
            ActorClass::Browser
        );
        assert_eq!(
            classify(Some("GPTBot/1.0"), Hints::default()),
            ActorClass::AiAgent
        );
        assert_eq!(
            classify(Some("curl/8.0"), Hints::default()),
            ActorClass::Script
        );
        assert_eq!(
            classify(Some("curl/8.0"), Hints::default().agent_protocol()),
            ActorClass::AiAgent
        );
        assert_eq!(
            classify(None, Hints::default().agent_protocol()),
            ActorClass::AiAgent
        );
        assert_eq!(
            classify(
                Some("Mozilla/5.0 Chrome/120"),
                Hints::default()
                    .browser_hints()
                    .fetch_metadata()
                    .agent_protocol()
            ),
            ActorClass::Browser
        );
        assert_eq!(
            classify(
                Some("Mozilla/5.0 Chrome/120"),
                Hints::default().agent_protocol()
            ),
            ActorClass::Script
        );
        assert_eq!(
            classify(Some("Claude-User/1.0"), Hints::default()),
            ActorClass::AiAgent
        );
        assert_eq!(
            classify(Some("Playwright/1.40"), Hints::default()),
            ActorClass::Script
        );
    }

    #[test]
    fn flags_expire_and_evict_oldest() {
        let now = Instant::now();
        let mut detection = Detection::new(Duration::from_secs(10), 2);
        detection.flag(ip(1), ActorClass::Script, now);
        detection.flag(ip(2), ActorClass::Script, now);
        assert!(detection.is_flagged(ip(1), now));
        detection.flag(ip(3), ActorClass::Script, now);
        assert!(!detection.is_flagged(ip(1), now));
        assert!(detection.is_flagged(ip(3), now));
        assert!(!detection.is_flagged(ip(3), now + Duration::from_secs(11)));
    }

    #[test]
    fn wave_flags_after_threshold_and_ignores_slow_errors() {
        let now = Instant::now();
        let mut detection = Detection::new(Duration::from_secs(60), 10);
        let threshold = 3;
        let window = Duration::from_secs(60);
        assert!(!detection.record_wave(ip(1), now, threshold, window));
        assert!(!detection.record_wave(ip(1), now, threshold, window));
        assert!(detection.record_wave(ip(1), now, threshold, window));
        let later = now + Duration::from_secs(3600);
        assert!(!detection.record_wave(ip(2), later, threshold, window));
        assert!(!detection.record_wave(
            ip(2),
            later + Duration::from_secs(3600),
            threshold,
            window
        ));
    }

    #[test]
    fn maze_depth_four_flags() {
        let now = Instant::now();
        let mut detection = Detection::new(Duration::from_secs(60), 10);
        assert!(!detection.record_maze_depth(ip(1), 3, now));
        assert!(detection.record_maze_depth(ip(1), 4, now));
    }

    #[test]
    fn sequence_pairs_match_within_window() {
        use crate::config::Sequence;
        let now = Instant::now();
        let mut detection = Detection::new(Duration::from_secs(60), 10);
        let sequences = vec![Sequence {
            first: "/account/email".to_owned(),
            second: "/account/payout".to_owned(),
            window: Duration::from_secs(60),
        }];
        assert_eq!(
            detection.check_sequences(ip(1), "/account/email", &sequences, now),
            Vec::<String>::new()
        );
        let matched = detection.check_sequences(
            ip(1),
            "/account/payout",
            &sequences,
            now + Duration::from_secs(5),
        );
        assert_eq!(matched.len(), 1);
        let late = detection.check_sequences(
            ip(2),
            "/account/payout",
            &sequences,
            now + Duration::from_secs(5),
        );
        assert_eq!(late, Vec::<String>::new());
    }

    #[test]
    fn breadth_reports_many_addresses_under_one_fingerprint() {
        let now = Instant::now();
        let mut detection = Detection::new(Duration::from_secs(60), 10);
        let window = Duration::from_secs(60);
        for index in 1..5 {
            assert!(!detection.record_fingerprint("fp", ip(index), now, window));
        }
        assert!(detection.record_fingerprint("fp", ip(5), now, window));
        assert!(!detection.record_fingerprint("fp", ip(6), now, window));
    }

    #[test]
    fn cadence_detects_bursts() {
        let now = Instant::now();
        let mut detection = Detection::new(Duration::from_secs(60), 10);
        for _ in 0..9 {
            assert!(!detection.observe_request(ip(1), now));
        }
        assert!(detection.observe_request(ip(1), now));
    }

    #[test]
    fn mapped_ipv4_addresses_keep_private_classification() {
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(is_private_or_loopback(mapped));
        let lan: IpAddr = "::ffff:10.0.0.5".parse().unwrap();
        assert!(is_private_or_loopback(lan));
        let public: IpAddr = "::ffff:203.0.113.5".parse().unwrap();
        assert!(!is_private_or_loopback(public));
    }
}
