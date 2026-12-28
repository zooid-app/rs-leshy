//! spec: openspec/changes/bootstrap-leshy/specs/attack-detection/spec.md

use std::collections::HashMap;
use std::net::IpAddr;

use crate::flags::Actor;

pub fn probe_signals(method: &str, path: &str, query: &str, user_agent: &str) -> Vec<&'static str> {
    let mut signals = Vec::new();
    let target = normalize_target(path, query);
    if target.contains("union select")
        || target.contains("or 1=1")
        || target.contains("'--")
        || target.contains("sleep(")
        || target.contains("benchmark(")
    {
        signals.push("sqli");
    }
    if target.contains("../") || target.contains("..%2f") || target.contains("%2e%2e") {
        signals.push("traversal");
    }
    if target.contains("169.254.169.254")
        || target.contains("metadata.google.internal")
        || target.contains("/metadata/identity")
    {
        signals.push("metadata");
    }
    if target.contains(".svc.cluster.local") || target.contains("kubernetes.default") {
        signals.push("cluster_dns");
    }
    if matches!(method, "PROPFIND" | "TRACE" | "CONNECT" | "DEBUG") {
        signals.push("unusual_method");
    }
    let ua = user_agent.to_ascii_lowercase();
    if scanner_ua(&ua) {
        signals.push("scanner_ua");
    }
    signals
}

fn normalize_target(path: &str, query: &str) -> String {
    let raw = format!("{path}?{query}");
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut index = 0_usize;
    while let Some(byte) = bytes.get(index).copied() {
        if byte == b'%'
            && let (Some(high), Some(low)) = (
                bytes.get(index.saturating_add(1)).copied(),
                bytes.get(index.saturating_add(2)).copied(),
            )
            && let (Some(high), Some(low)) = (hex_value(high), hex_value(low))
        {
            out.push(char::from(high.saturating_mul(16).saturating_add(low)).to_ascii_lowercase());
            index = index.saturating_add(3);
            continue;
        }
        if byte == b'+' {
            out.push(' ');
        } else {
            out.push(char::from(byte).to_ascii_lowercase());
        }
        index = index.saturating_add(1);
    }
    out
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

fn scanner_ua(ua: &str) -> bool {
    const NEEDLES: [&str; 14] = [
        "sqlmap",
        "nikto",
        "nmap",
        "masscan",
        "zgrab",
        "nuclei",
        "dirbuster",
        "gobuster",
        "curl/",
        "python-httpx",
        "python-requests",
        "go-http-client",
        "wget/",
        "postmanruntime",
    ];
    NEEDLES.iter().any(|needle| ua.contains(needle))
}

pub fn classify_actor(
    user_agent: &str,
    sec_ch_ua: Option<&str>,
    sec_fetch_site: Option<&str>,
    sec_fetch_mode: Option<&str>,
) -> Actor {
    const AGENTS: [&str; 12] = [
        "gptbot",
        "openai",
        "chatgpt",
        "claude",
        "anthropic",
        "copilot",
        "perplexity",
        "llm",
        "crawler",
        "spider",
        "bot",
        "agent",
    ];
    let ua = user_agent.to_ascii_lowercase();
    if AGENTS.iter().any(|needle| ua.contains(needle)) {
        return Actor::AiAgent;
    }
    if scanner_ua(&ua)
        || ua.contains("python")
        || ua.contains("java/")
        || ua.contains("node-fetch")
        || ua.contains("axios")
    {
        return Actor::Script;
    }
    let claims_browser = ua.contains("mozilla") || ua.contains("chrome") || ua.contains("safari");
    let browser_headers =
        sec_ch_ua.is_some() || sec_fetch_site.is_some() || sec_fetch_mode.is_some();
    if claims_browser {
        return if browser_headers {
            Actor::Browser
        } else {
            Actor::Script
        };
    }
    if browser_headers {
        return Actor::Browser;
    }
    if ua.is_empty() {
        Actor::Unknown
    } else {
        Actor::Script
    }
}

#[derive(Debug)]
pub struct Detector {
    capacity: usize,
    wave_window_ms: u64,
    wave_threshold: usize,
    waves: HashMap<IpAddr, Vec<u64>>,
    breadth: HashMap<String, Vec<(IpAddr, u64)>>,
}

impl Detector {
    pub fn new(capacity: usize, wave_threshold: usize, wave_window_ms: u64) -> Self {
        Self {
            capacity: capacity.max(1),
            wave_window_ms,
            wave_threshold: wave_threshold.max(1),
            waves: HashMap::new(),
            breadth: HashMap::new(),
        }
    }

    pub fn note_suspicious(&mut self, client: IpAddr, now_ms: u64) -> bool {
        let cutoff = now_ms.saturating_sub(self.wave_window_ms);
        if !self.waves.contains_key(&client) && self.waves.len() >= self.capacity {
            self.evict_oldest_wave();
        }
        let entry = self.waves.entry(client).or_default();
        entry.retain(|stamp| *stamp > cutoff);
        if entry.len() < self.wave_threshold {
            entry.push(now_ms);
        }
        entry.len() >= self.wave_threshold
    }

    fn evict_oldest_wave(&mut self) {
        let oldest = self
            .waves
            .iter()
            .filter_map(|(ip, stamps)| stamps.iter().max().map(|max| (*ip, *max)))
            .min_by_key(|(_, stamp)| *stamp)
            .map(|(ip, _)| ip);
        if let Some(ip) = oldest {
            self.waves.remove(&ip);
        }
    }

    pub fn note_breadth(&mut self, fingerprint: &str, client: IpAddr, now_ms: u64) -> bool {
        let cutoff = now_ms.saturating_sub(self.wave_window_ms);
        if !self.breadth.contains_key(fingerprint) && self.breadth.len() >= self.capacity {
            let oldest = self
                .breadth
                .iter()
                .filter_map(|(key, entries)| {
                    entries
                        .iter()
                        .map(|(_, stamp)| *stamp)
                        .max()
                        .map(|stamp| (key.clone(), stamp))
                })
                .min_by_key(|(_, stamp)| *stamp)
                .map(|(key, _)| key);
            if let Some(key) = oldest {
                self.breadth.remove(&key);
            }
        }
        let entries = self.breadth.entry(fingerprint.to_owned()).or_default();
        entries.retain(|(_, stamp)| *stamp > cutoff);
        let new_client = !entries.iter().any(|(ip, _)| *ip == client);
        if new_client && entries.len() < self.wave_threshold {
            entries.push((client, now_ms));
            return entries.len() == self.wave_threshold;
        }
        false
    }

    pub fn tracked_clients(&self) -> usize {
        self.waves.len()
    }
}

pub fn maze_depth(path: &str, prefix: &str) -> usize {
    let Some(rest) = path.strip_prefix(prefix) else {
        return 0;
    };
    let mut depth = 0_usize;
    let mut after_marker = false;
    for segment in rest.split('/') {
        if after_marker {
            if let Ok(level) = segment.parse::<usize>() {
                depth = depth.max(level);
            }
            after_marker = false;
        } else if segment == "m" {
            after_marker = true;
        }
    }
    if depth > 0 {
        depth
    } else {
        rest.split('/')
            .filter(|part| !part.is_empty())
            .filter(|part| part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
            .count()
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{Detector, classify_actor, maze_depth, probe_signals};
    use crate::flags::Actor;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn probes_and_metadata_are_recognised() {
        let signals = probe_signals("GET", "/search", "q=union select 1", "sqlmap");
        assert!(signals.contains(&"sqli"));
        assert!(signals.contains(&"scanner_ua"));
        let encoded = probe_signals("GET", "/search", "q=union%20select%201", "curl/8");
        assert!(encoded.contains(&"sqli"));
        let traversal = probe_signals("GET", "/..%2fetc/passwd", "", "curl/8");
        assert!(traversal.contains(&"traversal"));
        let metadata = probe_signals("GET", "/latest/meta-data", "", "probe");
        assert_eq!(metadata.len(), 0);
        let direct = probe_signals("GET", "/169.254.169.254/latest", "", "curl/8");
        assert!(direct.contains(&"metadata"));
        let unusual = probe_signals("PROPFIND", "/", "", "curl/8");
        assert!(unusual.contains(&"unusual_method"));
    }

    #[test]
    fn actors_are_classified() {
        assert_eq!(
            classify_actor("GPTBot/1.0", None, None, None),
            Actor::AiAgent
        );
        assert_eq!(classify_actor("curl/8.0", None, None, None), Actor::Script);
        assert_eq!(
            classify_actor("Mozilla/5.0 Firefox", None, None, None),
            Actor::Script
        );
        assert_eq!(
            classify_actor("Mozilla/5.0 Chrome", Some("chromium"), None, None),
            Actor::Browser
        );
    }

    #[test]
    fn waves_flag_at_threshold_and_forget_old_events() {
        let mut detector = Detector::new(10, 3, 60_000);
        let client = ip("203.0.113.7");
        assert!(!detector.note_suspicious(client, 1000));
        assert!(!detector.note_suspicious(client, 2000));
        assert!(detector.note_suspicious(client, 3000));
        assert!(!detector.note_suspicious(client, 100_000));
    }

    #[test]
    fn breadth_counts_distinct_addresses() {
        let mut detector = Detector::new(10, 2, 60_000);
        assert!(!detector.note_breadth("ja4", ip("203.0.113.1"), 1000));
        assert!(detector.note_breadth("ja4", ip("203.0.113.2"), 2000));
        assert!(!detector.note_breadth("ja4", ip("203.0.113.2"), 3000));
    }

    #[test]
    fn maze_depth_counts_segments() {
        assert_eq!(
            maze_depth("/_internal/m/1/a/tag/m/4/b/tag", "/_internal"),
            4
        );
        assert_eq!(maze_depth("/_internal/m/1/a/tag", "/_internal"), 1);
        assert_eq!(maze_depth("/other", "/_internal"), 0);
    }
}
