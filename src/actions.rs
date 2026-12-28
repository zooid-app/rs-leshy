//! spec: openspec/changes/bootstrap-leshy/specs/response-actions/spec.md

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use crate::config::{Cidr, SequenceRule};
use crate::secret::constant_time_eq;

pub fn in_cidrs(ip: IpAddr, cidrs: &[Cidr]) -> bool {
    cidrs.iter().any(|cidr| cidr.contains(ip))
}

pub fn path_matches(path: &str, rules: &[String]) -> bool {
    rules.iter().any(|rule| {
        path == rule
            || path
                .strip_prefix(rule.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

pub fn token_matches(expected: Option<&str>, provided: Option<&str>) -> bool {
    match (expected, provided) {
        (Some(expected), Some(provided)) => {
            constant_time_eq(expected.as_bytes(), provided.as_bytes())
        }
        _ => false,
    }
}

pub fn is_unsafe_method(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
}

pub fn mint_form_proof(key: &[u8], client: &str, path: &str) -> String {
    crate::secret::derive_hex(key, &format!("form:{client}:{path}"), 16)
}

pub fn verify_form_proof(key: &[u8], client: &str, path: &str, provided: Option<&str>) -> bool {
    let Some(provided) = provided else {
        return false;
    };
    let cookie = provided
        .split(';')
        .find_map(|part| part.trim().strip_prefix("session_proof="));
    let Some(cookie) = cookie else {
        return false;
    };
    constant_time_eq(
        mint_form_proof(key, client, path).as_bytes(),
        cookie.as_bytes(),
    )
}

#[derive(Debug, Default)]
pub struct SequenceTracker {
    capacity: usize,
    entries: HashMap<(IpAddr, String), u64>,
}

impl SequenceTracker {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
        }
    }

    pub fn record(
        &mut self,
        client: IpAddr,
        path: &str,
        now_ms: u64,
        rules: &[SequenceRule],
    ) -> Option<String> {
        let relevant_second = rules.iter().any(|rule| rule.second == path);
        let relevant_first = rules.iter().any(|rule| rule.first == path);
        if !relevant_second && !relevant_first {
            return None;
        }
        let mut triggered = None;
        if relevant_second {
            for rule in rules {
                if path == rule.second
                    && let Some(first) = self.entries.get(&(client, rule.first.clone()))
                {
                    let window = u64::try_from(rule.window.as_millis()).unwrap_or(u64::MAX);
                    if now_ms.saturating_sub(*first) <= window {
                        triggered = Some(format!("{}>{}", rule.first, rule.second));
                    }
                }
            }
        }
        if relevant_first {
            if !self.entries.contains_key(&(client, path.to_owned()))
                && self.entries.len() >= self.capacity
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, stamp)| **stamp)
                    .map(|(key, _)| key.clone())
            {
                self.entries.remove(&oldest);
            }
            self.entries.insert((client, path.to_owned()), now_ms);
        }
        triggered
    }
}

pub fn valid_host(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let ok = !trimmed.is_empty()
        && trimmed.len() <= 253
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    ok.then(|| trimmed.to_ascii_lowercase())
}

pub fn host_name(value: &str) -> Option<String> {
    let host = valid_host(value)?;
    if host.starts_with('[') {
        return Some(host);
    }
    match host.rsplit_once(':') {
        Some((name, port)) if port.chars().all(|c| c.is_ascii_digit()) && !name.contains(':') => {
            Some(name.to_owned())
        }
        _ => Some(host),
    }
}

pub fn is_decoy_host(host: Option<&str>, decoy_hosts: &[String]) -> bool {
    let Some(host) = host else {
        return false;
    };
    let Some(name) = host_name(host) else {
        return false;
    };
    decoy_hosts.contains(&name)
}

pub fn public_base(config_public_url: Option<&str>, host: Option<&str>) -> String {
    if let Some(url) = config_public_url {
        return url.to_owned();
    }
    if let Some(host) = host.and_then(valid_host) {
        return format!("http://{host}");
    }
    "http://localhost".to_owned()
}

pub fn proof_cookie(key: &[u8], client: &str, path: &str) -> String {
    format!(
        "session_proof={}; Path=/; HttpOnly; SameSite=Lax",
        mint_form_proof(key, client, path)
    )
}

pub fn duration_ms(value: Duration) -> u64 {
    u64::try_from(value.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::Duration;

    use super::{
        SequenceTracker, host_name, is_decoy_host, path_matches, token_matches, valid_host,
        verify_form_proof,
    };
    use crate::config::SequenceRule;

    #[test]
    fn allow_paths_match_whole_segments() {
        let rules = vec!["/health".to_owned()];
        assert!(path_matches("/health", &rules));
        assert!(path_matches("/health/live", &rules));
        assert!(!path_matches("/healthz", &rules));
    }

    #[test]
    fn allow_token_is_compared_exactly() {
        assert!(token_matches(Some("abc"), Some("abc")));
        assert!(!token_matches(Some("abc"), Some("abcd")));
        assert!(!token_matches(None, Some("abc")));
    }

    #[test]
    fn form_proof_round_trips() {
        let key = b"0123456789abcdef0123456789abcdef";
        let cookie = format!(
            "session_proof={}",
            super::mint_form_proof(key, "1.2.3.4", "/x")
        );
        assert!(verify_form_proof(key, "1.2.3.4", "/x", Some(&cookie)));
        assert!(!verify_form_proof(key, "1.2.3.5", "/x", Some(&cookie)));
        assert!(!verify_form_proof(key, "1.2.3.4", "/x", None));
    }

    #[test]
    fn sequences_trigger_inside_the_window() {
        let mut tracker = SequenceTracker::new(10);
        let rules = vec![SequenceRule {
            first: "/email".to_owned(),
            second: "/payout".to_owned(),
            window: Duration::from_secs(60),
        }];
        let client: IpAddr = "203.0.113.7".parse().unwrap();
        assert!(tracker.record(client, "/email", 1000, &rules).is_none());
        assert_eq!(
            tracker.record(client, "/payout", 2000, &rules),
            Some("/email>/payout".to_owned())
        );
        assert!(tracker.record(client, "/payout", 70_000, &rules).is_none());
    }

    #[test]
    fn hosts_are_validated_and_matched() {
        assert!(valid_host("acme.example.com:8080").is_some());
        assert!(valid_host("bad host").is_none());
        assert_eq!(
            host_name("staging.internal:8080"),
            Some("staging.internal".to_owned())
        );
        assert!(is_decoy_host(
            Some("staging.internal:8080"),
            &["staging.internal".to_owned()]
        ));
        assert!(!is_decoy_host(
            Some("evil.internal"),
            &["staging.internal".to_owned()]
        ));
    }
}
