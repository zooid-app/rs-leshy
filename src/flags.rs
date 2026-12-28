//! spec: openspec/specs/detection-response/spec.md

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Actor {
    AiAgent,
    Script,
    Browser,
    Unknown,
}

impl Actor {
    pub fn id(self) -> &'static str {
        match self {
            Self::AiAgent => "ai_agent",
            Self::Script => "script",
            Self::Browser => "browser",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Flag {
    pub actor: Actor,
    pub first_seen_ms: u64,
    pub expires_ms: u64,
}

#[derive(Debug, Clone)]
pub struct FlagTable {
    capacity: usize,
    ttl_ms: u64,
    entries: HashMap<IpAddr, Flag>,
}

impl FlagTable {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_ms: u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX),
            entries: HashMap::new(),
        }
    }

    pub fn flag(&mut self, client: IpAddr, actor: Actor, now_ms: u64) {
        self.purge(now_ms);
        if !self.entries.contains_key(&client)
            && self.entries.len() >= self.capacity
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, flag)| flag.first_seen_ms)
                .map(|(ip, _)| *ip)
        {
            self.entries.remove(&oldest);
        }
        let expires_ms = now_ms.saturating_add(self.ttl_ms);
        self.entries.insert(
            client,
            Flag {
                actor,
                first_seen_ms: now_ms,
                expires_ms,
            },
        );
    }

    pub fn get(&mut self, client: IpAddr, now_ms: u64) -> Option<Flag> {
        self.purge(now_ms);
        self.entries
            .get(&client)
            .filter(|flag| flag.expires_ms > now_ms)
            .cloned()
    }

    pub fn is_flagged(&mut self, client: IpAddr, now_ms: u64) -> bool {
        self.get(client, now_ms).is_some()
    }

    fn purge(&mut self, now_ms: u64) {
        self.entries.retain(|_, flag| flag.expires_ms > now_ms);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

pub fn should_ignore_flag(client: IpAddr, _trusted_hops: usize, cross_site: bool) -> bool {
    cross_site || crate::config::is_private_or_loopback(crate::config::normalize_ip(client))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::Duration;

    use super::{Actor, FlagTable, should_ignore_flag};

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn a_flag_expires() {
        let mut table = FlagTable::new(10, Duration::from_secs(60));
        let client = ip("203.0.113.7");
        table.flag(client, Actor::Script, 1000);
        assert!(table.is_flagged(client, 2000));
        assert!(!table.is_flagged(client, 1000 + 60_001));
    }

    #[test]
    fn the_oldest_flag_is_evicted() {
        let mut table = FlagTable::new(2, Duration::from_secs(60));
        table.flag(ip("203.0.113.1"), Actor::Script, 1);
        table.flag(ip("203.0.113.2"), Actor::Script, 2);
        table.flag(ip("203.0.113.3"), Actor::Script, 3);
        assert_eq!(table.len(), 2);
        assert!(!table.is_flagged(ip("203.0.113.1"), 4));
        assert!(table.is_flagged(ip("203.0.113.3"), 4));
    }

    #[test]
    fn cross_site_and_private_peers_are_ignored() {
        assert!(should_ignore_flag(ip("203.0.113.7"), 1, true));
        assert!(should_ignore_flag(ip("127.0.0.1"), 0, false));
        assert!(!should_ignore_flag(ip("203.0.113.7"), 1, false));
        assert!(should_ignore_flag(ip("127.0.0.1"), 1, false));
        assert!(should_ignore_flag(
            "::ffff:10.0.0.1".parse().unwrap(),
            1,
            false
        ));
    }
}
