//! spec: openspec/changes/bootstrap-leshy/specs/dashboard/spec.md

use std::collections::VecDeque;

const MAX_UA_CHARS: usize = 160;
const MAX_FIELD_CHARS: usize = 80;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catch {
    pub time_ms: u64,
    pub client_ip: String,
    pub event: String,
    pub trap: Option<String>,
    pub confidence: String,
    pub progress: String,
    pub user_agent: String,
}

#[derive(Debug, Clone)]
pub struct CatchRing {
    capacity: usize,
    retention_ms: u64,
    entries: VecDeque<Catch>,
}

impl CatchRing {
    pub fn new(capacity: usize, retention_ms: u64) -> Self {
        Self {
            capacity: capacity.max(1),
            retention_ms,
            entries: VecDeque::new(),
        }
    }

    pub fn record(&mut self, now_ms: u64, mut catch: Catch) {
        catch.client_ip = truncate(&catch.client_ip, MAX_FIELD_CHARS);
        catch.event = truncate(&catch.event, MAX_FIELD_CHARS);
        catch.trap = catch.trap.map(|trap| truncate(&trap, MAX_FIELD_CHARS));
        catch.confidence = truncate(&catch.confidence, MAX_FIELD_CHARS);
        catch.progress = truncate(&catch.progress, MAX_FIELD_CHARS);
        catch.user_agent = truncate(&catch.user_agent, MAX_UA_CHARS);
        self.expire(now_ms);
        while self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(catch);
    }

    fn expire(&mut self, now_ms: u64) {
        self.entries
            .retain(|entry| now_ms.saturating_sub(entry.time_ms) <= self.retention_ms);
    }

    pub fn view(&mut self, now_ms: u64) -> Vec<Catch> {
        self.expire(now_ms);
        self.entries.iter().rev().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn counts_by_trap(&mut self, now_ms: u64) -> Vec<(String, usize)> {
        let mut counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for catch in self.view(now_ms) {
            let key = catch.trap.clone().unwrap_or_else(|| catch.event.clone());
            let count = counts.entry(key).or_insert(0);
            *count = count.saturating_add(1);
        }
        counts.into_iter().collect()
    }

    pub fn render_html(&mut self, now_ms: u64, retention_days: u64) -> String {
        let catches = self.view(now_ms);
        let counts = self.counts_by_trap(now_ms);
        let mut html = String::from(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Catch dashboard</title><style>body{font-family:system-ui,sans-serif;margin:1.5rem;color:#111;background:#fff}.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;min-width:720px;font-size:.9rem}th,td{border-bottom:1px solid #ddd;padding:.4rem;text-align:left;vertical-align:top;white-space:nowrap}td:last-child{white-space:normal;min-width:260px;overflow-wrap:anywhere}th{background:#f4f4f4}code{font-size:.85rem}.muted{color:#555}@media(max-width:600px){body{margin:.75rem}}</style></head><body><h1>Caught in the last ",
        );
        html.push_str(&retention_days.to_string());
        html.push_str(" days</h1><p class=\"muted\">");
        html.push_str(&catches.len().to_string());
        html.push_str(" catches in memory, newest first.</p>");
        if !counts.is_empty() {
            html.push_str("<p>");
            for (idx, (family, count)) in counts.iter().enumerate() {
                if idx > 0 {
                    html.push_str(" &middot; ");
                }
                html.push_str(&escape(&truncate(family, MAX_FIELD_CHARS)));
                html.push_str(": ");
                html.push_str(&count.to_string());
            }
            html.push_str("</p>");
        }
        html.push_str(
            "<div class=\"scroll\"><table><thead><tr><th>Time</th><th>Client</th><th>Event</th><th>Trap</th><th>Confidence</th><th>Progress</th><th>User agent</th></tr></thead><tbody>",
        );
        if catches.is_empty() {
            html.push_str("<tr><td colspan=\"7\">No catches yet.</td></tr>");
        }
        for catch in &catches {
            html.push_str("<tr><td>");
            html.push_str(&ago(now_ms, catch.time_ms));
            html.push_str("</td><td><code>");
            html.push_str(&escape(&truncate(&catch.client_ip, MAX_FIELD_CHARS)));
            html.push_str("</code></td><td>");
            html.push_str(&escape(&truncate(&catch.event, MAX_FIELD_CHARS)));
            html.push_str("</td><td>");
            html.push_str(&escape(&truncate(
                catch.trap.as_deref().unwrap_or("-"),
                MAX_FIELD_CHARS,
            )));
            html.push_str("</td><td>");
            html.push_str(&escape(&truncate(&catch.confidence, MAX_FIELD_CHARS)));
            html.push_str("</td><td>");
            html.push_str(&escape(&truncate(&catch.progress, MAX_FIELD_CHARS)));
            html.push_str("</td><td>");
            html.push_str(&escape(&truncate(&catch.user_agent, MAX_UA_CHARS)));
            html.push_str("</td></tr>");
        }
        html.push_str("</tbody></table></div></body></html>");
        html
    }
}

fn ago(now_ms: u64, then_ms: u64) -> String {
    let diff = now_ms.saturating_sub(then_ms);
    let secs = diff.checked_div(1000).unwrap_or(0);
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs.checked_div(60).unwrap_or(0))
    } else if secs < 86_400 {
        format!("{}h ago", secs.checked_div(3600).unwrap_or(0))
    } else {
        format!("{}d ago", secs.checked_div(86_400).unwrap_or(0))
    }
}

pub fn truncate(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

pub fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Catch, CatchRing, escape};

    fn catch(time_ms: u64, ip: &str, trap: &str) -> Catch {
        Catch {
            time_ms,
            client_ip: ip.to_owned(),
            event: "trap_hit".to_owned(),
            trap: Some(trap.to_owned()),
            confidence: "high".to_owned(),
            progress: "followed note".to_owned(),
            user_agent: "curl/8".to_owned(),
        }
    }

    #[test]
    fn oldest_entries_are_evicted_at_capacity() {
        let mut ring = CatchRing::new(2, 60_000);
        ring.record(1000, catch(1000, "203.0.113.1", "a"));
        ring.record(2000, catch(2000, "203.0.113.2", "b"));
        ring.record(3000, catch(3000, "203.0.113.3", "c"));
        let view = ring.view(3000);
        assert_eq!(view.len(), 2);
        assert_eq!(view[0].client_ip, "203.0.113.3");
        assert_eq!(view[1].client_ip, "203.0.113.2");
    }

    #[test]
    fn entries_older_than_retention_expire() {
        let mut ring = CatchRing::new(10, 60_000);
        ring.record(1000, catch(1000, "203.0.113.1", "a"));
        ring.record(50_000, catch(50_000, "203.0.113.2", "b"));
        let view = ring.view(70_000);
        assert_eq!(view.len(), 1);
        assert_eq!(view[0].client_ip, "203.0.113.2");
    }

    #[test]
    fn html_escapes_client_values() {
        let mut ring = CatchRing::new(10, 60_000);
        let mut entry = catch(1000, "203.0.113.7", "dotenv");
        entry.user_agent = "<script>alert(1)</script>".to_owned();
        ring.record(1000, entry);
        let html = ring.render_html(2000, 7);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn escape_covers_all_special_characters() {
        assert_eq!(escape("<>&\"'"), "&lt;&gt;&amp;&quot;&#39;");
    }
}
