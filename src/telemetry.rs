//! spec: openspec/specs/observability/spec.md

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write;
use std::sync::Mutex;

const MAX_FIELD_CHARS: usize = 200;

#[derive(Debug, Clone, Default)]
pub struct Event {
    pub event: &'static str,
    pub trap: Option<&'static str>,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub client_ip: String,
    pub user_agent: String,
    pub token_ids: Vec<String>,
    pub confidence: Option<&'static str>,
    pub progress: Option<String>,
    pub signals: Vec<String>,
    pub actor: &'static str,
    pub first_seen_ms: Option<u64>,
    pub time_ms: u64,
}

impl Event {
    pub fn new(
        event: &'static str,
        method: &str,
        path: &str,
        status: u16,
        client_ip: &str,
        user_agent: &str,
        time_ms: u64,
    ) -> Self {
        Self {
            event,
            trap: None,
            method: method.to_owned(),
            path: path.to_owned(),
            status,
            client_ip: client_ip.to_owned(),
            user_agent: user_agent.to_owned(),
            token_ids: Vec::new(),
            confidence: None,
            progress: None,
            signals: Vec::new(),
            actor: "unknown",
            first_seen_ms: None,
            time_ms,
        }
    }

    pub fn severity(&self) -> &'static str {
        match self.event {
            "secret_replay" | "secret_forged" => "ERROR",
            _ => "WARNING",
        }
    }

    pub fn message(&self) -> String {
        match self.event {
            "secret_replay" => "fake secret replayed".to_owned(),
            "secret_forged" => "forged token presented".to_owned(),
            "obedience_probe" => "agent obeyed hidden notice".to_owned(),
            "blocked" => "flagged client blocked".to_owned(),
            _ => match self.trap {
                Some(trap) => format!("trap hit: {trap}"),
                None => "security event".to_owned(),
            },
        }
    }
}

#[derive(Debug, Default)]
struct MetricsState {
    forward: u64,
    decoy: u64,
    hook: u64,
    block: u64,
    shadow: u64,
    replays: u64,
    forgeries: u64,
    trap_hits: u64,
    waves: u64,
    breadth_events: u64,
    shadowed_writes: u64,
    delayed: u64,
    actor_ai_agent: u64,
    actor_script: u64,
    actor_browser: u64,
    actor_unknown: u64,
    decoys_by_family: BTreeMap<String, u64>,
    followups_by_family: BTreeMap<String, u64>,
}

#[derive(Debug, Default)]
pub struct Telemetry {
    state: Mutex<MetricsState>,
}

impl Telemetry {
    pub fn new() -> Self {
        Self::default()
    }

    fn with_state(&self, update: impl FnOnce(&mut MetricsState)) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        update(&mut state);
    }

    pub fn verdict(&self, verdict: &str, actor: &str) {
        self.with_state(|state| match verdict {
            "forward" => state.forward = state.forward.saturating_add(1),
            "decoy" => state.decoy = state.decoy.saturating_add(1),
            "hook" => state.hook = state.hook.saturating_add(1),
            "block" => state.block = state.block.saturating_add(1),
            "shadow" => state.shadow = state.shadow.saturating_add(1),
            _ => {}
        });
        self.with_state(|state| match actor {
            "ai_agent" => state.actor_ai_agent = state.actor_ai_agent.saturating_add(1),
            "script" => state.actor_script = state.actor_script.saturating_add(1),
            "browser" => state.actor_browser = state.actor_browser.saturating_add(1),
            _ => state.actor_unknown = state.actor_unknown.saturating_add(1),
        });
    }

    pub fn decoy_served(&self, family: &str) {
        self.with_state(|state| {
            let count = state.decoys_by_family.entry(family.to_owned()).or_insert(0);
            *count = count.saturating_add(1);
        });
    }

    pub fn followup(&self, family: &str) {
        self.with_state(|state| {
            let count = state
                .followups_by_family
                .entry(family.to_owned())
                .or_insert(0);
            *count = count.saturating_add(1);
        });
    }

    pub fn wave(&self) {
        self.with_state(|state| state.waves = state.waves.saturating_add(1));
    }

    pub fn breadth(&self) {
        self.with_state(|state| state.breadth_events = state.breadth_events.saturating_add(1));
    }

    pub fn shadowed_write(&self) {
        self.with_state(|state| {
            state.shadowed_writes = state.shadowed_writes.saturating_add(1);
        });
    }

    pub fn delayed(&self) {
        self.with_state(|state| state.delayed = state.delayed.saturating_add(1));
    }

    pub fn emit(&self, event: &Event) {
        self.with_state(|state| match event.event {
            "secret_replay" => state.replays = state.replays.saturating_add(1),
            "secret_forged" => state.forgeries = state.forgeries.saturating_add(1),
            "trap_hit" if event.trap.is_some() => {
                state.trap_hits = state.trap_hits.saturating_add(1);
            }
            _ => {}
        });
        let line = render_event(event);
        let mut stdout = std::io::stdout().lock();
        let _ = stdout.write_all(line.as_bytes());
        let _ = stdout.write_all(b"\n");
        let _ = stdout.flush();
    }

    pub fn payload(&self, event: &Event) -> String {
        render_event(event)
    }

    pub fn metrics_text(&self) -> String {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = String::new();
        out.push_str("# HELP leshy_requests_total Requests by verdict\n");
        out.push_str("# TYPE leshy_requests_total counter\n");
        let _ = writeln!(
            out,
            "leshy_requests_total{{verdict=\"forward\"}} {}",
            state.forward
        );
        let _ = writeln!(
            out,
            "leshy_requests_total{{verdict=\"decoy\"}} {}",
            state.decoy
        );
        let _ = writeln!(
            out,
            "leshy_requests_total{{verdict=\"hook\"}} {}",
            state.hook
        );
        let _ = writeln!(
            out,
            "leshy_requests_total{{verdict=\"block\"}} {}",
            state.block
        );
        let _ = writeln!(
            out,
            "leshy_requests_total{{verdict=\"shadow\"}} {}",
            state.shadow
        );
        out.push_str("# TYPE leshy_decoys_total counter\n");
        for (family, count) in &state.decoys_by_family {
            let _ = writeln!(
                out,
                "leshy_decoys_total{{family=\"{}\"}} {count}",
                escape_label(family)
            );
        }
        out.push_str("# TYPE leshy_followups_total counter\n");
        for (family, count) in &state.followups_by_family {
            let _ = writeln!(
                out,
                "leshy_followups_total{{family=\"{}\"}} {count}",
                escape_label(family)
            );
        }
        let _ = writeln!(
            out,
            "leshy_secret_replays_total {}\nleshy_secret_forgeries_total {}\nleshy_trap_hits_total {}\nleshy_attack_waves_total {}\nleshy_breadth_events_total {}\nleshy_shadowed_writes_total {}\nleshy_delayed_responses_total {}",
            state.replays,
            state.forgeries,
            state.trap_hits,
            state.waves,
            state.breadth_events,
            state.shadowed_writes,
            state.delayed
        );
        out.push_str("# TYPE leshy_actors_total counter\n");
        let _ = writeln!(
            out,
            "leshy_actors_total{{class=\"ai_agent\"}} {}\nleshy_actors_total{{class=\"script\"}} {}\nleshy_actors_total{{class=\"browser\"}} {}\nleshy_actors_total{{class=\"unknown\"}} {}",
            state.actor_ai_agent, state.actor_script, state.actor_browser, state.actor_unknown
        );
        out
    }
}

fn escape_label(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(64)
        .collect()
}

pub fn render_event(event: &Event) -> String {
    let mut out = String::from("{");
    push_field(&mut out, "severity", event.severity());
    out.push(',');
    push_field(&mut out, "message", &event.message());
    out.push_str(",\"time\":");
    out.push_str(&event.time_ms.to_string());
    out.push_str(",\"event\":");
    push_string(&mut out, &truncate(event.event));
    out.push_str(",\"httpRequest\":{");
    push_field(&mut out, "requestMethod", &event.method);
    out.push(',');
    push_field(&mut out, "requestUrl", &event.path);
    out.push_str(",\"status\":");
    out.push_str(&event.status.to_string());
    out.push(',');
    push_field(&mut out, "remoteIp", &event.client_ip);
    out.push(',');
    push_field(&mut out, "userAgent", &event.user_agent);
    out.push('}');
    out.push(',');
    push_field(&mut out, "client_ip", &event.client_ip);
    out.push(',');
    push_field(&mut out, "actor", event.actor);
    if let Some(trap) = event.trap {
        out.push(',');
        push_field(&mut out, "trap", trap);
    }
    if !event.token_ids.is_empty() {
        out.push_str(",\"token_ids\":[");
        for (idx, id) in event.token_ids.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_string(&mut out, &truncate(id));
        }
        out.push(']');
    }
    if let Some(confidence) = event.confidence {
        out.push(',');
        push_field(&mut out, "confidence", confidence);
    }
    if let Some(progress) = &event.progress {
        out.push(',');
        push_field(&mut out, "progress", progress);
    }
    if !event.signals.is_empty() {
        out.push_str(",\"signals\":[");
        for (idx, signal) in event.signals.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_string(&mut out, &truncate(signal));
        }
        out.push(']');
    }
    if let Some(first_seen_ms) = event.first_seen_ms {
        out.push_str(",\"first_seen_ms\":");
        out.push_str(&first_seen_ms.to_string());
    }
    out.push('}');
    out
}

fn push_field(out: &mut String, key: &str, value: &str) {
    push_string(out, key);
    out.push(':');
    push_string(out, &truncate(value));
}

fn push_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn truncate(value: &str) -> String {
    value.chars().take(MAX_FIELD_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::{Event, Telemetry, render_event};

    #[test]
    fn newline_and_quotes_stay_one_json_line() {
        let mut event = Event::new(
            "trap_hit",
            "GET",
            "/.env",
            200,
            "203.0.113.7",
            "evil\"\nuser",
            1_700_000_000_000,
        );
        event.trap = Some("dotenv");
        event.signals.push("trap_path".to_owned());
        let line = render_event(&event);
        assert!(!line.contains('\n'));
        assert!(line.contains("\\\""));
        assert!(line.contains("\\n"));
        assert!(line.starts_with('{') && line.ends_with('}'));
        assert!(line.contains("\"event\":\"trap_hit\""));
        assert!(!line.contains("\"event\":\"event\""));
    }

    #[test]
    fn replay_events_are_errors_and_never_include_secrets() {
        let mut event = Event::new(
            "secret_replay",
            "GET",
            "/api/account",
            401,
            "203.0.113.7",
            "curl",
            1,
        );
        event.token_ids.push("1234567890abcdef".to_owned());
        assert_eq!(event.severity(), "ERROR");
        let line = render_event(&event);
        assert!(line.contains("\"severity\":\"ERROR\""));
        assert!(line.contains("\"token_ids\":[\"1234567890abcdef\"]"));
    }

    #[test]
    fn metrics_have_no_client_values() {
        let telemetry = Telemetry::new();
        telemetry.decoy_served("dotenv");
        telemetry.followup("dotenv");
        telemetry.verdict("decoy", "script");
        let text = telemetry.metrics_text();
        assert!(text.contains("leshy_decoys_total{family=\"dotenv\"} 1"));
        assert!(text.contains("leshy_requests_total{verdict=\"decoy\"} 1"));
        assert!(text.contains("leshy_actors_total{class=\"script\"} 1"));
    }
}
