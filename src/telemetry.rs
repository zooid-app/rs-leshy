//! spec: openspec/changes/bootstrap-leshy/specs/observability/spec.md

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::flags::ActorClass;
use crate::trap::Trap;

const MAX_VALUE_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    TrapHit,
    SecretReplay,
    Blocked,
    Probe,
    Wave,
    MazeDepth,
    Breadth,
    Sequence,
    ShadowWrite,
    FormProofMissing,
    Shadowed,
    DecoyServed,
    SecretMinted,
    Delayed,
    Isolation,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TrapHit => "trap_hit",
            Self::SecretReplay => "secret_replay",
            Self::Blocked => "blocked",
            Self::Probe => "probe",
            Self::Wave => "wave",
            Self::MazeDepth => "maze_depth",
            Self::Breadth => "breadth",
            Self::Sequence => "sequence",
            Self::ShadowWrite => "shadow_write",
            Self::FormProofMissing => "form_proof_missing",
            Self::Shadowed => "shadowed",
            Self::DecoyServed => "decoy_served",
            Self::SecretMinted => "secret_minted",
            Self::Delayed => "delayed",
            Self::Isolation => "isolation",
        }
    }

    pub fn severity(self) -> &'static str {
        match self {
            Self::SecretReplay => "ERROR",
            Self::TrapHit | Self::Blocked | Self::Wave | Self::FormProofMissing => "WARNING",
            _ => "INFO",
        }
    }

    pub fn default_message(self) -> &'static str {
        match self {
            Self::TrapHit => "trap hit",
            Self::SecretReplay => "secret replay",
            Self::Blocked => "blocked client",
            Self::Probe => "probe signal",
            Self::Wave => "attack wave threshold reached",
            Self::MazeDepth => "maze depth threshold reached",
            Self::Breadth => "fingerprint breadth threshold reached",
            Self::Sequence => "risky action sequence detected",
            Self::ShadowWrite => "write by flagged client shadowed",
            Self::FormProofMissing => "write without form proof",
            Self::Shadowed => "request forwarded to shadow upstream",
            Self::DecoyServed => "decoy served",
            Self::SecretMinted => "secret minted",
            Self::Delayed => "maze response delayed",
            Self::Isolation => "flagged agent isolated",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct HttpFields {
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Event {
    pub kind: EventKind,
    pub http: Option<HttpFields>,
    pub trap: Option<&'static str>,
    pub token_ids: Vec<String>,
    pub client_ip: Option<String>,
    pub signals: Vec<&'static str>,
    pub confidence: u8,
    pub first_seen: Option<u64>,
    pub actor: Option<&'static str>,
    pub detail: Option<String>,
}

impl Event {
    pub fn new(kind: EventKind) -> Self {
        Self {
            kind,
            http: None,
            trap: None,
            token_ids: Vec::new(),
            client_ip: None,
            signals: Vec::new(),
            confidence: 0,
            first_seen: None,
            actor: None,
            detail: None,
        }
    }

    #[must_use]
    pub fn http(mut self, method: &str, path: &str, status: Option<u16>, ua: Option<&str>) -> Self {
        self.http = Some(HttpFields {
            method: method.to_owned(),
            path: path.to_owned(),
            status,
            user_agent: ua.map(str::to_owned),
        });
        self
    }

    #[must_use]
    pub fn trap(mut self, trap: Trap) -> Self {
        self.trap = Some(trap.id());
        self
    }

    #[must_use]
    pub fn token_ids(mut self, ids: Vec<String>) -> Self {
        self.token_ids = ids;
        self
    }

    #[must_use]
    pub fn client(mut self, ip: &str) -> Self {
        self.client_ip = Some(ip.to_owned());
        self
    }

    #[must_use]
    pub fn signal(mut self, signal: &'static str) -> Self {
        self.signals.push(signal);
        self
    }

    #[must_use]
    pub fn signals(mut self, signals: &[&'static str]) -> Self {
        for signal in signals {
            self.signals.push(signal);
        }
        self
    }

    #[must_use]
    pub fn confidence(mut self, confidence: u8) -> Self {
        self.confidence = confidence;
        self
    }

    #[must_use]
    pub fn first_seen(mut self, secs: u64) -> Self {
        self.first_seen = Some(secs);
        self
    }

    #[must_use]
    pub fn actor(mut self, actor: ActorClass) -> Self {
        self.actor = Some(actor.as_str());
        self
    }

    #[must_use]
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn to_json(&self, now_secs: u64) -> String {
        let mut out = String::with_capacity(256);
        out.push('{');
        push_key(&mut out, "severity", true);
        push_string(&mut out, self.kind.severity(), MAX_VALUE_BYTES);
        push_key(&mut out, "message", false);
        push_string(&mut out, self.kind.default_message(), MAX_VALUE_BYTES);
        push_key(&mut out, "time", false);
        push_string(&mut out, &iso8601(now_secs), 32);
        if let Some(http) = &self.http {
            push_key(&mut out, "httpRequest", false);
            out.push('{');
            push_key(&mut out, "requestMethod", true);
            push_string(&mut out, &http.method, 32);
            push_key(&mut out, "requestUrl", false);
            push_string(&mut out, &http.path, MAX_VALUE_BYTES);
            if let Some(status) = http.status {
                push_key(&mut out, "status", false);
                out.push_str(&status.to_string());
            }
            if let Some(agent) = &http.user_agent {
                push_key(&mut out, "userAgent", false);
                push_string(&mut out, agent, MAX_VALUE_BYTES);
            }
            out.push('}');
        }
        push_key(&mut out, "event", false);
        push_string(&mut out, self.kind.as_str(), 64);
        if let Some(trap) = self.trap {
            push_key(&mut out, "trap", false);
            push_string(&mut out, trap, 64);
        }
        push_key(&mut out, "token_ids", false);
        out.push('[');
        for (index, id) in self.token_ids.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            push_string(&mut out, id, 64);
        }
        out.push(']');
        if let Some(ip) = &self.client_ip {
            push_key(&mut out, "client_ip", false);
            push_string(&mut out, ip, 64);
        }
        push_key(&mut out, "signals", false);
        out.push('[');
        for (index, signal) in self.signals.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            push_string(&mut out, signal, 64);
        }
        out.push(']');
        push_key(&mut out, "confidence", false);
        out.push_str(&self.confidence.min(100).to_string());
        if let Some(actor) = self.actor {
            push_key(&mut out, "actor_class", false);
            push_string(&mut out, actor, 32);
        }
        if let Some(secs) = self.first_seen {
            push_key(&mut out, "first_seen_time", false);
            push_string(&mut out, &iso8601(secs), 32);
        }
        if let Some(detail) = &self.detail {
            push_key(&mut out, "detail", false);
            push_string(&mut out, detail, MAX_VALUE_BYTES);
        }
        out.push('}');
        out
    }
}

fn push_key(out: &mut String, key: &str, first: bool) {
    if !first {
        out.push(',');
    }
    out.push('"');
    out.push_str(key);
    out.push_str("\":");
}

fn push_string(out: &mut String, value: &str, max_bytes: usize) {
    out.push('"');
    let mut used = 0usize;
    for ch in value.chars() {
        if used >= max_bytes {
            break;
        }
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let code = u32::from(c);
                let _ = write!(out, "\\u{code:04x}");
            }
            c => out.push(c),
        }
        used = used.saturating_add(ch.len_utf8());
    }
    out.push('"');
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

pub fn iso8601(secs: u64) -> String {
    let days = secs.checked_div(86_400).unwrap_or(0);
    let rem = secs.checked_rem(86_400).unwrap_or(0);
    let hour = rem.checked_div(3600).unwrap_or(0);
    let minute = rem
        .checked_rem(3600)
        .unwrap_or(0)
        .checked_div(60)
        .unwrap_or(0);
    let second = rem.checked_rem(60).unwrap_or(0);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days: u64) -> (i64, u64, u64) {
    let z = i64::try_from(days)
        .unwrap_or(i64::MAX)
        .saturating_add(719_468);
    let era = z.saturating_div(146_097);
    let doe = z.saturating_sub(era.saturating_mul(146_097));
    let yoe = doe
        .saturating_sub(doe.saturating_div(1_460))
        .saturating_add(doe.saturating_div(36_524))
        .saturating_sub(doe.saturating_div(146_096))
        .saturating_div(365);
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe.saturating_div(4))
            .saturating_sub(yoe.saturating_div(100)),
    );
    let mp = doy.saturating_mul(5).saturating_add(2).saturating_div(153);
    let d = doy
        .saturating_sub(mp.saturating_mul(153).saturating_add(2).saturating_div(5))
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let y = if m <= 2 { y.saturating_add(1) } else { y };
    (
        y,
        u64::try_from(m).unwrap_or(1),
        u64::try_from(d).unwrap_or(1),
    )
}

pub fn emit(event: &Event) {
    let line = event.to_json(now_secs());
    let mut stdout = std::io::stdout().lock();
    if stdout.write_all(line.as_bytes()).is_err() {
        return;
    }
    if stdout.write_all(b"\n").is_err() {
        return;
    }
    let _ = stdout.flush();
}

pub struct Metrics {
    forwarded: AtomicU64,
    shadow: AtomicU64,
    local: AtomicU64,
    decoy: AtomicU64,
    blocked: AtomicU64,
    shadow_write: AtomicU64,
    decoys: [AtomicU64; Trap::ALL.len()],
    interactions: [AtomicU64; Trap::ALL.len()],
    interactions_general: AtomicU64,
    actors: [AtomicU64; 4],
    replays: AtomicU64,
    waves: AtomicU64,
    shadowed_writes: AtomicU64,
    delayed: AtomicU64,
    breadth: AtomicU64,
    sequences: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            forwarded: AtomicU64::new(0),
            shadow: AtomicU64::new(0),
            local: AtomicU64::new(0),
            decoy: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            shadow_write: AtomicU64::new(0),
            decoys: std::array::from_fn(|_| AtomicU64::new(0)),
            interactions: std::array::from_fn(|_| AtomicU64::new(0)),
            interactions_general: AtomicU64::new(0),
            actors: std::array::from_fn(|_| AtomicU64::new(0)),
            replays: AtomicU64::new(0),
            waves: AtomicU64::new(0),
            shadowed_writes: AtomicU64::new(0),
            delayed: AtomicU64::new(0),
            breadth: AtomicU64::new(0),
            sequences: AtomicU64::new(0),
        }
    }

    pub fn inc_forwarded(&self) {
        self.forwarded.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_shadow(&self) {
        self.shadow.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_local(&self) {
        self.local.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_decoy(&self) {
        self.decoy.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_blocked(&self) {
        self.blocked.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_shadow_write(&self) {
        self.shadow_write.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_decoy_family(&self, trap: Trap) {
        if let Some(counter) = self.decoys.get(trap.index()) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn inc_interaction(&self, trap: Option<Trap>) {
        match trap.and_then(|trap| self.interactions.get(trap.index())) {
            Some(counter) => {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            None => {
                self.interactions_general.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn inc_actor(&self, class: ActorClass) {
        if let Some(counter) = self.actors.get(class.index()) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn inc_replay(&self) {
        self.replays.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_wave(&self) {
        self.waves.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_shadowed_write(&self) {
        self.shadowed_writes.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_delayed(&self) {
        self.delayed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_breadth(&self) {
        self.breadth.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_sequence(&self) {
        self.sequences.fetch_add(1, Ordering::Relaxed);
    }

    pub fn replays(&self) -> u64 {
        self.replays.load(Ordering::Relaxed)
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        self.render_requests(&mut out);
        self.render_families(&mut out);
        self.render_actors(&mut out);
        self.render_extras(&mut out);
        out
    }

    fn render_requests(&self, out: &mut String) {
        header(out, "leshy_requests_total", "Requests handled by verdict.");
        for (label, counter) in [
            ("forward", &self.forwarded),
            ("shadow", &self.shadow),
            ("local", &self.local),
            ("decoy", &self.decoy),
            ("block", &self.blocked),
            ("shadow_write", &self.shadow_write),
        ] {
            let value = counter.load(Ordering::Relaxed);
            let _ = writeln!(out, "leshy_requests_total{{verdict=\"{label}\"}} {value}");
        }
    }

    fn render_families(&self, out: &mut String) {
        header(out, "leshy_decoys_served_total", "Decoys served by family.");
        header(
            out,
            "leshy_interactions_total",
            "Follow up interactions by family.",
        );
        for trap in Trap::ALL {
            let served = self
                .decoys
                .get(trap.index())
                .map_or(0, |counter| counter.load(Ordering::Relaxed));
            let _ = writeln!(
                out,
                "leshy_decoys_served_total{{family=\"{}\"}} {served}",
                trap.id()
            );
        }
        for trap in Trap::ALL {
            let used = self
                .interactions
                .get(trap.index())
                .map_or(0, |counter| counter.load(Ordering::Relaxed));
            let _ = writeln!(
                out,
                "leshy_interactions_total{{family=\"{}\"}} {used}",
                trap.id()
            );
        }
        let _ = writeln!(
            out,
            "leshy_interactions_total{{family=\"general\"}} {}",
            self.interactions_general.load(Ordering::Relaxed)
        );
    }

    fn render_actors(&self, out: &mut String) {
        header(out, "leshy_actor_class_total", "Requests by actor class.");
        for class in ActorClass::ALL {
            let value = self
                .actors
                .get(class.index())
                .map_or(0, |counter| counter.load(Ordering::Relaxed));
            let _ = writeln!(
                out,
                "leshy_actor_class_total{{class=\"{}\"}} {value}",
                class.as_str()
            );
        }
    }

    fn render_extras(&self, out: &mut String) {
        for (name, help, counter) in [
            (
                "leshy_secret_replays_total",
                "Replayed fake secrets.",
                &self.replays,
            ),
            (
                "leshy_attack_waves_total",
                "Attack waves flagged.",
                &self.waves,
            ),
            (
                "leshy_shadowed_writes_total",
                "Writes shadowed for flagged clients.",
                &self.shadowed_writes,
            ),
            (
                "leshy_delayed_responses_total",
                "Tarpitted responses.",
                &self.delayed,
            ),
            (
                "leshy_breadth_events_total",
                "Fingerprint breadth events.",
                &self.breadth,
            ),
            (
                "leshy_sequence_events_total",
                "Risky action sequence events.",
                &self.sequences,
            ),
        ] {
            header(out, name, help);
            let value = counter.load(Ordering::Relaxed);
            let _ = writeln!(out, "{name} {value}");
        }
    }
}

fn header(out: &mut String, name: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} counter");
}

pub async fn serve_metrics(listener: TcpListener, metrics: Arc<Metrics>) {
    loop {
        let Ok((stream, _peer)) = listener.accept().await else {
            continue;
        };
        let metrics = Arc::clone(&metrics);
        tokio::spawn(async move {
            handle_metrics(stream, metrics).await;
        });
    }
}

async fn handle_metrics(mut stream: tokio::net::TcpStream, metrics: Arc<Metrics>) {
    let mut buf = vec![0u8; 4096];
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read(buf.as_mut_slice()),
    )
    .await;
    let Ok(Ok(count)) = read else {
        return;
    };
    let Some(slice) = buf.get(..count) else {
        return;
    };
    let head = String::from_utf8_lossy(slice);
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("");
    let (status, body) = match (method, path) {
        ("GET", "/metrics") => ("200 OK", metrics.render()),
        ("GET", "/healthz") => ("200 OK", "ok\n".to_owned()),
        _ => ("404 Not Found", "not found\n".to_owned()),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

pub fn metrics_addr(listener: &TcpListener) -> Option<SocketAddr> {
    listener.local_addr().ok()
}

#[cfg(test)]
mod tests {
    use super::{Event, EventKind, Metrics, iso8601};
    use crate::flags::ActorClass;
    use crate::trap::Trap;

    #[test]
    fn events_escape_and_are_one_line() {
        let event = Event::new(EventKind::TrapHit)
            .http("GET", "/.env", Some(404), Some("evil\"\n\r\tagent"))
            .trap(Trap::DotEnv)
            .token_ids(vec!["0123456789abcdef0123456789abcdef".to_owned()])
            .client("203.0.113.9")
            .signal("trap_path")
            .actor(ActorClass::AiAgent);
        let json = event.to_json(1_700_000_000);
        assert!(!json.contains('\n'));
        assert!(json.contains("\\\""));
        assert!(json.contains("\\n"));
        assert!(json.contains("\"severity\":\"WARNING\""));
        assert!(json.contains("\"event\":\"trap_hit\""));
        assert!(json.contains("\"time\":\"2023-11-14T22:13:20Z\""));
        assert!(json.starts_with('{') && json.ends_with('}'));
    }

    #[test]
    fn replay_events_are_errors_and_never_carry_the_secret() {
        let secret = "f".repeat(64);
        let event = Event::new(EventKind::SecretReplay)
            .http("GET", "/api/me", Some(200), Some("agent"))
            .token_ids(vec![secret.get(..32).unwrap().to_owned()]);
        let json = event.to_json(1_700_000_000);
        assert!(json.contains("\"severity\":\"ERROR\""));
        assert!(json.contains("\"event\":\"secret_replay\""));
        assert!(json.contains(secret.get(..32).unwrap()));
        assert!(!json.contains(&secret));
    }

    #[test]
    fn timestamp_formatting_is_utc() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(iso8601(1_709_164_800), "2024-02-29T00:00:00Z");
    }

    #[test]
    fn metrics_render_without_client_values() {
        let metrics = Metrics::new();
        metrics.inc_forwarded();
        metrics.inc_decoy();
        metrics.inc_decoy_family(Trap::DotEnv);
        metrics.inc_replay();
        metrics.inc_actor(ActorClass::AiAgent);
        let text = metrics.render();
        assert!(text.contains("leshy_requests_total{verdict=\"forward\"} 1"));
        assert!(text.contains("leshy_decoys_served_total{family=\"dotenv\"} 1"));
        assert!(text.contains("leshy_secret_replays_total 1"));
        assert!(text.contains("leshy_actor_class_total{class=\"ai_agent\"} 1"));
        assert!(!text.contains("203.0.113"));
    }
}
