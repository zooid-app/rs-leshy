//! spec: openspec/changes/bootstrap-leshy/specs/reverse-proxy/spec.md
//! spec: openspec/changes/bootstrap-leshy/specs/detection-response/spec.md

use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body as HttpBody, Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;

use crate::config::{Config, Mode, normalize_ip};
use crate::flags::{ActorClass, Detection};
use crate::render::{self, RequestView};
use crate::reply::Reply;
use crate::secret;
use crate::telemetry::{self, Event, EventKind, Metrics};
use crate::trap::Trap;
use crate::verdict::{self, Action, Context as VerdictContext, Decision};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type ProxyBody = BoxBody<Bytes, BoxError>;
type UpstreamClient = Client<HttpConnector, ProxyBody>;
type TunnelSender = mpsc::UnboundedSender<tokio::task::JoinHandle<()>>;

const MAX_TRAP_BODY: usize = 16 * 1024;
const MAX_HTML_INJECT: usize = 64 * 1024;
const TARPIT_RAMP_DEPTH: u64 = 8;

pub struct Runtime {
    config: Arc<Config>,
    key: Arc<Vec<u8>>,
    detection: Mutex<Detection>,
    metrics: Arc<Metrics>,
    requests: AtomicU64,
    delayed: Arc<AtomicUsize>,
    security_headers: Mutex<Vec<(String, String)>>,
    client: UpstreamClient,
}

impl Runtime {
    pub fn new(config: Config, key: Vec<u8>, metrics: Arc<Metrics>) -> Self {
        let detection = Detection::new(config.flag_ttl, config.flag_capacity);
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.enforce_http(true);
        let client = Client::builder(TokioExecutor::new()).build(connector);
        Self {
            config: Arc::new(config),
            key: Arc::new(key),
            detection: Mutex::new(detection),
            metrics,
            requests: AtomicU64::new(0),
            delayed: Arc::new(AtomicUsize::new(0)),
            security_headers: Mutex::new(Vec::new()),
            client,
        }
    }

    fn detection(&self) -> MutexGuard<'_, Detection> {
        self.detection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn next_seq(&self) -> u64 {
        self.requests.fetch_add(1, Ordering::Relaxed)
    }

    fn try_delay(&self) -> Option<DelayPermit> {
        let limit = self
            .config
            .max_connections
            .checked_div(4)
            .unwrap_or(1)
            .max(1);
        loop {
            let current = self.delayed.load(Ordering::Relaxed);
            if current >= limit {
                return None;
            }
            let next = current.saturating_add(1);
            if self
                .delayed
                .compare_exchange(current, next, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return Some(DelayPermit {
                    counter: Arc::clone(&self.delayed),
                });
            }
        }
    }

    fn remember_security_headers(&self, headers: &HeaderMap) {
        const NAMES: [&str; 7] = [
            "content-security-policy",
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "permissions-policy",
            "strict-transport-security",
            "server",
        ];
        let mut stored = self
            .security_headers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for name in NAMES {
            if let Some(value) = headers.get(name).and_then(|value| value.to_str().ok()) {
                let truncated: String = value.chars().take(256).collect();
                if let Some(slot) = stored.iter_mut().find(|(key, _)| key == name) {
                    slot.1 = truncated;
                } else if stored.len() < 16 {
                    stored.push((name.to_owned(), truncated));
                }
            }
        }
    }

    fn apply_security_headers(&self, reply: &mut Reply) {
        let stored = self
            .security_headers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for (name, value) in stored {
            if reply.header(&name).is_none() {
                reply.headers.push((name, value));
            }
        }
    }

    fn jitter(&self, client: &str, path: &str, seq: u64) -> Duration {
        let data = format!("{client}|{path}|{seq}");
        let material = secret::sign(&self.key, "jitter", &data).unwrap_or_default();
        let value = material
            .get(..2)
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            .unwrap_or(0);
        Duration::from_millis(u64::from(value % JITTER_MOD).saturating_add(1))
    }
}

const JITTER_MOD: u8 = 8;

struct DelayPermit {
    counter: Arc<AtomicUsize>,
}

impl Drop for DelayPermit {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct TrickleBody {
    chunks: VecDeque<Bytes>,
    stagger: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
    ready: bool,
    _permit: DelayPermit,
}

impl TrickleBody {
    fn new(body: String, stagger: Duration, permit: DelayPermit) -> Self {
        let bytes = body.into_bytes();
        let total = bytes.len();
        let chunk_size = total
            .checked_add(3)
            .unwrap_or(total)
            .checked_div(4)
            .unwrap_or(total)
            .max(1);
        let mut chunks = VecDeque::new();
        for chunk in bytes.chunks(chunk_size) {
            chunks.push_back(Bytes::copy_from_slice(chunk));
        }
        Self {
            chunks,
            stagger,
            sleep: Box::pin(tokio::time::sleep(Duration::from_millis(0))),
            ready: true,
            _permit: permit,
        }
    }
}

impl HttpBody for TrickleBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if !this.ready {
            match this.sleep.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => this.ready = true,
            }
        }
        match this.chunks.pop_front() {
            Some(chunk) => {
                if !this.chunks.is_empty() {
                    let deadline = tokio::time::Instant::now()
                        .checked_add(this.stagger)
                        .unwrap_or_else(tokio::time::Instant::now);
                    this.sleep.as_mut().reset(deadline);
                    this.ready = false;
                }
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
            None => Poll::Ready(None),
        }
    }
}

struct TimedBody {
    inner: ProxyBody,
    idle: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl TimedBody {
    fn new(inner: ProxyBody, idle: Duration) -> Self {
        let deadline = tokio::time::Instant::now()
            .checked_add(idle)
            .unwrap_or_else(tokio::time::Instant::now);
        Self {
            inner,
            idle,
            sleep: Box::pin(tokio::time::sleep_until(deadline)),
        }
    }
}

impl HttpBody for TimedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if this.sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "body idle timeout",
            )))));
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                let deadline = tokio::time::Instant::now()
                    .checked_add(this.idle)
                    .unwrap_or_else(tokio::time::Instant::now);
                this.sleep.as_mut().reset(deadline);
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(error))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

fn full_body(bytes: impl Into<Bytes>) -> ProxyBody {
    Full::new(bytes.into())
        .map_err(|never: Infallible| match never {})
        .boxed()
}

fn empty_body() -> ProxyBody {
    Empty::<Bytes>::new()
        .map_err(|never: Infallible| match never {})
        .boxed()
}

fn wrap_body(inner: ProxyBody, idle: Duration) -> ProxyBody {
    TimedBody::new(inner, idle)
        .map_err(|error: BoxError| error)
        .boxed()
}

fn box_incoming(incoming: Incoming) -> ProxyBody {
    incoming
        .map_err(|error: hyper::Error| -> BoxError { Box::new(error) })
        .boxed()
}

fn reply_parts(reply: Reply) -> (StatusCode, HeaderMap, String) {
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut headers = HeaderMap::new();
    for (name, value) in reply.headers {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            headers.append(name, value);
        }
    }
    (status, headers, reply.body)
}

fn response_with_parts(
    status: StatusCode,
    headers: HeaderMap,
    body: ProxyBody,
) -> Response<ProxyBody> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

fn reply_response(reply: Reply) -> Response<ProxyBody> {
    let (status, headers, body) = reply_parts(reply);
    response_with_parts(status, headers, full_body(body))
}

fn trickle_response(reply: Reply, stagger: Duration, permit: DelayPermit) -> Response<ProxyBody> {
    let (status, headers, body) = reply_parts(reply);
    let trickle = TrickleBody::new(body, stagger, permit);
    response_with_parts(status, headers, trickle.boxed())
}

pub fn client_addr(peer: SocketAddr, headers: &HeaderMap, hops: usize) -> IpAddr {
    if hops == 0 {
        return normalize_ip(peer.ip());
    }
    let mut entries: Vec<&str> = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        if let Ok(text) = value.to_str() {
            for part in text.split(',') {
                entries.push(part.trim());
            }
        }
    }
    if entries.len() < hops {
        return normalize_ip(peer.ip());
    }
    let index = entries.len().saturating_sub(hops);
    entries
        .get(index)
        .copied()
        .and_then(|candidate| candidate.parse::<IpAddr>().ok())
        .map_or_else(|| normalize_ip(peer.ip()), normalize_ip)
}

fn headers_snapshot(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn has_header(headers: &HeaderMap, name: &str) -> bool {
    headers.contains_key(name)
}

fn header_has_token(headers: &HeaderMap, name: &str, token: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value.to_str().is_ok_and(|text| {
            text.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
    })
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let upgrade = headers
        .get("upgrade")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("websocket"));
    upgrade && header_has_token(headers, "connection", "upgrade")
}

fn allow_token_matches(config: &Config, headers: &HeaderMap) -> bool {
    let Some(expected) = config.allow_token.as_deref() else {
        return false;
    };
    let expected = expected.as_bytes();
    if let Some(value) = headers.get("x-allow-token").and_then(|v| v.to_str().ok())
        && secret::constant_time_eq(value.trim().as_bytes(), expected)
    {
        return true;
    }
    if let Some(value) = headers.get("authorization").and_then(|v| v.to_str().ok())
        && let Some(token) = value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "))
        && secret::constant_time_eq(token.trim().as_bytes(), expected)
    {
        return true;
    }
    false
}

fn suspicious_method(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "PROPFIND" | "TRACE" | "TRACK" | "DEBUG" | "CONNECT"
    )
}

fn has_traversal(path: &str, query: Option<&str>) -> bool {
    let joined = format!("{path} {}", query.unwrap_or(""));
    verdict::is_traversal(&joined)
}

fn has_injection(path: &str, query: Option<&str>) -> bool {
    let joined = format!("{path} {}", query.unwrap_or(""));
    verdict::is_injection(&joined)
}

fn has_metadata_target(path: &str, query: Option<&str>, host: Option<&str>) -> bool {
    let joined = format!("{path} {} {}", query.unwrap_or(""), host.unwrap_or(""));
    let lower = verdict::normalized_signal_text(&joined);
    [
        "169.254.169.254",
        "metadata.google.internal",
        "169.254.170.2",
        "fd00:ec2::254",
        "/latest/meta-data",
        "metadata/instance",
        "cluster.local",
        "kubernetes.default",
        "svc.cluster.local",
        "instance-data",
    ]
    .iter()
    .any(|pattern| lower.contains(pattern))
}

fn connection_tokens(headers: &HeaderMap) -> Vec<HeaderName> {
    let mut tokens = Vec::new();
    for value in headers.get_all("connection") {
        if let Ok(text) = value.to_str() {
            for part in text.split(',') {
                let trimmed = part.trim();
                if let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes()) {
                    tokens.push(name);
                }
            }
        }
    }
    tokens
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn clean_request_headers(
    headers: &HeaderMap,
    websocket: bool,
    peer: IpAddr,
    host: Option<&str>,
) -> HeaderMap {
    let nominated = connection_tokens(headers);
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        if is_hop_by_hop(name) || nominated.contains(name) {
            continue;
        }
        if name.as_str() == "x-forwarded-proto" || name.as_str() == "x-forwarded-host" {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    let forwarded_for = out
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let peer_text = peer.to_string();
    let combined = match forwarded_for {
        Some(existing) if !existing.trim().is_empty() => format!("{existing}, {peer_text}"),
        _ => peer_text,
    };
    if let Ok(value) = HeaderValue::from_str(&combined) {
        out.insert("x-forwarded-for", value);
    }
    out.insert("x-forwarded-proto", HeaderValue::from_static("http"));
    if let Some(host) = host
        && let Ok(value) = HeaderValue::from_str(host)
    {
        out.insert("x-forwarded-host", value);
    }
    if websocket {
        out.insert("connection", HeaderValue::from_static("Upgrade"));
        out.insert("upgrade", HeaderValue::from_static("websocket"));
    }
    out
}

fn clean_response_headers(headers: &HeaderMap) -> HeaderMap {
    let nominated = connection_tokens(headers);
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        if is_hop_by_hop(name) || nominated.contains(name) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

fn upstream_uri(authority: &str, path_and_query: &str) -> Option<Uri> {
    format!("http://{authority}{path_and_query}").parse().ok()
}

struct RequestMeta {
    client: IpAddr,
    client_str: String,
    method: String,
    path: String,
    query: Option<String>,
    host: Option<String>,
    user_agent: Option<String>,
    sec_fetch_site: Option<String>,
    headers: Vec<(String, String)>,
    actor: ActorClass,
    seq: u64,
    client_requests: u64,
    first_seen_secs: Option<u64>,
}

struct FlowState {
    allowed: bool,
    flagged: bool,
    trap: Option<Trap>,
    signals: Vec<&'static str>,
    body_text: String,
    body_override: Option<Bytes>,
    replay_ids: Vec<String>,
    decision: Decision,
    path_listed_protected: bool,
}

impl FlowState {
    fn new() -> Self {
        Self {
            allowed: false,
            flagged: false,
            trap: None,
            signals: Vec::new(),
            body_text: String::new(),
            body_override: None,
            replay_ids: Vec::new(),
            decision: Decision {
                action: Action::Forward,
                decoy_on_not_found: None,
                breadcrumbs: false,
            },
            path_listed_protected: false,
        }
    }
}

struct ConnectionParams {
    peer: IpAddr,
    method: Method,
    path_and_query: String,
}

struct ForwardInput {
    headers: HeaderMap,
    incoming: Option<Incoming>,
    websocket: bool,
    client_upgrade: Option<hyper::upgrade::OnUpgrade>,
    now: Instant,
}

fn first_seen_secs(runtime: &Runtime, client: IpAddr, now: Instant) -> Option<u64> {
    let first = runtime.detection().first_seen(client)?;
    let elapsed = now.saturating_duration_since(first).as_secs();
    Some(telemetry::now_secs().saturating_sub(elapsed))
}

fn emit_probe(meta: &RequestMeta, signals: &[&'static str], status: Option<u16>, confidence: u8) {
    let mut event = Event::new(EventKind::Probe)
        .http(&meta.method, &meta.path, status, meta.user_agent.as_deref())
        .client(&meta.client_str)
        .signals(signals)
        .confidence(confidence)
        .actor(meta.actor);
    if let Some(secs) = meta.first_seen_secs {
        event = event.first_seen(secs);
    }
    telemetry::emit(&event);
}

fn flag_client(runtime: &Runtime, meta: &RequestMeta, state: &mut FlowState, now: Instant) -> bool {
    if state.flagged {
        return false;
    }
    if !verdict::can_flag(&runtime.config, meta.client, meta.sec_fetch_site.as_deref()) {
        return false;
    }
    runtime.detection().flag(meta.client, meta.actor, now);
    state.flagged = true;
    true
}

fn scan_confusion_and_secrets(
    runtime: &Runtime,
    meta: &RequestMeta,
    state: &mut FlowState,
    now: Instant,
) {
    if state.allowed {
        return;
    }
    let path_query = meta.query.as_deref();
    let mut ids = secret::scan_request(&runtime.key, &meta.headers, &meta.path, path_query, None);
    if !state.body_text.is_empty() {
        for id in secret::scan(&runtime.key, &state.body_text) {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    let replay = !ids.is_empty();
    state.replay_ids = ids;
    if replay {
        let mut event = Event::new(EventKind::SecretReplay)
            .http(&meta.method, &meta.path, None, meta.user_agent.as_deref())
            .client(&meta.client_str)
            .token_ids(state.replay_ids.clone())
            .signal("secret_replay")
            .confidence(100)
            .actor(meta.actor);
        if let Some(trap) = state.trap {
            event = event.trap(trap);
        }
        if let Some(secs) = meta.first_seen_secs {
            event = event.first_seen(secs);
        }
        telemetry::emit(&event);
        runtime.metrics.inc_replay();
        runtime.metrics.inc_interaction(state.trap);
        let _ = flag_client(runtime, meta, state, now);
    }
    if !state.signals.is_empty() {
        emit_probe(meta, &state.signals, None, 60);
        let crossed = {
            let mut detection = runtime.detection();
            detection.record_wave(
                meta.client,
                now,
                runtime.config.wave_threshold,
                runtime.config.wave_window,
            )
        };
        if crossed && flag_client(runtime, meta, state, now) {
            runtime.metrics.inc_wave();
            let mut event = Event::new(EventKind::Wave)
                .http(&meta.method, &meta.path, None, meta.user_agent.as_deref())
                .client(&meta.client_str)
                .signal("wave")
                .actor(meta.actor)
                .confidence(70);
            if let Some(secs) = meta.first_seen_secs {
                event = event.first_seen(secs);
            }
            telemetry::emit(&event);
        }
    }
}

fn check_sequences(runtime: &Runtime, meta: &RequestMeta, now: Instant) {
    if runtime.config.sequences.is_empty() || meta.sec_fetch_site.as_deref() == Some("cross-site") {
        return;
    }
    let matched = runtime.detection().check_sequences(
        meta.client,
        &meta.path,
        &runtime.config.sequences,
        now,
    );
    for pair in matched {
        runtime.metrics.inc_sequence();
        let mut event = Event::new(EventKind::Sequence)
            .http(&meta.method, &meta.path, None, meta.user_agent.as_deref())
            .client(&meta.client_str)
            .signal("sequence")
            .detail(pair)
            .actor(meta.actor)
            .confidence(65);
        if let Some(secs) = meta.first_seen_secs {
            event = event.first_seen(secs);
        }
        telemetry::emit(&event);
    }
}

fn check_form_proof(
    runtime: &Runtime,
    meta: &RequestMeta,
    headers: &HeaderMap,
    state: &mut FlowState,
    now: Instant,
) {
    if state.path_listed_protected && verdict::is_unsafe_method(&meta.method) {
        let expected =
            secret::sign(&runtime.key, "form-proof", &meta.client_str).unwrap_or_default();
        let has_proof = check_cookie(headers, "session_proof", &expected);
        if !has_proof {
            state.signals.push("form_proof_missing");
            let event = Event::new(EventKind::FormProofMissing)
                .http(&meta.method, &meta.path, None, meta.user_agent.as_deref())
                .client(&meta.client_str)
                .signal("form_proof_missing")
                .actor(meta.actor)
                .confidence(60);
            telemetry::emit(&event);
            let _ = flag_client(runtime, meta, state, now);
        }
    }
}

fn check_cookie(headers: &HeaderMap, name: &str, value: &str) -> bool {
    headers.get_all("cookie").iter().any(|cookie| {
        cookie.to_str().is_ok_and(|text| {
            text.split(';').any(|part| {
                let Some((key, val)) = part.trim().split_once('=') else {
                    return false;
                };
                key.trim() == name
                    && secret::constant_time_eq(val.trim().as_bytes(), value.as_bytes())
            })
        })
    })
}

fn check_fingerprint(runtime: &Runtime, meta: &RequestMeta, headers: &HeaderMap, now: Instant) {
    let Some(name) = runtime.config.ja4_header.as_deref() else {
        return;
    };
    if runtime.config.trusted_proxy_hops == 0 {
        return;
    }
    let Some(value) = header_str(headers, name) else {
        return;
    };
    let truncated: String = value.chars().take(128).collect();
    let crossed = {
        let mut detection = runtime.detection();
        detection.record_fingerprint(&truncated, meta.client, now, runtime.config.wave_window)
    };
    if crossed {
        runtime.metrics.inc_breadth();
        let mut event = Event::new(EventKind::Breadth)
            .http(&meta.method, &meta.path, None, meta.user_agent.as_deref())
            .client(&meta.client_str)
            .signal("breadth")
            .detail(truncated)
            .actor(meta.actor)
            .confidence(60);
        if let Some(secs) = meta.first_seen_secs {
            event = event.first_seen(secs);
        }
        telemetry::emit(&event);
    }
}

async fn handle_request(
    runtime: Arc<Runtime>,
    peer: SocketAddr,
    req: Request<Incoming>,
    tunnel_tx: TunnelSender,
) -> Result<Response<ProxyBody>, Infallible> {
    Ok(handle(runtime, peer, req, &tunnel_tx).await)
}

async fn prepare_flow(
    runtime: &Runtime,
    base: &Base,
    original_headers: &HeaderMap,
    mut incoming: Option<Incoming>,
    now: Instant,
) -> (FlowState, Option<Incoming>, BodyProblem) {
    let mut state = FlowState::new();
    state.allowed = base.allowed;
    state.flagged = base.flagged;
    state.trap = base.trap;
    if !base.allowed {
        populate_signals(&base.meta, base.trap, &mut state.signals);
    }
    let mut body_problem = BodyProblem::None;
    if !base.allowed
        && base.trap.is_some()
        && runtime.config.mode != Mode::Report
        && let Some(body) = incoming.take()
    {
        body_problem =
            match read_body_bounded(body, MAX_TRAP_BODY, runtime.config.idle_timeout).await {
                BodyRead::Complete(bytes) => {
                    state.body_text = String::from_utf8_lossy(&bytes).into_owned();
                    state.body_override = Some(bytes);
                    BodyProblem::None
                }
                BodyRead::TooLarge => BodyProblem::TooLarge,
                BodyRead::TimedOut => BodyProblem::TimedOut,
                BodyRead::Failed => BodyProblem::Failed,
            };
    }
    if !base.allowed {
        state.path_listed_protected =
            verdict::path_matches(&runtime.config.protected_writes, &base.meta.path);
        check_form_proof(runtime, &base.meta, original_headers, &mut state, now);
        check_sequences(runtime, &base.meta, now);
        check_fingerprint(runtime, &base.meta, original_headers, now);
        if base.decoy_host {
            let _ = flag_client(runtime, &base.meta, &mut state, now);
        }
        scan_confusion_and_secrets(runtime, &base.meta, &mut state, now);
    }
    state.decision = decide_for(
        runtime,
        &base.meta,
        &state,
        base.stored_class,
        base.decoy_host,
    );
    if !state.replay_ids.is_empty()
        && runtime.config.mode == Mode::Decoy
        && state.decision.action == Action::Forward
        && !state.allowed
    {
        state.decision.action = Action::Local(state.trap.unwrap_or(Trap::Fallback));
        state.decision.decoy_on_not_found = None;
    }
    (state, incoming, body_problem)
}

struct Base {
    meta: RequestMeta,
    allowed: bool,
    trap: Option<Trap>,
    decoy_host: bool,
    stored_class: Option<ActorClass>,
    flagged: bool,
}

async fn handle(
    runtime: Arc<Runtime>,
    peer: SocketAddr,
    mut req: Request<Incoming>,
    tunnel_tx: &TunnelSender,
) -> Response<ProxyBody> {
    let method = req.method().clone();
    if method == Method::CONNECT {
        return reply_response(Reply::text(405, "method not allowed\n"));
    }
    let now = Instant::now();
    let seq = runtime.next_seq();
    let websocket = is_websocket_upgrade(req.headers());
    let client_upgrade = if websocket {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };
    let original_headers = req.headers().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
    let base = inspect_request(&runtime, peer, &req, method.as_str(), seq, now);
    let (_, body) = req.into_parts();
    let (mut state, incoming, body_problem) =
        prepare_flow(&runtime, &base, &original_headers, Some(body), now).await;
    match body_problem {
        BodyProblem::TooLarge => {
            let overflow_trap = state.trap.unwrap_or(Trap::Fallback);
            runtime.metrics.inc_local();
            return serve_local(&runtime, &base.meta, &mut state, overflow_trap, now).await;
        }
        BodyProblem::TimedOut => {
            return reply_response(Reply::text(408, "Request Timeout\n"));
        }
        BodyProblem::Failed => {
            return reply_response(Reply::text(400, "Bad Request\n"));
        }
        BodyProblem::None => {}
    }
    let conn = ConnectionParams {
        peer: peer.ip(),
        method,
        path_and_query,
    };
    match state.decision.action {
        Action::Block => block_response(&runtime, &base.meta),
        Action::ShadowWrite => shadow_write(&runtime, &base.meta),
        Action::Shadow => {
            forward_shadow(
                &conn,
                &original_headers,
                &runtime,
                &base.meta,
                &state,
                incoming,
            )
            .await
        }
        Action::Local(trap) => {
            runtime.metrics.inc_local();
            serve_local(&runtime, &base.meta, &mut state, trap, now).await
        }
        Action::Forward => {
            let input = ForwardInput {
                headers: original_headers,
                incoming,
                websocket,
                client_upgrade,
                now,
            };
            forward_real(&conn, input, &runtime, &base.meta, &mut state, tunnel_tx).await
        }
    }
}

fn inspect_request(
    runtime: &Runtime,
    peer: SocketAddr,
    req: &Request<Incoming>,
    method: &str,
    seq: u64,
    now: Instant,
) -> Base {
    let headers_snapshot = headers_snapshot(req.headers());
    let user_agent = header_str(req.headers(), "user-agent");
    let host = header_str(req.headers(), "host").or_else(|| {
        req.uri()
            .authority()
            .map(|authority| authority.as_str().to_owned())
    });
    let sec_fetch_site = header_str(req.headers(), "sec-fetch-site");
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let client = client_addr(peer, req.headers(), runtime.config.trusted_proxy_hops);
    let allowed = verdict::is_allowed(
        &runtime.config,
        client,
        &path,
        allow_token_matches(&runtime.config, req.headers()),
    );
    let trap = verdict::match_trap(&runtime.config, &path);
    let decoy_host = verdict::is_decoy_host(&runtime.config, host.as_deref());
    let (cadence, flagged, stored_class) = if allowed {
        (false, false, None)
    } else {
        let mut detection = runtime.detection();
        let cadence = detection.observe_request(client, now);
        let flagged = detection.is_flagged(client, now);
        let class = detection.flag_class(client, now);
        (cadence, flagged, class)
    };
    let actor = classify_actor(
        runtime,
        req.headers(),
        user_agent.as_deref(),
        allowed,
        cadence,
        trap,
    );
    if !allowed {
        runtime.metrics.inc_actor(actor);
    }
    let meta = RequestMeta {
        client,
        client_str: client.to_string(),
        method: method.to_owned(),
        path,
        query,
        host,
        user_agent,
        sec_fetch_site,
        headers: headers_snapshot,
        actor,
        seq,
        client_requests: if allowed {
            0
        } else {
            runtime.detection().request_count(client)
        },
        first_seen_secs: if allowed {
            None
        } else {
            first_seen_secs(runtime, client, now)
        },
    };
    Base {
        meta,
        allowed,
        trap,
        decoy_host,
        stored_class,
        flagged,
    }
}

fn classify_actor(
    _runtime: &Runtime,
    headers: &HeaderMap,
    user_agent: Option<&str>,
    allowed: bool,
    cadence: bool,
    trap: Option<Trap>,
) -> ActorClass {
    if allowed {
        return ActorClass::Unknown;
    }
    let mut hints = crate::flags::Hints::default();
    if has_header(headers, "sec-ch-ua") {
        hints = hints.browser_hints();
    }
    if ["sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"]
        .iter()
        .any(|name| has_header(headers, name))
    {
        hints = hints.fetch_metadata();
    }
    if cadence {
        hints = hints.cadence();
    }
    if verdict::actor_was_agent_trap(trap) {
        hints = hints.agent_trap();
    }
    crate::flags::classify(user_agent, hints)
}

fn populate_signals(meta: &RequestMeta, trap: Option<Trap>, signals: &mut Vec<&'static str>) {
    if trap.is_some() {
        signals.push("trap_path");
    }
    if suspicious_method(&meta.method) {
        signals.push("unusual_method");
    }
    if has_injection(&meta.path, meta.query.as_deref()) {
        signals.push("sql_injection");
    }
    if has_traversal(&meta.path, meta.query.as_deref()) {
        signals.push("path_traversal");
    }
    if has_metadata_target(&meta.path, meta.query.as_deref(), meta.host.as_deref()) {
        signals.push("cloud_metadata");
    }
    if crate::flags::suspicious_user_agent(meta.user_agent.as_deref()) {
        signals.push("scanner_agent");
    }
}

fn decide_for(
    runtime: &Runtime,
    meta: &RequestMeta,
    state: &FlowState,
    stored_class: Option<ActorClass>,
    decoy_host: bool,
) -> Decision {
    let flagged_class = if state.flagged {
        Some(stored_class.unwrap_or(meta.actor))
    } else {
        None
    };
    let verdict_ctx = VerdictContext {
        config: &runtime.config,
        client_ip: meta.client,
        method: &meta.method,
        path: &meta.path,
        sec_fetch_site: meta.sec_fetch_site.as_deref(),
        flagged: state.flagged,
        flagged_class,
        allowed: state.allowed,
        trap: state.trap,
        decoy_host,
    };
    verdict::decide(&verdict_ctx)
}

fn block_response(runtime: &Runtime, meta: &RequestMeta) -> Response<ProxyBody> {
    let mut event = Event::new(EventKind::Blocked)
        .http(
            &meta.method,
            &meta.path,
            Some(403),
            meta.user_agent.as_deref(),
        )
        .client(&meta.client_str)
        .signal("blocked")
        .actor(meta.actor)
        .confidence(80);
    if let Some(secs) = meta.first_seen_secs {
        event = event.first_seen(secs);
    }
    telemetry::emit(&event);
    runtime.metrics.inc_blocked();
    reply_response(Reply::text(403, "Forbidden\n"))
}

async fn serve_local(
    runtime: &Runtime,
    meta: &RequestMeta,
    state: &mut FlowState,
    trap: Trap,
    now: Instant,
) -> Response<ProxyBody> {
    let view = RequestView {
        key: &runtime.key,
        config: &runtime.config,
        client: &meta.client_str,
        host: meta.host.as_deref(),
        method: &meta.method,
        path: &meta.path,
        query: meta.query.as_deref(),
        body: &state.body_text,
        headers: &meta.headers,
        flagged: state.flagged,
        actor: meta.actor,
        request_seq: meta.seq,
        client_requests: meta.client_requests,
    };
    let output = render::render(&view, trap);
    if let Some(depth) = output.maze_depth {
        let deep = {
            let mut detection = runtime.detection();
            detection.record_maze_depth(meta.client, depth, now)
        };
        if deep {
            let before = state.flagged;
            let _ = flag_client(runtime, meta, state, now);
            if !before && state.flagged {
                let event = Event::new(EventKind::MazeDepth)
                    .http(
                        &meta.method,
                        &meta.path,
                        Some(200),
                        meta.user_agent.as_deref(),
                    )
                    .trap(Trap::Maze)
                    .client(&meta.client_str)
                    .signal("maze_depth")
                    .actor(meta.actor)
                    .confidence(75);
                telemetry::emit(&event);
            }
        }
    }
    let mut reply = output.reply;
    runtime.apply_security_headers(&mut reply);
    let trickle = if runtime.config.mode == Mode::Report {
        None
    } else {
        let jitter = runtime.jitter(&meta.client_str, &meta.path, meta.seq);
        tokio::time::sleep(jitter).await;
        maze_tarpit(runtime, meta, &reply, output.trap, output.maze_depth).await
    };
    let mut event = Event::new(EventKind::TrapHit)
        .http(
            &meta.method,
            &meta.path,
            Some(reply.status),
            meta.user_agent.as_deref(),
        )
        .trap(output.trap)
        .token_ids(output.token_ids)
        .client(&meta.client_str)
        .confidence(70)
        .actor(meta.actor);
    if !state.signals.is_empty() {
        event = event.signals(&state.signals);
    }
    if let Some(secs) = meta.first_seen_secs {
        event = event.first_seen(secs);
    }
    telemetry::emit(&event);
    runtime.metrics.inc_decoy_family(output.trap);
    match trickle {
        Some((permit, stagger)) => trickle_response(reply, stagger, permit),
        None => reply_response(reply),
    }
}

async fn maze_tarpit(
    runtime: &Runtime,
    meta: &RequestMeta,
    reply: &Reply,
    trap: Trap,
    maze_depth: Option<u8>,
) -> Option<(DelayPermit, Duration)> {
    if trap != Trap::Maze {
        return None;
    }
    let tarpit = runtime.config.tarpit?;
    let depth = u64::from(maze_depth.unwrap_or(1));
    let tarpit_ms = u64::try_from(tarpit.as_millis()).unwrap_or(1).max(1);
    let ramped = tarpit_ms
        .saturating_mul(depth)
        .checked_div(TARPIT_RAMP_DEPTH)
        .unwrap_or(0)
        .clamp(1, tarpit_ms);
    let permit = runtime.try_delay()?;
    tokio::time::sleep(Duration::from_millis(ramped)).await;
    runtime.metrics.inc_delayed();
    let mut event = Event::new(EventKind::Delayed)
        .http(
            &meta.method,
            &meta.path,
            Some(reply.status),
            meta.user_agent.as_deref(),
        )
        .trap(Trap::Maze)
        .client(&meta.client_str)
        .actor(meta.actor)
        .confidence(50);
    if let Some(secs) = meta.first_seen_secs {
        event = event.first_seen(secs);
    }
    telemetry::emit(&event);
    if reply.status == 200 && !reply.body.is_empty() {
        let stagger = ramped.checked_div(4).unwrap_or(0).max(1);
        Some((permit, Duration::from_millis(stagger)))
    } else {
        None
    }
}

fn shadow_write(runtime: &Runtime, meta: &RequestMeta) -> Response<ProxyBody> {
    let confirmation = crate::maze::derive_hex(
        &runtime.key,
        "shadow-write",
        &format!("{}:{}", meta.client_str, meta.seq),
        16,
    );
    runtime.metrics.inc_shadow_write();
    runtime.metrics.inc_shadowed_write();
    let event = Event::new(EventKind::ShadowWrite)
        .http(
            &meta.method,
            &meta.path,
            Some(201),
            meta.user_agent.as_deref(),
        )
        .client(&meta.client_str)
        .signal("shadow_write")
        .actor(meta.actor)
        .confidence(80);
    telemetry::emit(&event);
    let body = format!("{{\"status\":\"accepted\",\"id\":\"{confirmation}\",\"recorded\":true}}\n");
    reply_response(Reply::json(201, body))
}

async fn forward_shadow(
    conn: &ConnectionParams,
    original: &HeaderMap,
    runtime: &Runtime,
    meta: &RequestMeta,
    state: &FlowState,
    incoming: Option<Incoming>,
) -> Response<ProxyBody> {
    let Some(shadow) = runtime.config.shadow_upstream.clone() else {
        return bad_gateway();
    };
    runtime.metrics.inc_shadow();
    let event = Event::new(EventKind::Shadowed)
        .http(&meta.method, &meta.path, None, meta.user_agent.as_deref())
        .client(&meta.client_str)
        .signal("shadow")
        .actor(meta.actor)
        .confidence(90);
    telemetry::emit(&event);
    let headers = clean_request_headers(original, false, conn.peer, meta.host.as_deref());
    let Some(uri) = upstream_uri(&shadow, &conn.path_and_query) else {
        return bad_gateway();
    };
    let body = match state.body_override.clone() {
        Some(bytes) => full_body(bytes),
        None => match incoming {
            Some(body) => wrap_body(box_incoming(body), runtime.config.idle_timeout),
            None => empty_body(),
        },
    };
    match send_upstream(runtime, &conn.method, uri, headers, body).await {
        Ok(response) => {
            let (parts, upstream_body) = response.into_parts();
            let mut out = Response::new(wrap_body(
                box_incoming(upstream_body),
                runtime.config.idle_timeout,
            ));
            *out.status_mut() = parts.status;
            *out.headers_mut() = clean_response_headers(&parts.headers);
            out
        }
        Err(_) => bad_gateway(),
    }
}

fn bad_gateway() -> Response<ProxyBody> {
    reply_response(Reply::text(502, "Bad Gateway\n"))
}

async fn send_upstream(
    runtime: &Runtime,
    method: &Method,
    uri: Uri,
    headers: HeaderMap,
    body: ProxyBody,
) -> Result<Response<Incoming>, BoxError> {
    let mut request = Request::new(body);
    *request.method_mut() = method.clone();
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;
    let future = runtime.client.request(request);
    match tokio::time::timeout(runtime.config.request_timeout, future).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(error)) => Err(Box::new(error)),
        Err(_) => Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "upstream response timeout",
        ))),
    }
}

async fn forward_real(
    conn: &ConnectionParams,
    input: ForwardInput,
    runtime: &Runtime,
    meta: &RequestMeta,
    state: &mut FlowState,
    tunnel_tx: &TunnelSender,
) -> Response<ProxyBody> {
    let ForwardInput {
        headers: original,
        incoming,
        websocket,
        client_upgrade,
        now,
    } = input;
    if websocket && let Some(upgrade) = client_upgrade {
        return forward_websocket(conn, &original, runtime, meta, state, upgrade, tunnel_tx).await;
    }
    let authority = runtime.config.upstream.clone();
    let Some(uri) = upstream_uri(&authority, &conn.path_and_query) else {
        return reply_response(Reply::text(400, "bad request\n"));
    };
    let headers = clean_request_headers(&original, false, conn.peer, meta.host.as_deref());
    let body = match state.body_override.clone() {
        Some(bytes) => full_body(bytes),
        None => match incoming {
            Some(body) => wrap_body(box_incoming(body), runtime.config.idle_timeout),
            None => empty_body(),
        },
    };
    let upstream = match send_upstream(runtime, &conn.method, uri, headers, body).await {
        Ok(response) => response,
        Err(error) => {
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
            {
                return reply_response(Reply::text(504, "Gateway Timeout\n"));
            }
            return bad_gateway();
        }
    };
    runtime.remember_security_headers(upstream.headers());
    finish_forward(conn, runtime, meta, state, upstream, now).await
}

async fn finish_forward(
    conn: &ConnectionParams,
    runtime: &Runtime,
    meta: &RequestMeta,
    state: &mut FlowState,
    upstream: Response<Incoming>,
    now: Instant,
) -> Response<ProxyBody> {
    if upstream.status() == StatusCode::NOT_FOUND {
        let fake_error = state.decision.decoy_on_not_found.is_none()
            && !state.allowed
            && runtime.config.mode != Mode::Report
            && !runtime.config.disabled_traps.contains(&Trap::FakeErrors)
            && (has_injection(&meta.path, meta.query.as_deref())
                || has_traversal(&meta.path, meta.query.as_deref()));
        let swap = state
            .decision
            .decoy_on_not_found
            .or_else(|| fake_error.then_some(Trap::FakeErrors));
        if let Some(trap) = swap {
            if !state.allowed && state.signals.is_empty() {
                count_not_found(runtime, meta, state, now);
            }
            if state.flagged && runtime.config.mode == Mode::Block {
                return block_response(runtime, meta);
            }
            runtime.metrics.inc_decoy();
            return serve_local(runtime, meta, state, trap, now).await;
        }
        if !state.allowed && state.signals.is_empty() {
            count_not_found(runtime, meta, state, now);
            if state.flagged && runtime.config.mode == Mode::Block {
                return block_response(runtime, meta);
            }
        }
    }
    runtime.metrics.inc_forwarded();
    let (parts, upstream_body) = upstream.into_parts();
    if let Some(trap) = state.trap {
        let mut event = Event::new(EventKind::TrapHit)
            .http(
                &meta.method,
                &meta.path,
                Some(parts.status.as_u16()),
                meta.user_agent.as_deref(),
            )
            .trap(trap)
            .client(&meta.client_str)
            .confidence(70)
            .actor(meta.actor);
        if !state.signals.is_empty() {
            event = event.signals(&state.signals);
        }
        if let Some(secs) = meta.first_seen_secs {
            event = event.first_seen(secs);
        }
        telemetry::emit(&event);
    }
    let mut headers = clean_response_headers(&parts.headers);
    if state.decision.breadcrumbs {
        add_breadcrumb(&runtime.config, &mut headers);
    }
    add_form_proof_cookie(runtime, conn, meta, &mut headers);
    let inject_links = runtime.config.switches.inject_links
        && runtime.config.mode != Mode::Report
        && (state.flagged || !state.signals.is_empty());
    let inject_confusion = metadata_injection(runtime, meta, state);
    let body = if (inject_links || inject_confusion) && is_html_bounded(&parts.headers) {
        let Ok(original) = collect_response(upstream_body, runtime.config.idle_timeout).await
        else {
            return bad_gateway();
        };
        let text = rewrite_html(
            runtime,
            meta,
            state,
            &original,
            inject_links,
            inject_confusion,
        );
        headers.remove("content-length");
        headers.remove("content-encoding");
        if let Ok(value) = HeaderValue::from_str(&text.len().to_string()) {
            headers.insert("content-length", value);
        }
        full_body(text)
    } else {
        wrap_body(box_incoming(upstream_body), runtime.config.idle_timeout)
    };
    let mut response = Response::new(body);
    *response.status_mut() = parts.status;
    *response.headers_mut() = headers;
    response
}

fn add_form_proof_cookie(
    runtime: &Runtime,
    conn: &ConnectionParams,
    meta: &RequestMeta,
    headers: &mut HeaderMap,
) {
    if runtime.config.mode == Mode::Report
        || !matches!(conn.method, Method::GET | Method::HEAD)
        || !verdict::path_matches(&runtime.config.form_routes, &meta.path)
    {
        return;
    }
    if let Some(signature) = secret::sign(&runtime.key, "form-proof", &meta.client_str) {
        let cookie = format!("session_proof={signature}; Path=/; HttpOnly; SameSite=Lax");
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            headers.append("set-cookie", value);
        }
    }
}

fn rewrite_html(
    runtime: &Runtime,
    meta: &RequestMeta,
    state: &FlowState,
    original: &[u8],
    inject_links: bool,
    inject_confusion: bool,
) -> String {
    let mut text = String::from_utf8_lossy(original).into_owned();
    let suspected = state.flagged || !state.signals.is_empty();
    if inject_links && suspected {
        text = crate::maze::inject_links(
            &text,
            &runtime.config.prefix,
            &runtime.key,
            &meta.client_str,
            meta.seq,
        );
    }
    if inject_confusion {
        text = crate::confusion::inject_html(
            &text,
            &runtime.key,
            &meta.client_str,
            &meta.path,
            meta.seq,
        );
    }
    text
}

fn metadata_injection(runtime: &Runtime, meta: &RequestMeta, state: &FlowState) -> bool {
    runtime.config.mode != Mode::Report
        && state.flagged
        && runtime.config.switches.inject_links
        && runtime.config.switches.disruption
        && meta.actor.is_agent()
}

fn is_html_bounded(headers: &HeaderMap) -> bool {
    let html = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().starts_with("text/html"));
    let uncompressed = headers
        .get("content-encoding")
        .and_then(|value| value.to_str().ok())
        .is_none_or(|value| value.eq_ignore_ascii_case("identity"));
    let length = headers
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|length| length <= MAX_HTML_INJECT);
    html && uncompressed && length
}

async fn collect_response(body: Incoming, idle: Duration) -> Result<Bytes, BoxError> {
    let mut body = body;
    let mut buf = BytesMut::new();
    loop {
        match tokio::time::timeout(idle, body.frame()).await {
            Ok(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    if buf.len().saturating_add(data.len()) > MAX_HTML_INJECT {
                        return Err(Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "html response too large",
                        )));
                    }
                    buf.extend_from_slice(&data);
                }
            }
            Ok(Some(Err(error))) => return Err(Box::new(error)),
            Ok(None) => break,
            Err(_) => {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "response body idle timeout",
                )));
            }
        }
    }
    Ok(buf.freeze())
}

fn count_not_found(runtime: &Runtime, meta: &RequestMeta, state: &mut FlowState, now: Instant) {
    let crossed = {
        let mut detection = runtime.detection();
        detection.record_wave(
            meta.client,
            now,
            runtime.config.wave_threshold,
            runtime.config.wave_window,
        )
    };
    if crossed && flag_client(runtime, meta, state, now) {
        runtime.metrics.inc_wave();
        let mut event = Event::new(EventKind::Wave)
            .http(
                &meta.method,
                &meta.path,
                Some(404),
                meta.user_agent.as_deref(),
            )
            .client(&meta.client_str)
            .signal("not_found_wave")
            .actor(meta.actor)
            .confidence(60);
        if let Some(secs) = meta.first_seen_secs {
            event = event.first_seen(secs);
        }
        telemetry::emit(&event);
    }
}

fn add_breadcrumb(config: &Config, headers: &mut HeaderMap) {
    let link = format!("<{}/>; rel=\"prefetch\"", config.prefix);
    if let Ok(value) = HeaderValue::from_str(&link) {
        headers.append("link", value);
    }
}

enum BodyRead {
    Complete(Bytes),
    TooLarge,
    TimedOut,
    Failed,
}

#[derive(Clone, Copy)]
enum BodyProblem {
    None,
    TooLarge,
    TimedOut,
    Failed,
}

async fn read_body_bounded(mut body: Incoming, limit: usize, idle: Duration) -> BodyRead {
    let mut buf = BytesMut::new();
    loop {
        match tokio::time::timeout(idle, body.frame()).await {
            Err(_) => return BodyRead::TimedOut,
            Ok(None) => break,
            Ok(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    let next = buf.len().saturating_add(data.len());
                    if next > limit {
                        return BodyRead::TooLarge;
                    }
                    buf.extend_from_slice(&data);
                }
            }
            Ok(Some(Err(_))) => return BodyRead::Failed,
        }
    }
    BodyRead::Complete(buf.freeze())
}

async fn forward_websocket(
    conn: &ConnectionParams,
    original: &HeaderMap,
    runtime: &Runtime,
    meta: &RequestMeta,
    state: &mut FlowState,
    client_upgrade: hyper::upgrade::OnUpgrade,
    tunnel_tx: &TunnelSender,
) -> Response<ProxyBody> {
    let authority = match state.decision.action {
        Action::Shadow => match runtime.config.shadow_upstream.clone() {
            Some(authority) => authority,
            None => return bad_gateway(),
        },
        _ => runtime.config.upstream.clone(),
    };
    let Some(uri) = upstream_uri(&authority, &conn.path_and_query) else {
        return reply_response(Reply::text(400, "bad request\n"));
    };
    let headers = clean_request_headers(original, true, conn.peer, meta.host.as_deref());
    let connect = tokio::time::timeout(
        runtime.config.request_timeout,
        TcpStream::connect(&authority),
    );
    let Ok(Ok(stream)) = connect.await else {
        return bad_gateway();
    };
    let _ = stream.set_nodelay(true);
    let handshake = tokio::time::timeout(
        runtime.config.request_timeout,
        hyper::client::conn::http1::handshake(TokioIo::new(stream)),
    )
    .await;
    let Ok(Ok((mut sender, connection))) = handshake else {
        return bad_gateway();
    };
    tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    let mut request = Request::new(empty_body());
    *request.method_mut() = conn.method.clone();
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;
    let Ok(Ok(upstream)) =
        tokio::time::timeout(runtime.config.request_timeout, sender.send_request(request)).await
    else {
        return bad_gateway();
    };
    let mut upstream_response = upstream;
    let status = upstream_response.status();
    if status == StatusCode::SWITCHING_PROTOCOLS {
        let upstream_upgrade = hyper::upgrade::on(&mut upstream_response);
        let headers = upstream_response.headers().clone();
        let idle = runtime.config.idle_timeout;
        let tunnel_task = tokio::spawn(async move {
            let (Ok(client_io), Ok(upstream_io)) = (client_upgrade.await, upstream_upgrade.await)
            else {
                return;
            };
            tunnel(TokioIo::new(client_io), TokioIo::new(upstream_io), idle).await;
        });
        let _ = tunnel_tx.send(tunnel_task);
        let mut response = Response::new(empty_body());
        *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        *response.headers_mut() = headers;
        runtime.metrics.inc_forwarded();
        return response;
    }
    let (parts, body) = upstream_response.into_parts();
    let mut headers = clean_response_headers(&parts.headers);
    if headers.contains_key("upgrade") {
        headers.remove("upgrade");
    }
    let mut response = Response::new(wrap_body(box_incoming(body), runtime.config.idle_timeout));
    *response.status_mut() = parts.status;
    *response.headers_mut() = headers;
    runtime.metrics.inc_forwarded();
    response
}

async fn tunnel(
    client: TokioIo<hyper::upgrade::Upgraded>,
    upstream: TokioIo<hyper::upgrade::Upgraded>,
    idle: Duration,
) {
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    let activity = Arc::new(AtomicU64::new(0));
    let mut tasks = JoinSet::new();
    tasks.spawn(pump(client_read, upstream_write, Arc::clone(&activity)));
    tasks.spawn(pump(upstream_read, client_write, Arc::clone(&activity)));
    let watchdog = async {
        let mut last = activity.load(Ordering::Relaxed);
        loop {
            tokio::time::sleep(idle).await;
            let current = activity.load(Ordering::Relaxed);
            if current == last {
                return;
            }
            last = current;
        }
    };
    tokio::pin!(watchdog);
    tokio::select! {
        () = watchdog.as_mut() => {}
        _ = tasks.join_next() => {}
    }
    tasks.abort_all();
}

async fn pump<R, W>(mut reader: R, mut writer: W, activity: Arc<AtomicU64>)
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 8192];
    loop {
        let read = match reader.read(buf.as_mut_slice()).await {
            Ok(0) | Err(_) => return,
            Ok(count) => count,
        };
        activity.fetch_add(1, Ordering::Relaxed);
        let Some(slice) = buf.get(..read) else {
            return;
        };
        if writer.write_all(slice).await.is_err() {
            return;
        }
    }
}

pub async fn run(config: Config, key: Vec<u8>, metrics: Arc<Metrics>) -> std::io::Result<()> {
    let runtime = Arc::new(Runtime::new(config, key, metrics));
    let listener = TcpListener::bind(runtime.config.listen).await?;
    let shutdown = shutdown_signal();
    let semaphore = Arc::new(Semaphore::new(runtime.config.max_connections));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks: JoinSet<()> = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        let permit = tokio::select! {
            () = shutdown.as_mut() => {
                let _ = shutdown_tx.send(true);
                break;
            }
            permit = semaphore.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            }
        };
        let (stream, peer) = tokio::select! {
            () = shutdown.as_mut() => {
                let _ = shutdown_tx.send(true);
                drop(permit);
                break;
            }
            accepted = listener.accept() => if let Ok(pair) = accepted {
                pair
            } else {
                drop(permit);
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let runtime = Arc::clone(&runtime);
        let mut rx = shutdown_rx.clone();
        let config = Arc::clone(&runtime.config);
        tasks.spawn(async move {
            let io = TokioIo::new(stream);
            let (tunnel_tx, mut tunnel_rx) = mpsc::unbounded_channel();
            let service = service_fn(move |req| {
                handle_request(Arc::clone(&runtime), peer, req, tunnel_tx.clone())
            });
            let mut builder = http1::Builder::new();
            builder
                .max_header_size(config.max_header_bytes)
                .header_read_timeout(config.header_timeout)
                .timer(TokioTimer::new());
            let conn = builder.serve_connection(io, service).with_upgrades();
            tokio::pin!(conn);
            let mut shutting_down = false;
            tokio::select! {
                _ = conn.as_mut() => {}
                () = async {
                    let _ = rx.changed().await;
                } => {
                    shutting_down = true;
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.as_mut().await;
                }
            }
            if let Ok(mut handle) = tunnel_rx.try_recv() {
                if shutting_down || *rx.borrow() {
                    handle.abort();
                    let _ = handle.await;
                } else {
                    tokio::select! {
                        _ = &mut handle => {}
                        () = async {
                            let _ = rx.changed().await;
                        } => {
                            handle.abort();
                            let _ = handle.await;
                        }
                    }
                }
            }
            drop(permit);
        });
    }
    drop(shutdown_rx);
    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(runtime.config.idle_timeout, drain)
        .await
        .is_err()
    {
        tasks.abort_all();
    }
    Ok(())
}

async fn shutdown_signal() {
    let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    else {
        let _ = tokio::signal::ctrl_c().await;
        return;
    };
    tokio::select! {
        _ = terminate.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{TimedBody, clean_request_headers, client_addr, is_websocket_upgrade};
    use http::{HeaderMap, HeaderName, HeaderValue};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    #[test]
    fn peer_wins_without_trusted_hops() {
        let peer = SocketAddr::from(([127, 0, 0, 1], 5000));
        let map = headers(&[("x-forwarded-for", "203.0.113.9")]);
        assert_eq!(client_addr(peer, &map, 0), IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn trusted_hops_pick_the_outer_entry() {
        let peer = SocketAddr::from(([10, 0, 0, 1], 5000));
        let two_hops = headers(&[("x-forwarded-for", "203.0.113.9, 10.0.0.2")]);
        assert_eq!(
            client_addr(peer, &two_hops, 2),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        let forged = headers(&[("x-forwarded-for", "198.51.100.1, 203.0.113.9, 10.0.0.2")]);
        assert_eq!(
            client_addr(peer, &forged, 2),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        let one_hop = headers(&[("x-forwarded-for", "198.51.100.1, 203.0.113.9")]);
        assert_eq!(
            client_addr(peer, &one_hop, 1),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        let short = headers(&[("x-forwarded-for", "198.51.100.1")]);
        assert_eq!(client_addr(peer, &short, 2), peer.ip());
        let mapped = headers(&[("x-forwarded-for", "::ffff:203.0.113.9")]);
        assert_eq!(
            client_addr(peer, &mapped, 1),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn hop_by_hop_and_connection_nominated_headers_are_stripped() {
        let original = headers(&[
            ("host", "app.local"),
            ("connection", "x-secret, keep-alive"),
            ("x-secret", "shh"),
            ("keep-alive", "timeout=5"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "old.local"),
            ("x-keep", "yes"),
        ]);
        let cleaned = clean_request_headers(
            &original,
            false,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            Some("app.local"),
        );
        assert!(cleaned.get("x-secret").is_none());
        assert!(cleaned.get("keep-alive").is_none());
        assert!(cleaned.get("connection").is_none());
        assert_eq!(cleaned.get("x-keep").unwrap(), "yes");
        assert_eq!(cleaned.get("host").unwrap(), "app.local");
        assert_eq!(cleaned.get("x-forwarded-proto").unwrap(), "http");
        assert_eq!(cleaned.get("x-forwarded-host").unwrap(), "app.local");
        assert_eq!(cleaned.get("x-forwarded-for").unwrap(), "10.0.0.1");
    }

    #[test]
    fn only_websocket_upgrade_is_recognised() {
        assert!(is_websocket_upgrade(&headers(&[
            ("connection", "Upgrade"),
            ("upgrade", "websocket")
        ])));
        assert!(!is_websocket_upgrade(&headers(&[
            ("connection", "Upgrade"),
            ("upgrade", "h2c")
        ])));
    }

    #[test]
    fn timed_body_is_a_body() {
        fn assert_body<T: hyper::body::Body>() {}
        assert_body::<TimedBody>();
    }
}
