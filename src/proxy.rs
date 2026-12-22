//! spec: openspec/changes/bootstrap-leshy/specs/reverse-proxy/spec.md
//! spec: openspec/changes/bootstrap-leshy/specs/detection-response/spec.md

use std::borrow::Cow;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;

use crate::config::{Aggressiveness, Config, Mode, normalize_ip};
use crate::flags::{ActorClass, Detection};
use crate::render::{self, RequestView};
use crate::reply::Reply;
use crate::routes::{self, RouteStatus, RouteTable};
use crate::secret;
use crate::telemetry::{self, Event, EventKind, Metrics};
use crate::trap::{Trap, under};
use crate::verdict::{self, Action, Context as VerdictContext, Decision};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub struct ProxyBody(BodyKind);

enum BodyKind {
    Empty,
    Full(Full<Bytes>),
    Incoming(TimedBody),
    Prefixed(PrefixedBody),
    Trickle(TrickleBody),
}

impl HttpBody for ProxyBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match &mut self.get_mut().0 {
            BodyKind::Empty => Poll::Ready(None),
            BodyKind::Full(body) => match Pin::new(body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(never))) => match never {},
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            BodyKind::Incoming(body) => Pin::new(body).poll_frame(cx),
            BodyKind::Prefixed(body) => Pin::new(body).poll_frame(cx),
            BodyKind::Trickle(body) => Pin::new(body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.0 {
            BodyKind::Empty => true,
            BodyKind::Full(body) => body.is_end_stream(),
            BodyKind::Incoming(body) => body.is_end_stream(),
            BodyKind::Prefixed(body) => body.is_end_stream(),
            BodyKind::Trickle(_) => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.0 {
            BodyKind::Empty => SizeHint::with_exact(0),
            BodyKind::Full(body) => body.size_hint(),
            BodyKind::Incoming(body) => body.size_hint(),
            BodyKind::Prefixed(body) => body.size_hint(),
            BodyKind::Trickle(_) => SizeHint::default(),
        }
    }
}
type UpstreamClient = Client<HttpConnector, ProxyBody>;
type TunnelSender = mpsc::UnboundedSender<tokio::task::JoinHandle<()>>;

const MAX_TRAP_BODY: usize = 16 * 1024;
const MAX_HTML_INJECT: usize = 64 * 1024;
const TARPIT_RAMP_DEPTH: u64 = 8;

struct RouteSnapshot {
    table: Arc<RouteTable>,
    authoritative: bool,
}

struct RouteState {
    app_patterns: Vec<String>,
    snapshot: Arc<RouteSnapshot>,
}

impl RouteState {
    fn new(app_patterns: Vec<String>) -> Self {
        let table = RouteTable::from_raws(app_patterns.iter()).unwrap_or_default();
        let authoritative = !table.is_empty();
        Self {
            app_patterns,
            snapshot: Arc::new(RouteSnapshot {
                table: Arc::new(table),
                authoritative,
            }),
        }
    }

    fn install_openapi(&mut self, paths: &[String]) -> bool {
        let Some(table) = RouteTable::from_raws(self.app_patterns.iter().chain(paths.iter()))
        else {
            return false;
        };
        let authoritative = !self.app_patterns.is_empty() || !paths.is_empty();
        self.snapshot = Arc::new(RouteSnapshot {
            table: Arc::new(table),
            authoritative,
        });
        true
    }
}

pub struct Runtime {
    config: Arc<Config>,
    key: Arc<Vec<u8>>,
    detection: Mutex<Detection>,
    metrics: Arc<Metrics>,
    requests: AtomicU64,
    delayed: Arc<AtomicUsize>,
    security_headers: Mutex<Vec<(String, String)>>,
    routes: RwLock<RouteState>,
    client: UpstreamClient,
}

fn security_header_name(name: &str) -> Option<&'static str> {
    match name {
        "content-security-policy" => Some("content-security-policy"),
        "x-content-type-options" => Some("x-content-type-options"),
        "x-frame-options" => Some("x-frame-options"),
        "referrer-policy" => Some("referrer-policy"),
        "permissions-policy" => Some("permissions-policy"),
        "strict-transport-security" => Some("strict-transport-security"),
        "server" => Some("server"),
        _ => None,
    }
}

impl Runtime {
    pub fn new(config: Config, key: Vec<u8>, metrics: Arc<Metrics>) -> Self {
        let detection = Detection::new(config.flag_ttl, config.flag_capacity);
        let routes = RwLock::new(RouteState::new(config.app_paths.clone()));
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
            routes,
            client,
        }
    }

    fn route_snapshot(&self) -> Arc<RouteSnapshot> {
        let state = self
            .routes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(&state.snapshot)
    }

    fn route_status(&self, path: &str) -> RouteStatus {
        if self.config.app_paths.is_empty() && self.config.openapi_url.is_none() {
            return RouteStatus::Untracked;
        }
        let snapshot = self.route_snapshot();
        if !snapshot.authoritative {
            return RouteStatus::Untracked;
        }
        if snapshot.table.matches(path) {
            RouteStatus::Owned
        } else {
            RouteStatus::Missing
        }
    }

    fn install_openapi_paths(&self, paths: &[String]) -> bool {
        let mut state = self
            .routes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.install_openapi(paths)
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
        if !headers
            .iter()
            .any(|(name, _)| security_header_name(name.as_str()).is_some())
        {
            return;
        }
        let mut stored = self
            .security_headers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (name, value) in headers {
            let Some(canonical) = security_header_name(name.as_str()) else {
                continue;
            };
            let Ok(text) = value.to_str() else {
                continue;
            };
            let truncated = if text.len() <= 256 {
                text.to_owned()
            } else {
                text.chars().take(256).collect()
            };
            if let Some(slot) = stored.iter_mut().find(|(key, _)| key == canonical) {
                if slot.1 != truncated {
                    slot.1 = truncated;
                }
            } else if stored.len() < 16 {
                stored.push((canonical.to_owned(), truncated));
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
    inner: Incoming,
    idle: Duration,
    last_activity: tokio::time::Instant,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl TimedBody {
    fn new(inner: Incoming, idle: Duration) -> Self {
        Self {
            inner,
            idle,
            last_activity: tokio::time::Instant::now(),
            sleep: None,
        }
    }
}

fn body_timeout() -> BoxError {
    Box::new(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "body idle timeout",
    ))
}

impl HttpBody for TimedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if let Some(sleep) = this.sleep.as_mut()
            && sleep.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Some(Err(body_timeout())));
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.last_activity = tokio::time::Instant::now();
                if let Some(sleep) = this.sleep.as_mut() {
                    let deadline = this
                        .last_activity
                        .checked_add(this.idle)
                        .unwrap_or(this.last_activity);
                    sleep.as_mut().reset(deadline);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(Box::new(error)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => {
                if this.sleep.is_none() {
                    let deadline = this
                        .last_activity
                        .checked_add(this.idle)
                        .unwrap_or(this.last_activity);
                    this.sleep = Some(Box::pin(tokio::time::sleep_until(deadline)));
                    if let Some(sleep) = this.sleep.as_mut()
                        && sleep.as_mut().poll(cx).is_ready()
                    {
                        return Poll::Ready(Some(Err(body_timeout())));
                    }
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

struct PrefixedBody {
    prefix: Bytes,
    overflow: Bytes,
    inner: Option<TimedBody>,
}

impl HttpBody for PrefixedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let chunk = std::mem::take(&mut this.prefix);
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        if !this.overflow.is_empty() {
            let chunk = std::mem::take(&mut this.overflow);
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        match this.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty()
            && self.overflow.is_empty()
            && self.inner.as_ref().is_none_or(TimedBody::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let prefix = u64::try_from(self.prefix.len()).unwrap_or(u64::MAX);
        let overflow = u64::try_from(self.overflow.len()).unwrap_or(u64::MAX);
        let inner = self
            .inner
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), TimedBody::size_hint);
        if let Some(exact) = inner.exact() {
            return SizeHint::with_exact(prefix.saturating_add(overflow).saturating_add(exact));
        }
        let lower = prefix
            .saturating_add(overflow)
            .saturating_add(inner.lower());
        let mut hint = SizeHint::default();
        hint.set_lower(lower);
        if let Some(upper) = inner
            .upper()
            .and_then(|upper| prefix.checked_add(overflow)?.checked_add(upper))
        {
            hint.set_upper(upper);
        }
        hint
    }
}

fn prefixed_body(
    prefix: Bytes,
    overflow: Bytes,
    incoming: Option<Incoming>,
    idle: Duration,
) -> ProxyBody {
    ProxyBody(BodyKind::Prefixed(PrefixedBody {
        prefix,
        overflow,
        inner: incoming.map(|body| TimedBody::new(body, idle)),
    }))
}

fn forward_body(state: &FlowState, incoming: Option<Incoming>, idle: Duration) -> ProxyBody {
    if let Some(bytes) = state.body_override.clone() {
        return full_body(bytes);
    }
    if state.body_prefix.is_some() || state.body_overflow.is_some() {
        return prefixed_body(
            state.body_prefix.clone().unwrap_or_default(),
            state.body_overflow.clone().unwrap_or_default(),
            incoming,
            idle,
        );
    }
    match incoming {
        Some(body) if !body.is_end_stream() => wrap_incoming(body, idle),
        Some(_) | None => empty_body(),
    }
}

fn full_body(bytes: impl Into<Bytes>) -> ProxyBody {
    ProxyBody(BodyKind::Full(Full::new(bytes.into())))
}

fn empty_body() -> ProxyBody {
    ProxyBody(BodyKind::Empty)
}

fn wrap_incoming(incoming: Incoming, idle: Duration) -> ProxyBody {
    ProxyBody(BodyKind::Incoming(TimedBody::new(incoming, idle)))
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
    response_with_parts(status, headers, ProxyBody(BodyKind::Trickle(trickle)))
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

const AI_PROTOCOL_HEADERS: [&str; 8] = [
    "mcp-protocol-version",
    "x-llms-txt",
    "anthropic-version",
    "openai-beta",
    "openai-organization",
    "x-stainless-lang",
    "x-stainless-package-version",
    "x-agent-purpose",
];

fn accept_prefers_markdown(value: &str) -> bool {
    const NEEDLE: &[u8] = b"text/markdown";
    let bytes = value.as_bytes();
    bytes.len() >= NEEDLE.len()
        && bytes
            .windows(NEEDLE.len())
            .any(|window| window.eq_ignore_ascii_case(NEEDLE))
}

fn has_ai_protocol_header(headers: &HeaderMap) -> bool {
    if headers
        .get("accept")
        .and_then(|value| value.to_str().ok())
        .is_some_and(accept_prefers_markdown)
    {
        return true;
    }
    AI_PROTOCOL_HEADERS
        .iter()
        .any(|name| has_header(headers, name))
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

fn connection_tokens(headers: &HeaderMap) -> Vec<HeaderName> {
    let mut tokens = Vec::new();
    for value in headers.get_all("connection") {
        if let Ok(text) = value.to_str() {
            for part in text.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes())
                    && !is_hop_by_hop(&name)
                    && !tokens.contains(&name)
                {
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
            | "http2-settings"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn remove_hop_by_hop(headers: &mut HeaderMap, nominated: &[HeaderName]) {
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "http2-settings",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    for name in nominated {
        headers.remove(name);
    }
}

fn sanitize_request_headers(
    mut headers: HeaderMap,
    websocket: bool,
    peer: IpAddr,
    host: Option<&str>,
) -> HeaderMap {
    let nominated = connection_tokens(&headers);
    remove_hop_by_hop(&mut headers, &nominated);
    headers.remove("x-forwarded-proto");
    headers.remove("x-forwarded-host");
    let mut combined = String::with_capacity(32);
    if let Some(existing) = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        && !existing.trim().is_empty()
    {
        combined.push_str(existing);
        combined.push_str(", ");
    }
    let _ = write!(&mut combined, "{peer}");
    if let Ok(value) = HeaderValue::from_maybe_shared(Bytes::from(combined)) {
        headers.insert("x-forwarded-for", value);
    }
    headers.insert("x-forwarded-proto", HeaderValue::from_static("http"));
    if let Some(host) = host {
        let value = headers
            .get("host")
            .filter(|value| value.to_str().ok() == Some(host))
            .cloned()
            .or_else(|| HeaderValue::from_str(host).ok());
        if let Some(value) = value {
            headers.insert("x-forwarded-host", value);
        }
    }
    if websocket {
        headers.insert("connection", HeaderValue::from_static("Upgrade"));
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
    }
    headers
}

fn sanitize_response_headers(headers: &mut HeaderMap) {
    let nominated = connection_tokens(headers);
    remove_hop_by_hop(headers, &nominated);
}

fn upstream_uri(authority: &str, path_and_query: &str) -> Option<Uri> {
    Uri::builder()
        .scheme("http")
        .authority(authority)
        .path_and_query(path_and_query)
        .build()
        .ok()
}

struct RequestMeta {
    client: IpAddr,
    client_str: OnceLock<String>,
    method: Method,
    path: String,
    query: Option<String>,
    host: Option<HeaderValue>,
    user_agent: Option<HeaderValue>,
    sec_fetch_site: Option<HeaderValue>,
    scanner_agent: bool,
    ai_protocol: bool,
    headers: Vec<(String, String)>,
    actor: ActorClass,
    seq: u64,
    client_requests: u64,
    first_seen_secs: Option<u64>,
}

impl RequestMeta {
    fn client_str(&self) -> &str {
        self.client_str
            .get_or_init(|| self.client.to_string())
            .as_str()
    }

    fn host(&self) -> Option<&str> {
        self.host.as_ref().and_then(|value| value.to_str().ok())
    }

    fn user_agent(&self) -> Option<&str> {
        self.user_agent
            .as_ref()
            .and_then(|value| value.to_str().ok())
    }

    fn sec_fetch_site(&self) -> Option<&str> {
        self.sec_fetch_site
            .as_ref()
            .and_then(|value| value.to_str().ok())
    }
}

struct FlowState {
    allowed: bool,
    flagged: bool,
    trap: Option<Trap>,
    route_status: RouteStatus,
    signals: Vec<&'static str>,
    body_text: String,
    body_override: Option<Bytes>,
    body_prefix: Option<Bytes>,
    body_overflow: Option<Bytes>,
    replay_ids: Vec<String>,
    decision: Decision,
}

impl FlowState {
    fn new() -> Self {
        Self {
            allowed: false,
            flagged: false,
            trap: None,
            route_status: RouteStatus::Untracked,
            signals: Vec::new(),
            body_text: String::new(),
            body_override: None,
            body_prefix: None,
            body_overflow: None,
            replay_ids: Vec::new(),
            decision: Decision {
                action: Action::Forward,
                decoy_on_not_found: None,
                breadcrumbs: false,
            },
        }
    }
}

struct ConnectionParams {
    peer: IpAddr,
    method: Method,
    uri: Uri,
}

struct ForwardInput {
    headers: HeaderMap,
    incoming: Option<Incoming>,
    websocket: bool,
    client_upgrade: Option<hyper::upgrade::OnUpgrade>,
    now: Instant,
}

fn emit_probe(meta: &RequestMeta, signals: &[&'static str], status: Option<u16>, confidence: u8) {
    let mut event = Event::new(EventKind::Probe)
        .http(meta.method.as_str(), &meta.path, status, meta.user_agent())
        .client(meta.client_str())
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
    if !verdict::can_flag(&runtime.config, meta.client, meta.sec_fetch_site()) {
        return false;
    }
    runtime.detection().flag(meta.client, meta.actor, now);
    state.flagged = true;
    true
}

fn scan_confusion_and_secrets(
    runtime: &Runtime,
    meta: &RequestMeta,
    headers: &HeaderMap,
    state: &mut FlowState,
    now: Instant,
) {
    if state.allowed {
        return;
    }
    let path_query = meta.query.as_deref();
    let mut ids = secret::scan_header_map(&runtime.key, headers, &meta.path, path_query);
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
            .http(meta.method.as_str(), &meta.path, None, meta.user_agent())
            .client(meta.client_str())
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
                .http(meta.method.as_str(), &meta.path, None, meta.user_agent())
                .client(meta.client_str())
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
    if runtime.config.sequences.is_empty() || meta.sec_fetch_site() == Some("cross-site") {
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
            .http(meta.method.as_str(), &meta.path, None, meta.user_agent())
            .client(meta.client_str())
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
    if runtime.config.protected_writes.is_empty()
        || !verdict::path_matches(&runtime.config.protected_writes, &meta.path)
        || !verdict::is_unsafe_method(meta.method.as_str())
    {
        return;
    }
    let expected = secret::sign(&runtime.key, "form-proof", meta.client_str()).unwrap_or_default();
    let has_proof = check_cookie(headers, "session_proof", &expected);
    if !has_proof {
        state.signals.push("form_proof_missing");
        let event = Event::new(EventKind::FormProofMissing)
            .http(meta.method.as_str(), &meta.path, None, meta.user_agent())
            .client(meta.client_str())
            .signal("form_proof_missing")
            .actor(meta.actor)
            .confidence(60);
        telemetry::emit(&event);
        let _ = flag_client(runtime, meta, state, now);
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
            .http(meta.method.as_str(), &meta.path, None, meta.user_agent())
            .client(meta.client_str())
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
    state.route_status = base.route_status;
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
                BodyRead::TooLarge {
                    prefix,
                    overflow,
                    rest,
                } => {
                    state.body_prefix = (!prefix.is_empty()).then_some(prefix);
                    state.body_overflow = (!overflow.is_empty()).then_some(overflow);
                    incoming = Some(rest);
                    BodyProblem::None
                }
                BodyRead::TimedOut => BodyProblem::TimedOut,
                BodyRead::Failed => BodyProblem::Failed,
            };
    }
    if !base.allowed {
        if !runtime.config.protected_writes.is_empty() {
            check_form_proof(runtime, &base.meta, original_headers, &mut state, now);
        }
        check_sequences(runtime, &base.meta, now);
        check_fingerprint(runtime, &base.meta, original_headers, now);
        if base.decoy_host {
            let _ = flag_client(runtime, &base.meta, &mut state, now);
        }
        scan_confusion_and_secrets(runtime, &base.meta, original_headers, &mut state, now);
    }
    state.decision = decide_for(
        runtime,
        &base.meta,
        &state,
        base.stored_class,
        base.decoy_host,
    );
    let replay_local = runtime.config.aggressiveness != Aggressiveness::Safe
        || state.trap.is_some() && under(&base.meta.path, &runtime.config.prefix);
    if !state.replay_ids.is_empty()
        && runtime.config.mode == Mode::Decoy
        && state.decision.action == Action::Forward
        && !state.allowed
        && replay_local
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
    route_status: RouteStatus,
    decoy_host: bool,
    stored_class: Option<ActorClass>,
    flagged: bool,
}

fn request_headers_valid(req: &Request<Incoming>) -> bool {
    let host_count = req.headers().get_all("host").iter().count();
    if host_count > 1 {
        return false;
    }
    if req.version() == Version::HTTP_11 && host_count == 0 && req.uri().authority().is_none() {
        return false;
    }
    let lengths = req.headers().get_all("content-length").iter().count();
    let has_encoding = req.headers().contains_key("transfer-encoding");
    !(lengths > 1 || (lengths > 0 && has_encoding))
}

async fn handle(
    runtime: Arc<Runtime>,
    peer: SocketAddr,
    mut req: Request<Incoming>,
    tunnel_tx: &TunnelSender,
) -> Response<ProxyBody> {
    if req.method() == Method::CONNECT {
        return reply_response(Reply::text(405, "method not allowed\n"));
    }
    if !request_headers_valid(&req) {
        return reply_response(Reply::text(400, "Bad Request\n"));
    }
    let now = Instant::now();
    let seq = runtime.next_seq();
    let websocket = is_websocket_upgrade(req.headers());
    let mut base = inspect_request(&runtime, peer, &req, req.method(), seq, now);
    let client_upgrade = if websocket {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };
    let (parts, body) = req.into_parts();
    let original_headers = parts.headers;
    let method = parts.method;
    let uri = parts.uri;
    let (mut state, incoming, body_problem) =
        prepare_flow(&runtime, &base, &original_headers, Some(body), now).await;
    let needs_headers = matches!(state.decision.action, Action::Local(_))
        || (matches!(state.decision.action, Action::Forward)
            && (state.trap.is_some()
                || state.decision.decoy_on_not_found.is_some()
                || !state.signals.is_empty()))
        || !matches!(body_problem, BodyProblem::None);
    if needs_headers {
        base.meta.headers = headers_snapshot(&original_headers);
    }
    match body_problem {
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
        uri,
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
    method: &Method,
    seq: u64,
    now: Instant,
) -> Base {
    let user_agent = req
        .headers()
        .get("user-agent")
        .filter(|value| value.to_str().is_ok())
        .cloned();
    let user_agent_text = user_agent.as_ref().and_then(|value| value.to_str().ok());
    let host = req
        .headers()
        .get("host")
        .filter(|value| value.to_str().is_ok())
        .cloned()
        .or_else(|| {
            req.uri()
                .authority()
                .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok())
        });
    let host_text = host.as_ref().and_then(|value| value.to_str().ok());
    let sec_fetch_site = req
        .headers()
        .get("sec-fetch-site")
        .filter(|value| value.to_str().is_ok())
        .cloned();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let client = client_addr(peer, req.headers(), runtime.config.trusted_proxy_hops);
    let allowed = verdict::is_allowed(
        &runtime.config,
        client,
        &path,
        allow_token_matches(&runtime.config, req.headers()),
    );
    let route_status = runtime.route_status(&path);
    let trap = if route_status == RouteStatus::Owned {
        None
    } else {
        verdict::match_trap_for_aggressiveness(&runtime.config, &path)
    };
    let decoy_host = verdict::is_decoy_host(&runtime.config, host_text);
    let observation = if allowed {
        None
    } else {
        let mut detection = runtime.detection();
        Some(detection.observe(client, now))
    };
    let cadence = observation.as_ref().is_some_and(|entry| entry.cadence);
    let flagged = observation.as_ref().is_some_and(|entry| entry.flagged);
    let stored_class = observation.as_ref().and_then(|entry| entry.class);
    let client_requests = observation.as_ref().map_or(0, |entry| entry.requests);
    let first_seen_secs = observation
        .as_ref()
        .and_then(|entry| entry.first_seen)
        .map(|first| {
            let elapsed = now.saturating_duration_since(first).as_secs();
            telemetry::now_secs().saturating_sub(elapsed)
        });
    let scanner_agent = !allowed && crate::flags::suspicious_user_agent(user_agent_text);
    let ai_protocol = has_ai_protocol_header(req.headers());
    let actor = classify_actor(
        user_agent_text,
        allowed,
        scanner_agent,
        actor_hints(req.headers(), cadence, trap, ai_protocol),
    );
    if !allowed {
        runtime.metrics.inc_actor(actor);
    }
    let meta = RequestMeta {
        client,
        client_str: OnceLock::new(),
        method: method.clone(),
        path,
        query,
        host,
        user_agent,
        sec_fetch_site,
        scanner_agent,
        ai_protocol,
        headers: Vec::new(),
        actor,
        seq,
        client_requests,
        first_seen_secs,
    };
    Base {
        meta,
        allowed,
        trap,
        route_status,
        decoy_host,
        stored_class,
        flagged,
    }
}

fn actor_hints(
    headers: &HeaderMap,
    cadence: bool,
    trap: Option<Trap>,
    ai_protocol: bool,
) -> crate::flags::Hints {
    let mut hints = crate::flags::Hints::default();
    if has_header(headers, "sec-ch-ua") {
        hints = hints.browser_hints();
    }
    if ai_protocol {
        hints = hints.agent_protocol();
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
    hints
}

fn classify_actor(
    user_agent: Option<&str>,
    allowed: bool,
    scanner_agent: bool,
    hints: crate::flags::Hints,
) -> ActorClass {
    if allowed {
        return ActorClass::Unknown;
    }
    crate::flags::classify_with_suspicious(user_agent, hints, scanner_agent)
}

fn populate_signals(meta: &RequestMeta, trap: Option<Trap>, signals: &mut Vec<&'static str>) {
    if trap.is_some() {
        signals.push("trap_path");
        if meta.ai_protocol {
            signals.push("ai_protocol");
        }
    }
    if suspicious_method(meta.method.as_str()) {
        signals.push("unusual_method");
    }
    let joined: Cow<'_, str> = match meta.query.as_deref() {
        Some(query) if !query.is_empty() => Cow::Owned(format!("{} {}", meta.path, query)),
        _ => Cow::Borrowed(meta.path.as_str()),
    };
    if verdict::is_injection(&joined) {
        signals.push("sql_injection");
    }
    if verdict::is_traversal(&joined) {
        signals.push("path_traversal");
    }
    let metadata_target = verdict::is_metadata_target(&joined)
        || meta.host().is_some_and(verdict::is_metadata_target);
    if metadata_target {
        signals.push("cloud_metadata");
    }
    if meta.scanner_agent {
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
        method: meta.method.as_str(),
        path: &meta.path,
        sec_fetch_site: meta.sec_fetch_site(),
        flagged: state.flagged,
        flagged_class,
        allowed: state.allowed,
        trap: state.trap,
        route_status: state.route_status,
        decoy_host,
    };
    verdict::decide(&verdict_ctx)
}

fn block_response(runtime: &Runtime, meta: &RequestMeta) -> Response<ProxyBody> {
    let mut event = Event::new(EventKind::Blocked)
        .http(
            meta.method.as_str(),
            &meta.path,
            Some(403),
            meta.user_agent(),
        )
        .client(meta.client_str())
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
        client: meta.client_str(),
        host: meta.host(),
        method: meta.method.as_str(),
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
                        meta.method.as_str(),
                        &meta.path,
                        Some(200),
                        meta.user_agent(),
                    )
                    .trap(Trap::Maze)
                    .client(meta.client_str())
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
        let jitter = runtime.jitter(meta.client_str(), &meta.path, meta.seq);
        tokio::time::sleep(jitter).await;
        maze_tarpit(runtime, meta, &reply, output.trap, output.maze_depth).await
    };
    let mut event = Event::new(EventKind::TrapHit)
        .http(
            meta.method.as_str(),
            &meta.path,
            Some(reply.status),
            meta.user_agent(),
        )
        .trap(output.trap)
        .token_ids(output.token_ids)
        .client(meta.client_str())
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
            meta.method.as_str(),
            &meta.path,
            Some(reply.status),
            meta.user_agent(),
        )
        .trap(Trap::Maze)
        .client(meta.client_str())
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
        &format!("{}:{}", meta.client_str(), meta.seq),
        16,
    );
    runtime.metrics.inc_shadow_write();
    runtime.metrics.inc_shadowed_write();
    let event = Event::new(EventKind::ShadowWrite)
        .http(
            meta.method.as_str(),
            &meta.path,
            Some(201),
            meta.user_agent(),
        )
        .client(meta.client_str())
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
        .http(meta.method.as_str(), &meta.path, None, meta.user_agent())
        .client(meta.client_str())
        .signal("shadow")
        .actor(meta.actor)
        .confidence(90);
    telemetry::emit(&event);
    let headers = sanitize_request_headers(original.clone(), false, conn.peer, meta.host());
    let path_and_query = conn.uri.path_and_query().map_or("/", |pq| pq.as_str());
    let Some(uri) = upstream_uri(&shadow, path_and_query) else {
        return bad_gateway();
    };
    let body = forward_body(state, incoming, runtime.config.idle_timeout);
    match send_upstream(runtime, &conn.method, uri, headers, body).await {
        Ok(response) => {
            let (parts, upstream_body) = response.into_parts();
            let mut headers = parts.headers;
            sanitize_response_headers(&mut headers);
            let mut out = Response::new(wrap_incoming(upstream_body, runtime.config.idle_timeout));
            *out.status_mut() = parts.status;
            *out.headers_mut() = headers;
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

async fn fetch_openapi_paths(runtime: &Runtime, url: &str) -> Option<Vec<String>> {
    let uri: Uri = url.parse().ok()?;
    let mut headers = HeaderMap::new();
    headers.insert("accept", HeaderValue::from_static("application/json"));
    let response = send_upstream(runtime, &Method::GET, uri, headers, empty_body())
        .await
        .ok()?;
    if response.status() != StatusCode::OK {
        return None;
    }
    let mut body = response.into_body();
    let collect = async {
        let mut buf = BytesMut::new();
        loop {
            match body.frame().await {
                None => break,
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        if buf.len().saturating_add(data.len()) > routes::MAX_OPENAPI_BYTES {
                            return None;
                        }
                        buf.extend_from_slice(&data);
                    }
                }
                Some(Err(_)) => return None,
            }
        }
        Some(buf.freeze())
    };
    let bytes = tokio::time::timeout(runtime.config.request_timeout, collect)
        .await
        .ok()
        .flatten()?;
    routes::extract_openapi_paths(&bytes)
}

async fn refresh_openapi(runtime: &Runtime, url: &str) -> bool {
    let Some(paths) = fetch_openapi_paths(runtime, url).await else {
        return false;
    };
    runtime.install_openapi_paths(&paths)
}

async fn openapi_refresh_loop(runtime: Arc<Runtime>, url: String) {
    let mut warned = false;
    loop {
        let loaded = refresh_openapi(&runtime, &url).await;
        if loaded {
            warned = false;
        } else if !warned {
            eprintln!(
                "warning: failed to refresh LESHY_OPENAPI_URL; keeping the previous route table"
            );
            warned = true;
        }
        tokio::time::sleep(runtime.config.openapi_refresh).await;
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
        return forward_websocket(conn, original, runtime, meta, state, upgrade, tunnel_tx).await;
    }
    let path_and_query = conn.uri.path_and_query().map_or("/", |pq| pq.as_str());
    let Some(uri) = upstream_uri(&runtime.config.upstream, path_and_query) else {
        return reply_response(Reply::text(400, "bad request\n"));
    };
    let headers = sanitize_request_headers(original, false, conn.peer, meta.host());
    let body = forward_body(state, incoming, runtime.config.idle_timeout);
    let upstream = match send_upstream(runtime, &conn.method, uri, headers, body).await {
        Ok(response) => response,
        Err(error) => {
            if runtime.config.mode != Mode::Report
                && let Some(trap) = state.decision.decoy_on_not_found
            {
                runtime.metrics.inc_decoy();
                return serve_local(runtime, meta, state, trap, now).await;
            }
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

fn is_safe_probe_forward(runtime: &Runtime, meta: &RequestMeta, state: &FlowState) -> bool {
    runtime.config.aggressiveness == Aggressiveness::Safe
        && runtime.config.mode != Mode::Report
        && state.trap.is_some()
        && state.route_status != RouteStatus::Owned
        && !under(&meta.path, &runtime.config.prefix)
}

async fn finish_forward(
    conn: &ConnectionParams,
    runtime: &Runtime,
    meta: &RequestMeta,
    state: &mut FlowState,
    upstream: Response<Incoming>,
    now: Instant,
) -> Response<ProxyBody> {
    let safe_probe = is_safe_probe_forward(runtime, meta, state);
    if upstream.status() == StatusCode::NOT_FOUND {
        let fake_error = state.decision.decoy_on_not_found.is_none()
            && state.route_status != RouteStatus::Owned
            && !state.allowed
            && runtime.config.mode != Mode::Report
            && runtime.config.aggressiveness != Aggressiveness::Safe
            && !runtime.config.disabled_traps.contains(&Trap::FakeErrors)
            && (state.signals.contains(&"sql_injection")
                || state.signals.contains(&"path_traversal"));
        let swap = state
            .decision
            .decoy_on_not_found
            .or_else(|| fake_error.then_some(Trap::FakeErrors));
        if let Some(trap) = swap {
            if !state.allowed
                && state.route_status != RouteStatus::Owned
                && state.signals.is_empty()
            {
                count_not_found(runtime, meta, state, now);
            }
            if state.flagged && runtime.config.mode == Mode::Block {
                return block_response(runtime, meta);
            }
            runtime.metrics.inc_decoy();
            return serve_local(runtime, meta, state, trap, now).await;
        }
        if !state.allowed && state.route_status != RouteStatus::Owned && state.signals.is_empty() {
            count_not_found(runtime, meta, state, now);
            if state.flagged && runtime.config.mode == Mode::Block {
                return block_response(runtime, meta);
            }
        }
    }
    runtime.metrics.inc_forwarded();
    let (parts, upstream_body) = upstream.into_parts();
    let status = parts.status;
    if let Some(trap) = state.trap {
        let mut event = Event::new(EventKind::TrapHit)
            .http(
                meta.method.as_str(),
                &meta.path,
                Some(status.as_u16()),
                meta.user_agent(),
            )
            .trap(trap)
            .client(meta.client_str())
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
    let mut headers = parts.headers;
    sanitize_response_headers(&mut headers);
    if status == StatusCode::NOT_FOUND && safe_probe {
        add_honeypot_link(&runtime.config, meta, &mut headers);
    }
    if state.decision.breadcrumbs {
        add_breadcrumb(&runtime.config, &mut headers);
    }
    add_form_proof_cookie(runtime, conn, meta, status, &mut headers);
    let inject_links = runtime.config.switches.inject_links
        && runtime.config.mode != Mode::Report
        && (state.flagged || !state.signals.is_empty());
    let inject_confusion = metadata_injection(runtime, meta, state);
    let body = if (inject_links || inject_confusion) && is_html_bounded(&headers) {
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
        wrap_incoming(upstream_body, runtime.config.idle_timeout)
    };
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

fn response_sets_cookie(headers: &HeaderMap, name: &str) -> bool {
    headers.get_all("set-cookie").iter().any(|value| {
        value.to_str().is_ok_and(|text| {
            text.split(';').next().is_some_and(|pair| {
                pair.split_once('=')
                    .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case(name))
            })
        })
    })
}

fn add_form_proof_cookie(
    runtime: &Runtime,
    conn: &ConnectionParams,
    meta: &RequestMeta,
    status: StatusCode,
    headers: &mut HeaderMap,
) {
    if runtime.config.mode == Mode::Report
        || !matches!(conn.method, Method::GET | Method::HEAD)
        || !verdict::path_matches(&runtime.config.form_routes, &meta.path)
        || !(status.is_success() || status.is_redirection())
        || response_sets_cookie(headers, "session_proof")
    {
        return;
    }
    if let Some(signature) = secret::sign(&runtime.key, "form-proof", meta.client_str()) {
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
            meta.client_str(),
            meta.seq,
        );
    }
    if inject_confusion {
        text = crate::confusion::inject_html(
            &text,
            &runtime.key,
            meta.client_str(),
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
                meta.method.as_str(),
                &meta.path,
                Some(404),
                meta.user_agent(),
            )
            .client(meta.client_str())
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

fn add_honeypot_link(config: &Config, meta: &RequestMeta, headers: &mut HeaderMap) {
    let origin = crate::hooks::public_address(config, meta.host());
    let link = format!("<{origin}{}/login>; rel=\"sign-in\"", config.prefix);
    if let Ok(value) = HeaderValue::from_str(&link) {
        headers.append("link", value);
    }
}

enum BodyRead {
    Complete(Bytes),
    TooLarge {
        prefix: Bytes,
        overflow: Bytes,
        rest: Incoming,
    },
    TimedOut,
    Failed,
}

#[derive(Clone, Copy)]
enum BodyProblem {
    None,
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
                        return BodyRead::TooLarge {
                            prefix: buf.freeze(),
                            overflow: data,
                            rest: body,
                        };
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
    original: HeaderMap,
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
    let path_and_query = conn.uri.path_and_query().map_or("/", |pq| pq.as_str());
    let Some(uri) = path_and_query.parse::<Uri>().ok() else {
        return reply_response(Reply::text(400, "bad request\n"));
    };
    let headers = sanitize_request_headers(original, true, conn.peer, meta.host());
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
    let mut headers = parts.headers;
    sanitize_response_headers(&mut headers);
    if headers.contains_key("upgrade") {
        headers.remove("upgrade");
    }
    let mut response = Response::new(wrap_incoming(body, runtime.config.idle_timeout));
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
    if let Some(url) = runtime.config.openapi_url.clone() {
        let refresh_runtime = Arc::clone(&runtime);
        tokio::spawn(async move {
            openapi_refresh_loop(refresh_runtime, url).await;
        });
    }
    let shutdown = shutdown_signal();
    let semaphore = Arc::new(Semaphore::new(runtime.config.max_connections));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks: JoinSet<()> = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        while tasks.try_join_next().is_some() {}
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
    use super::{TimedBody, client_addr, is_websocket_upgrade, sanitize_request_headers};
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
            ("http2-settings", "settings"),
            ("x-keep", "yes"),
        ]);
        let cleaned = sanitize_request_headers(
            original,
            false,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            Some("app.local"),
        );
        assert!(cleaned.get("x-secret").is_none());
        assert!(cleaned.get("keep-alive").is_none());
        assert!(cleaned.get("connection").is_none());
        assert!(cleaned.get("http2-settings").is_none());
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
    fn prefixed_body_reports_exact_size() {
        use bytes::Bytes;
        use hyper::body::Body as _;
        let body = super::prefixed_body(
            Bytes::from_static(b"abc"),
            Bytes::from_static(b"def"),
            None,
            std::time::Duration::from_secs(1),
        );
        assert_eq!(body.size_hint().exact(), Some(6));
    }

    #[test]
    fn timed_body_is_a_body() {
        fn assert_body<T: hyper::body::Body>() {}
        assert_body::<TimedBody>();
    }
}
