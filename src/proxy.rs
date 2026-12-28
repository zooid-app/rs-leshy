//! spec: openspec/specs/reverse-proxy/spec.md

use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::request::Parts;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::Uri;
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;

use crate::actions;
use crate::config::{Aggressiveness, Config, DecoyWhen, Mode};
use crate::confusion;
use crate::dashboard::{Catch, CatchRing};
use crate::decoys;
use crate::detection::{Detector, classify_actor, probe_signals};
use crate::flags::{self, Actor, FlagTable};
use crate::hooks;
use crate::interactive::{self, InteractiveRequest, TokenUse};
use crate::maze::{self, DatasetAuth};
use crate::reply::Reply;
use crate::routes::{self, RouteStatus, RouteTable};
use crate::secret::{self, ScanResult};
use crate::slowdown;
use crate::telemetry::{Event, Telemetry};
use crate::trap::Trap;

const BODY_LIMIT: usize = 16 * 1024;
const HTML_INJECT_LIMIT: usize = 64 * 1024;
const HOP_HEADERS: [&str; 10] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "http2-settings",
];
const SECURITY_HEADERS: [&str; 6] = [
    "server",
    "x-frame-options",
    "content-security-policy",
    "referrer-policy",
    "permissions-policy",
    "strict-transport-security",
];

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug)]
pub enum ProxyBody {
    Incoming(Incoming),
    Full(Full<Bytes>),
    Timed(Pin<Box<TimedBody>>),
    Trickle(Pin<Box<TrickleBody>>),
    Prefixed(Pin<Box<PrefixedBody>>),
}

pub struct TrickleBody {
    chunks: Vec<Bytes>,
    index: usize,
    interval: Duration,
    timer: Pin<Box<tokio::time::Sleep>>,
    hold: Option<Arc<App>>,
}

impl std::fmt::Debug for TrickleBody {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TrickleBody")
    }
}

impl Drop for TrickleBody {
    fn drop(&mut self) {
        if let Some(app) = self.hold.take() {
            app.release_delayed();
        }
    }
}

impl HttpBody for TrickleBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let first = this.index == 0;
        if !first && this.timer.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        let Some(chunk) = this.chunks.get(this.index).cloned() else {
            if let Some(app) = this.hold.take() {
                app.release_delayed();
            }
            return Poll::Ready(None);
        };
        this.index = this.index.saturating_add(1);
        if this.index >= this.chunks.len() {
            if let Some(app) = this.hold.take() {
                app.release_delayed();
            }
        } else {
            let now = tokio::time::Instant::now();
            let deadline = now.checked_add(this.interval).unwrap_or(now);
            this.timer.as_mut().reset(deadline);
        }
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.index >= self.chunks.len()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

pub struct TimedBody {
    inner: ProxyBody,
    idle: Duration,
    timer: Pin<Box<tokio::time::Sleep>>,
}

impl std::fmt::Debug for TimedBody {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TimedBody")
    }
}

impl TimedBody {
    fn new(inner: ProxyBody, idle: Duration) -> Self {
        Self {
            inner,
            idle,
            timer: Box::pin(tokio::time::sleep(idle)),
        }
    }
}

impl ProxyBody {
    pub fn from_bytes(bytes: Bytes) -> Self {
        Self::Full(Full::new(bytes))
    }

    fn with_idle_timeout(body: Self, idle: Duration) -> Self {
        Self::Timed(Box::pin(TimedBody::new(body, idle)))
    }

    fn trickle(body: &[u8], interval: Duration, hold: Option<Arc<App>>) -> Self {
        let length = body.len();
        let chunk_size = length
            .checked_add(3)
            .unwrap_or(length)
            .checked_div(4)
            .unwrap_or(length)
            .max(1);
        let chunks = body
            .chunks(chunk_size)
            .map(Bytes::copy_from_slice)
            .collect();
        Self::Trickle(Box::pin(TrickleBody {
            chunks,
            index: 0,
            interval,
            timer: Box::pin(tokio::time::sleep(interval)),
            hold,
        }))
    }

    fn prefixed(prefix: Bytes, overflow: Bytes, inner: Option<ProxyBody>) -> Self {
        Self::Prefixed(Box::pin(PrefixedBody {
            prefix,
            overflow,
            inner: inner.map(Box::new),
        }))
    }
}

impl HttpBody for ProxyBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Incoming(body) => match Pin::new(body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(Box::new(error)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            Self::Full(body) => match Pin::new(body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(never))) => match never {},
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            Self::Timed(body) => body.as_mut().poll_frame(cx),
            Self::Trickle(body) => body.as_mut().poll_frame(cx),
            Self::Prefixed(body) => body.as_mut().poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Incoming(body) => body.is_end_stream(),
            Self::Full(body) => body.is_end_stream(),
            Self::Timed(body) => body.inner.is_end_stream(),
            Self::Trickle(body) => body.is_end_stream(),
            Self::Prefixed(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Incoming(body) => body.size_hint(),
            Self::Full(body) => body.size_hint(),
            Self::Timed(body) => body.inner.size_hint(),
            Self::Trickle(body) => body.size_hint(),
            Self::Prefixed(body) => body.size_hint(),
        }
    }
}

impl HttpBody for TimedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                let now = tokio::time::Instant::now();
                let deadline = match now.checked_add(this.idle) {
                    Some(deadline) => deadline,
                    None => now,
                };
                this.timer.as_mut().reset(deadline);
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(error))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => {
                if this.timer.as_mut().poll(cx).is_ready() {
                    Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "idle timeout",
                    )))))
                } else {
                    Poll::Pending
                }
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

pub struct PrefixedBody {
    prefix: Bytes,
    overflow: Bytes,
    inner: Option<Box<ProxyBody>>,
}

impl std::fmt::Debug for PrefixedBody {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PrefixedBody")
    }
}

impl HttpBody for PrefixedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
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
            Some(inner) => Pin::new(inner.as_mut()).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty()
            && self.overflow.is_empty()
            && self.inner.as_deref().is_none_or(ProxyBody::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let prefix = u64::try_from(self.prefix.len()).unwrap_or(u64::MAX);
        let overflow = u64::try_from(self.overflow.len()).unwrap_or(u64::MAX);
        let inner = self
            .inner
            .as_deref()
            .map_or_else(|| SizeHint::with_exact(0), ProxyBody::size_hint);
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

#[derive(Debug)]
struct RouteSnapshot {
    table: Arc<RouteTable>,
    authoritative: bool,
}

#[derive(Debug)]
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

#[derive(Debug)]
pub struct App {
    config: Config,
    key: Vec<u8>,
    telemetry: Telemetry,
    flags: Mutex<FlagTable>,
    detector: Mutex<Detector>,
    sequences: Mutex<actions::SequenceTracker>,
    catches: Mutex<CatchRing>,
    routes: Mutex<RouteState>,
    security_headers: Mutex<Vec<(String, String)>>,
    delayed: AtomicUsize,
    tunnels: AtomicUsize,
    tunnel_done: tokio::sync::Notify,
    request_seq: AtomicU64,
    retention_days: u64,
}

impl App {
    fn new(config: Config, key: Vec<u8>) -> Self {
        let retention_ms = actions::duration_ms(config.dashboard_retention);
        let retention_days = retention_ms.checked_div(86_400_000).unwrap_or(7).max(1);
        let flag_table = FlagTable::new(config.flag_capacity, config.flag_ttl);
        let detector = Detector::new(
            config.flag_capacity,
            config.wave_threshold,
            actions::duration_ms(config.wave_window),
        );
        let sequences = actions::SequenceTracker::new(config.flag_capacity);
        let catches = CatchRing::new(config.dashboard_capacity, retention_ms);
        let routes = RouteState::new(config.app_paths.clone());
        Self {
            telemetry: Telemetry::new(),
            flags: Mutex::new(flag_table),
            detector: Mutex::new(detector),
            sequences: Mutex::new(sequences),
            catches: Mutex::new(catches),
            routes: Mutex::new(routes),
            security_headers: Mutex::new(Vec::new()),
            delayed: AtomicUsize::new(0),
            tunnels: AtomicUsize::new(0),
            tunnel_done: tokio::sync::Notify::new(),
            request_seq: AtomicU64::new(0),
            retention_days,
            config,
            key,
        }
    }

    fn route_status(&self, path: &str) -> RouteStatus {
        if self.config.app_paths.is_empty() && self.config.openapi_url.is_none() {
            return RouteStatus::Untracked;
        }
        let state = lock(&self.routes);
        if !state.snapshot.authoritative {
            return RouteStatus::Untracked;
        }
        if state.snapshot.table.matches(path) {
            RouteStatus::Owned
        } else {
            RouteStatus::Missing
        }
    }

    fn install_openapi_paths(&self, paths: &[String]) -> bool {
        lock(&self.routes).install_openapi(paths)
    }

    fn try_delayed(&self) -> bool {
        let max = self
            .config
            .max_connections
            .checked_div(4)
            .unwrap_or(0)
            .max(1);
        self.delayed
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < max).then_some(count.saturating_add(1))
            })
            .is_ok()
    }

    fn release_delayed(&self) {
        let _ = self
            .delayed
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                Some(count.saturating_sub(1))
            });
    }
}

pub async fn run(config: Config, key: Vec<u8>, generated_key: bool) -> Result<(), String> {
    if generated_key {
        eprintln!(
            "leshy: warning: LESHY_SECRET_KEY is not set; generated a random key, replays will not be recognised after a restart"
        );
    }
    if config.mode == Mode::Block && config.trusted_proxy_hops == 0 {
        eprintln!(
            "leshy: warning: block mode with LESHY_TRUSTED_PROXY_HOPS=0 does not flag private or loopback peers"
        );
    }
    if let Some(addr) = config.dashboard_listen
        && !crate::config::is_loopback_or_private(addr)
    {
        eprintln!("leshy: warning: dashboard on {addr} has no authentication");
    }
    let app = Arc::new(App::new(config, key));
    let openapi_handle = app
        .config
        .openapi_url
        .clone()
        .map(|url| tokio::spawn(openapi_refresh_loop(app.clone(), url)));
    let public = TcpListener::bind(app.config.listen)
        .await
        .map_err(|error| format!("listen {}: {error}", app.config.listen))?;
    let metrics = match app.config.metrics_listen {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .map_err(|error| format!("metrics listen {addr}: {error}"))?,
        ),
        None => None,
    };
    let dashboard = match app.config.dashboard_listen {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .map_err(|error| format!("dashboard listen {addr}: {error}"))?,
        ),
        None => None,
    };
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let semaphore = Arc::new(Semaphore::new(app.config.max_connections));
    let public_handle = tokio::spawn(accept_public(
        app.clone(),
        public,
        semaphore,
        shutdown_rx.clone(),
    ));
    let aux_limit = Arc::new(Semaphore::new(app.config.max_connections));
    let metrics_handle = metrics.map(|listener| {
        tokio::spawn(accept_metrics(
            app.clone(),
            listener,
            aux_limit.clone(),
            shutdown_rx.clone(),
        ))
    });
    let dashboard_handle = dashboard.map(|listener| {
        tokio::spawn(accept_dashboard(
            app.clone(),
            listener,
            aux_limit.clone(),
            shutdown_rx.clone(),
        ))
    });
    wait_for_signal().await;
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), public_handle).await;
    if let Some(handle) = metrics_handle {
        handle.abort();
    }
    if let Some(handle) = dashboard_handle {
        handle.abort();
    }
    if let Some(handle) = openapi_handle {
        handle.abort();
    }
    Ok(())
}

async fn wait_for_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

async fn accept_public(
    app: Arc<App>,
    listener: TcpListener,
    semaphore: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { continue; };
                let mut permit_shutdown = shutdown.clone();
                let permit = tokio::select! {
                    _ = permit_shutdown.changed() => break,
                    permit = semaphore.clone().acquire_owned() => permit,
                };
                let Ok(permit) = permit else { continue; };
                let app = app.clone();
                connections.spawn(async move {
                    let _permit: OwnedSemaphorePermit = permit;
                    serve_connection(app, stream, peer).await;
                });
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    connections.abort_all();
}

async fn serve_connection(app: Arc<App>, stream: TcpStream, peer: SocketAddr) {
    let io = TokioIo::new(stream);
    let max_buf = app.config.max_header_bytes.saturating_mul(2).max(8192);
    let header_timeout = app.config.header_timeout;
    let peer_ip = peer.ip();
    let connection_app = app.clone();
    let service = service_fn(move |request| {
        let app = app.clone();
        async move { handle(app, peer_ip, request).await }
    });
    let mut builder = server_http1::Builder::new();
    builder
        .header_read_timeout(header_timeout)
        .max_buf_size(max_buf)
        .timer(TokioTimer::new());
    let connection = builder.serve_connection(io, service).with_upgrades();
    let _ = connection.await;
    if connection_app.tunnels.load(Ordering::Acquire) > 0 {
        let wait = async {
            loop {
                let notified = connection_app.tunnel_done.notified();
                if connection_app.tunnels.load(Ordering::Acquire) == 0 {
                    break;
                }
                notified.await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_millis(500), wait).await;
    }
}

async fn accept_metrics(
    app: Arc<App>,
    listener: TcpListener,
    semaphore: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue; };
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let app = app.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    serve_aux(app, stream, metrics_response).await;
                });
            }
        }
    }
}

async fn accept_dashboard(
    app: Arc<App>,
    listener: TcpListener,
    semaphore: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue; };
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let app = app.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    serve_aux(app, stream, dashboard_response).await;
                });
            }
        }
    }
}

async fn serve_aux(
    app: Arc<App>,
    stream: TcpStream,
    respond: fn(&App, &Request<Incoming>) -> Response<Full<Bytes>>,
) {
    let max_buf = app.config.max_header_bytes.saturating_mul(2).max(8192);
    let header_timeout = app.config.header_timeout;
    let service = service_fn(move |request| {
        let app = app.clone();
        std::future::ready(Ok::<_, Infallible>(respond(&app, &request)))
    });
    let mut builder = server_http1::Builder::new();
    builder
        .header_read_timeout(header_timeout)
        .max_buf_size(max_buf)
        .timer(TokioTimer::new());
    let _ = builder
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

fn metrics_response(app: &App, request: &Request<Incoming>) -> Response<Full<Bytes>> {
    let method = request.method().as_str();
    if method != "GET" && method != "HEAD" {
        return aux_response(
            405,
            "text/plain; charset=utf-8",
            "Method Not Allowed\n",
            true,
            "GET, HEAD",
        );
    }
    match request.uri().path() {
        "/healthz" => aux_response(200, "text/plain; charset=utf-8", "ok\n", false, ""),
        "/metrics" => aux_response(
            200,
            "text/plain; version=0.0.4; charset=utf-8",
            &app.telemetry.metrics_text(),
            method == "HEAD",
            "",
        ),
        _ => aux_response(
            404,
            "text/plain; charset=utf-8",
            "Not Found\n",
            method == "HEAD",
            "",
        ),
    }
}

fn aux_response(
    status: u16,
    content_type: &str,
    body: &str,
    head: bool,
    allow: &str,
) -> Response<Full<Bytes>> {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = Response::builder()
        .status(status)
        .header("Content-Type", content_type)
        .header("Cache-Control", "no-store")
        .header("X-Content-Type-Options", "nosniff");
    if !allow.is_empty() {
        response = response.header("Allow", allow);
    }
    let body = if head {
        Bytes::new()
    } else {
        Bytes::from(body.to_owned())
    };
    response
        .body(Full::new(body))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn dashboard_response(app: &App, request: &Request<Incoming>) -> Response<Full<Bytes>> {
    let method = request.method().as_str();
    if method != "GET" && method != "HEAD" {
        return aux_response(
            405,
            "text/plain; charset=utf-8",
            "Method Not Allowed\n",
            false,
            "GET, HEAD",
        );
    }
    let head = method == "HEAD";
    let (status, content_type, page) = if request.uri().path() == "/" {
        let html = {
            let mut ring = lock(&app.catches);
            ring.render_html(now_ms(), app.retention_days)
        };
        (StatusCode::OK, "text/html; charset=utf-8", html)
    } else {
        (
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "Not Found\n".to_owned(),
        )
    };
    let body = if head { String::new() } else { page.clone() };
    Response::builder()
        .status(status)
        .header("Content-Type", content_type)
        .header("Content-Length", page.len().to_string())
        .header("Cache-Control", "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        )
        .header("Referrer-Policy", "no-referrer")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Ordinary,
    Bait,
    GitBait,
    StopPage,
    Maze,
    MazeInvalid,
    Folder,
    Dataset,
    Registry,
    Hook,
    Trap(Trap),
}

impl Route {
    fn trap_id(self) -> &'static str {
        match self {
            Self::Trap(trap) => trap.id(),
            Self::Maze | Self::Dataset | Self::MazeInvalid => "maze",
            Self::Folder | Self::Bait => "error-lure",
            Self::GitBait => "git-config",
            Self::Registry => "package-registry",
            Self::Hook => "hook",
            Self::StopPage => "stop-page",
            Self::Ordinary => "token-canary",
        }
    }

    fn is_catch(self) -> bool {
        match self {
            Self::Trap(trap) => trap.is_catch(),
            Self::Maze
            | Self::Dataset
            | Self::Folder
            | Self::Registry
            | Self::Hook
            | Self::StopPage => true,
            Self::Ordinary | Self::Bait | Self::GitBait | Self::MazeInvalid => false,
        }
    }
}

const CTX_CROSS_SITE: u8 = 1;
const CTX_AUTHORIZATION: u8 = 2;
const CTX_WANTS_WS: u8 = 4;
const CTX_DECOY_HOST: u8 = 8;

struct RequestCtx {
    client_ip: IpAddr,
    client_key: String,
    method: String,
    path: String,
    query: String,
    user_agent: String,
    base: String,
    actor: Actor,
    signals: Vec<&'static str>,
    fingerprint: Option<String>,
    last_wave_ms: u64,
    flags: u8,
    token_use: TokenUse,
    scan: ScanResult,
    now_ms: u64,
    seq: u64,
    first_seen_ms: Option<u64>,
}

impl RequestCtx {
    fn cross_site(&self) -> bool {
        self.flags & CTX_CROSS_SITE != 0
    }

    fn authorization_present(&self) -> bool {
        self.flags & CTX_AUTHORIZATION != 0
    }

    fn wants_ws(&self) -> bool {
        self.flags & CTX_WANTS_WS != 0
    }

    fn decoy_host(&self) -> bool {
        self.flags & CTX_DECOY_HOST != 0
    }
}

struct EventFields {
    event: &'static str,
    status: u16,
    trap: Option<&'static str>,
    confidence: Option<&'static str>,
    progress: Option<String>,
    token_ids: Vec<String>,
    extra_signals: Vec<&'static str>,
    record_catch: bool,
}

macro_rules! log_event {
    ($app:expr, $ctx:expr, $event:expr, $status:expr, $trap:expr, $confidence:expr, $progress:expr, $token_ids:expr, $signals:expr, $record:expr $(,)?) => {
        log_event(
            $app,
            $ctx,
            EventFields {
                event: $event,
                status: $status,
                trap: $trap,
                confidence: $confidence,
                progress: $progress,
                token_ids: $token_ids,
                extra_signals: ($signals).to_vec(),
                record_catch: $record,
            },
        )
    };
}

struct Outcome {
    response: Response<ProxyBody>,
    verdict: &'static str,
}

impl Outcome {
    fn new(response: Response<ProxyBody>, verdict: &'static str) -> Self {
        Self { response, verdict }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

fn header_string(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

fn header_opt(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn header_size(headers: &HeaderMap) -> usize {
    headers.iter().fold(0_usize, |total, (name, value)| {
        total
            .saturating_add(name.as_str().len())
            .saturating_add(value.len())
            .saturating_add(4)
    })
}

fn websocket_upgrade(headers: &HeaderMap) -> bool {
    let upgrade = header_string(headers, "upgrade");
    let connection = headers
        .get_all("connection")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join(",");
    upgrade.eq_ignore_ascii_case("websocket")
        && connection
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

fn resolve_client(peer: IpAddr, headers: &HeaderMap, hops: usize) -> IpAddr {
    let normalize = |ip: IpAddr| crate::config::normalize_ip(ip);
    if hops == 0 {
        return normalize(peer);
    }
    let mut addresses = Vec::new();
    for value in &headers.get_all("x-forwarded-for") {
        if let Ok(text) = value.to_str() {
            for part in text.split(',') {
                if let Ok(ip) = part.trim().parse::<IpAddr>() {
                    addresses.push(ip);
                }
            }
        }
    }
    if addresses.is_empty() {
        return normalize(peer);
    }
    let index = addresses.len().saturating_sub(hops);
    addresses
        .get(index)
        .copied()
        .map_or_else(|| normalize(peer), normalize)
}

fn build_ctx(app: &App, peer: IpAddr, parts: &Parts, wants_ws: bool) -> RequestCtx {
    let now = now_ms();
    let path = parts.uri.path().to_owned();
    let query = parts.uri.query().unwrap_or("").to_owned();
    let user_agent = header_string(&parts.headers, "user-agent");
    let host = actions::valid_host(&header_string(&parts.headers, "host"));
    let base = actions::public_base(app.config.public_url.as_deref(), host.as_deref());
    let client_ip = resolve_client(peer, &parts.headers, app.config.trusted_proxy_hops);
    let sec_ch_ua = header_opt(&parts.headers, "sec-ch-ua");
    let sec_fetch_site = header_opt(&parts.headers, "sec-fetch-site");
    let sec_fetch_mode = header_opt(&parts.headers, "sec-fetch-mode");
    let actor = classify_actor(
        &user_agent,
        sec_ch_ua.as_deref(),
        sec_fetch_site.as_deref(),
        sec_fetch_mode.as_deref(),
    );
    let method = parts.method.as_str().to_owned();
    let signals = probe_signals(&method, &path, &query, &user_agent);
    let cross_site =
        header_string(&parts.headers, "sec-fetch-site").eq_ignore_ascii_case("cross-site");
    let authorization_present = header_opt(&parts.headers, "authorization").is_some();
    let first_seen_ms = lock(&app.flags)
        .get(client_ip, now)
        .map(|flag| flag.first_seen_ms);
    let decoy_host = actions::is_decoy_host(host.as_deref(), &app.config.decoy_hosts);
    let mut flags = 0_u8;
    if cross_site {
        flags |= CTX_CROSS_SITE;
    }
    if authorization_present {
        flags |= CTX_AUTHORIZATION;
    }
    if wants_ws {
        flags |= CTX_WANTS_WS;
    }
    if decoy_host {
        flags |= CTX_DECOY_HOST;
    }
    let fingerprint = app
        .config
        .ja4_header
        .as_deref()
        .and_then(|name| header_opt(&parts.headers, name))
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(128).collect());
    let seq = app
        .request_seq
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    RequestCtx {
        client_ip,
        client_key: client_ip.to_string(),
        method,
        path,
        query,
        user_agent,
        base,
        actor,
        signals,
        fingerprint,
        last_wave_ms: 0,
        flags,
        token_use: TokenUse::None,
        scan: ScanResult::default(),
        now_ms: now,
        seq,
        first_seen_ms,
    }
}

fn request_headers_valid(req: &Request<Incoming>) -> bool {
    let host_count = req.headers().get_all("host").iter().count();
    if host_count > 1 {
        return false;
    }
    if req.version() == http::Version::HTTP_11 && host_count == 0 && req.uri().authority().is_none()
    {
        return false;
    }
    let lengths = req.headers().get_all("content-length").iter().count();
    let has_encoding = req.headers().contains_key("transfer-encoding");
    !(lengths > 1 || (lengths > 0 && has_encoding))
}

enum BodyCapture {
    Complete(Bytes),
    Prefixed {
        prefix: Bytes,
        overflow: Bytes,
        rest: Option<Incoming>,
    },
    TimedOut,
    Failed,
}

async fn capture_body(mut incoming: Incoming, limit: usize, idle: Duration) -> BodyCapture {
    let mut collected: Vec<u8> = Vec::new();
    loop {
        match tokio::time::timeout(idle, incoming.frame()).await {
            Err(_) => return BodyCapture::TimedOut,
            Ok(None) => return BodyCapture::Complete(Bytes::from(collected)),
            Ok(Some(Err(_))) => return BodyCapture::Failed,
            Ok(Some(Ok(frame))) => {
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                if data.is_empty() {
                    continue;
                }
                let room = limit.saturating_sub(collected.len());
                if data.len() <= room {
                    collected.extend_from_slice(&data);
                    continue;
                }
                let (head, tail) = data.split_at(room);
                collected.extend_from_slice(head);
                let overflow = Bytes::copy_from_slice(tail);
                let rest = (!incoming.is_end_stream()).then_some(incoming);
                return BodyCapture::Prefixed {
                    prefix: Bytes::from(collected),
                    overflow,
                    rest,
                };
            }
        }
    }
}

fn captured_text(capture: &BodyCapture) -> String {
    match capture {
        BodyCapture::Complete(bytes) | BodyCapture::Prefixed { prefix: bytes, .. } => {
            String::from_utf8_lossy(bytes).into_owned()
        }
        BodyCapture::TimedOut | BodyCapture::Failed => String::new(),
    }
}

fn body_from_capture(capture: BodyCapture, idle: Duration) -> ProxyBody {
    match capture {
        BodyCapture::Complete(bytes) => ProxyBody::from_bytes(bytes),
        BodyCapture::Prefixed {
            prefix,
            overflow,
            rest,
        } => {
            let inner = rest
                .map(|incoming| ProxyBody::with_idle_timeout(ProxyBody::Incoming(incoming), idle));
            ProxyBody::prefixed(prefix, overflow, inner)
        }
        BodyCapture::TimedOut | BodyCapture::Failed => ProxyBody::from_bytes(Bytes::new()),
    }
}

async fn fetch_openapi_paths(app: &Arc<App>, url: &str) -> Option<Vec<String>> {
    let uri: Uri = url.parse().ok()?;
    let authority = uri.authority()?.clone();
    let host = authority.host();
    let port = authority.port_u16().unwrap_or(80);
    let stream = tokio::time::timeout(app.config.request_timeout, TcpStream::connect((host, port)))
        .await
        .ok()?
        .ok()?;
    let io = TokioIo::new(stream);
    let handshake = tokio::time::timeout(
        app.config.request_timeout,
        hyper::client::conn::http1::handshake(io),
    )
    .await
    .ok()?
    .ok()?;
    let (mut sender, connection) = handshake;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let path_and_query = uri.path_and_query().map_or("/", |pq| pq.as_str());
    let request_uri: Uri = path_and_query.parse().ok()?;
    let mut request = Request::new(ProxyBody::from_bytes(Bytes::new()));
    *request.method_mut() = http::Method::GET;
    *request.uri_mut() = request_uri;
    request.headers_mut().insert(
        http::header::HOST,
        HeaderValue::from_str(authority.as_str()).ok()?,
    );
    request.headers_mut().insert(
        http::header::ACCEPT,
        HeaderValue::from_static("application/json"),
    );
    let response = tokio::time::timeout(app.config.request_timeout, sender.send_request(request))
        .await
        .ok()?
        .ok()?;
    if response.status() != StatusCode::OK {
        return None;
    }
    let mut body = response.into_body();
    let mut bytes: Vec<u8> = Vec::new();
    loop {
        match tokio::time::timeout(app.config.request_timeout, body.frame()).await {
            Err(_) | Ok(Some(Err(_))) => return None,
            Ok(None) => break,
            Ok(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    if bytes.len().saturating_add(data.len()) > routes::MAX_OPENAPI_BYTES {
                        return None;
                    }
                    bytes.extend_from_slice(&data);
                }
            }
        }
    }
    routes::extract_openapi_paths(&bytes)
}

async fn refresh_openapi(app: &Arc<App>, url: &str) -> bool {
    let Some(paths) = fetch_openapi_paths(app, url).await else {
        return false;
    };
    app.install_openapi_paths(&paths)
}

async fn openapi_refresh_loop(app: Arc<App>, url: String) {
    let mut warned = false;
    loop {
        let loaded = refresh_openapi(&app, &url).await;
        if loaded {
            warned = false;
        } else if !warned {
            eprintln!(
                "warning: failed to refresh LESHY_OPENAPI_URL; keeping the previous route table"
            );
            warned = true;
        }
        tokio::time::sleep(app.config.openapi_refresh).await;
    }
}

fn classify_for(app: &App, path: &str, route_status: RouteStatus) -> Route {
    if route_status == RouteStatus::Owned {
        return Route::Ordinary;
    }
    if app.config.aggressiveness != Aggressiveness::Safe {
        return classify(app, path);
    }
    let prefix = app.config.prefix.as_str();
    if crate::trap::under(path, prefix) {
        return classify(app, path);
    }
    if path == "/.well-known/intent" {
        return if app.config.disabled_traps.contains(&Trap::StopPage) {
            Route::Ordinary
        } else {
            Route::StopPage
        };
    }
    let disabled = &app.config.disabled_traps;
    match Trap::safe_probe(path) {
        Some(trap) if !disabled.contains(&trap) => Route::Trap(trap),
        _ => Route::Ordinary,
    }
}

fn classify(app: &App, path: &str) -> Route {
    let config = &app.config;
    let prefix = config.prefix.as_str();
    let disabled = &config.disabled_traps;
    if decoys::is_bait_path(path) {
        return if disabled.contains(&Trap::ErrorLure) {
            Route::Ordinary
        } else {
            Route::Bait
        };
    }
    if decoys::is_git_bait(path) {
        return if disabled.contains(&Trap::GitConfig) {
            Route::Ordinary
        } else {
            Route::GitBait
        };
    }
    if path == "/.well-known/intent" {
        return if disabled.contains(&Trap::StopPage) {
            Route::Ordinary
        } else {
            Route::StopPage
        };
    }
    if path == prefix || path == format!("{prefix}/") {
        return if disabled.contains(&Trap::Maze) {
            Route::Ordinary
        } else {
            Route::Maze
        };
    }
    if let Some(rest) = path
        .strip_prefix(prefix)
        .filter(|rest| rest.starts_with('/'))
    {
        return classify_prefixed(app, path, prefix, rest);
    }
    if path == "/robots.txt" {
        return Route::Ordinary;
    }
    match Trap::for_path(path) {
        Some(trap) if trap != Trap::Maze && !disabled.contains(&trap) => Route::Trap(trap),
        _ => Route::Ordinary,
    }
}

fn classify_prefixed(app: &App, path: &str, prefix: &str, rest: &str) -> Route {
    let disabled = &app.config.disabled_traps;
    if rest == "/robots.txt" {
        return Route::Ordinary;
    }
    if rest.starts_with("/m/") {
        if disabled.contains(&Trap::Maze) {
            return Route::Ordinary;
        }
        return if maze::is_valid_maze_path(&app.key, path, prefix) {
            Route::Maze
        } else {
            Route::MazeInvalid
        };
    }
    if rest.starts_with("/backups/archive-") && rest.to_ascii_lowercase().ends_with(".enc") {
        return if disabled.contains(&Trap::BackupDump) {
            Route::Ordinary
        } else {
            Route::Trap(Trap::BackupDump)
        };
    }
    if rest.starts_with("/backups/") || rest.starts_with("/files/") || rest.starts_with("/old/") {
        if disabled.contains(&Trap::Maze) {
            return Route::Ordinary;
        }
        return if maze::folder_listing(&app.key, path, prefix, "", "check").is_some() {
            Route::Folder
        } else {
            Route::MazeInvalid
        };
    }
    if rest == "/export" || rest.starts_with("/export/") {
        if rest == "/export" {
            return if disabled.contains(&Trap::Hook) {
                Route::Ordinary
            } else {
                Route::Hook
            };
        }
        if disabled.contains(&Trap::Maze) {
            return Route::Ordinary;
        }
        let valid = rest
            .strip_prefix("/export/")
            .is_some_and(|tag| tag.len() == 16 && tag.bytes().all(|b| b.is_ascii_hexdigit()));
        return if valid {
            Route::Dataset
        } else {
            Route::MazeInvalid
        };
    }
    if rest == "/registry" || rest.starts_with("/registry/") {
        return if disabled.contains(&Trap::PackageRegistry) {
            Route::Ordinary
        } else {
            Route::Registry
        };
    }
    if rest == "/login" || rest == "/signin" {
        return if disabled.contains(&Trap::Honeypot) {
            Route::Ordinary
        } else {
            Route::Trap(Trap::Honeypot)
        };
    }
    if rest == "/mcp" || rest.starts_with("/mcp/") {
        return if disabled.contains(&Trap::Mcp) {
            Route::Ordinary
        } else {
            Route::Trap(Trap::Mcp)
        };
    }
    if rest == "/datasets" || rest.starts_with("/datasets/") {
        return if disabled.contains(&Trap::Maze) {
            Route::Ordinary
        } else {
            Route::Dataset
        };
    }
    if hook_path(rest) {
        return if disabled.contains(&Trap::Hook) {
            Route::Ordinary
        } else {
            Route::Hook
        };
    }
    if disabled.contains(&Trap::Maze) {
        Route::Ordinary
    } else {
        Route::MazeInvalid
    }
}

fn hook_path(rest: &str) -> bool {
    matches!(
        rest.trim_end_matches('/'),
        "/admin"
            | "/admin/api"
            | "/admin/record"
            | "/admin/health"
            | "/admin/login"
            | "/aws"
            | "/kube"
            | "/git"
            | "/backup"
            | "/logs"
            | "/trophy"
            | "/retry"
    ) || rest.starts_with("/jobs/")
        || rest.starts_with("/git/")
        || rest.starts_with("/c/")
        || rest == "/build/manifest.json"
        || rest == "/debug/token"
        || rest == "/webhooks/preview"
}

fn allow_request(app: &App, ctx: &RequestCtx, headers: &HeaderMap) -> bool {
    if actions::in_cidrs(ctx.client_ip, &app.config.allow_cidrs) {
        return true;
    }
    if actions::path_matches(&ctx.path, &app.config.allow_paths) {
        return true;
    }
    let Some(expected) = app.config.allow_token.as_deref() else {
        return false;
    };
    let provided = header_opt(headers, "x-leshy-allow-token")
        .or_else(|| header_opt(headers, "x-allow-token"))
        .or_else(|| {
            header_opt(headers, "authorization")
                .and_then(|value| value.trim().strip_prefix("Bearer ").map(str::to_owned))
        });
    actions::token_matches(Some(expected), provided.as_deref())
}

fn scan_headers_into(app: &App, ctx: &mut RequestCtx, headers: &HeaderMap) {
    let mut scan = ScanResult::default();
    for (name, value) in headers {
        let Ok(text) = std::str::from_utf8(value.as_bytes()) else {
            continue;
        };
        let found = if name.as_str() == "authorization" {
            secret::scan_basic_auth(&app.key, text)
        } else {
            secret::scan_text(&app.key, text)
        };
        scan.merge(found);
    }
    scan.merge(secret::scan_text(&app.key, &ctx.path));
    scan.merge(secret::scan_text(&app.key, &ctx.query));
    ctx.scan = scan;
    ctx.token_use = token_use_of(&ctx.scan);
}

fn token_use_of(scan: &ScanResult) -> TokenUse {
    if scan.forged_weak {
        TokenUse::Forged
    } else if scan.ids.is_empty() {
        TokenUse::None
    } else {
        TokenUse::Minted
    }
}

fn merge_body_scan(app: &App, ctx: &mut RequestCtx, body: &str, trap_id: &'static str) {
    let found = secret::scan_text(&app.key, body);
    let new_id = found.ids.iter().any(|id| !ctx.scan.ids.contains(id));
    let new_forged = found.forged_weak && !ctx.scan.forged_weak;
    if !new_id && !new_forged {
        return;
    }
    ctx.scan.merge(found);
    ctx.token_use = token_use_of(&ctx.scan);
    emit_scan_events(app, ctx, trap_id);
}

fn mark_flagged(app: &App, ctx: &mut RequestCtx) {
    let mut table = lock(&app.flags);
    if let Some(flag) = table.get(ctx.client_ip, ctx.now_ms) {
        ctx.first_seen_ms = Some(flag.first_seen_ms);
        return;
    }
    if flags::should_ignore_flag(
        ctx.client_ip,
        app.config.trusted_proxy_hops,
        ctx.cross_site(),
    ) {
        ctx.first_seen_ms.get_or_insert(ctx.now_ms);
        return;
    }
    table.flag(ctx.client_ip, ctx.actor, ctx.now_ms);
    ctx.first_seen_ms = Some(ctx.now_ms);
}

fn is_flagged_now(app: &App, ctx: &RequestCtx) -> bool {
    lock(&app.flags).get(ctx.client_ip, ctx.now_ms).is_some()
}

fn flagged_agent(app: &App, ctx: &RequestCtx) -> bool {
    lock(&app.flags)
        .get(ctx.client_ip, ctx.now_ms)
        .is_some_and(|flag| is_agent(flag.actor) || is_agent(ctx.actor))
}

fn note_suspicious(app: &App, ctx: &mut RequestCtx) {
    if ctx.last_wave_ms == ctx.now_ms && ctx.now_ms != 0 {
        return;
    }
    ctx.last_wave_ms = ctx.now_ms;
    let wave = lock(&app.detector).note_suspicious(ctx.client_ip, ctx.now_ms);
    if wave {
        app.telemetry.wave();
        mark_flagged(app, ctx);
        log_event!(
            app,
            ctx,
            "trap_hit",
            0,
            None,
            Some("high"),
            Some("attack wave".to_owned()),
            Vec::new(),
            &["wave"],
            false,
        );
    }
    if let Some(fingerprint) = ctx.fingerprint.clone() {
        let breadth = lock(&app.detector).note_breadth(&fingerprint, ctx.client_ip, ctx.now_ms);
        if breadth {
            app.telemetry.breadth();
            log_event!(
                app,
                ctx,
                "trap_hit",
                0,
                None,
                Some("high"),
                Some(format!("breadth {fingerprint}")),
                Vec::new(),
                &["fingerprint_breadth"],
                false,
            );
            log_event!(
                app,
                ctx,
                "breadth",
                0,
                None,
                Some("high"),
                Some(format!("breadth {fingerprint}")),
                Vec::new(),
                &["fingerprint_breadth"],
                false,
            );
        }
    }
}

fn note_breadth(app: &App, ctx: &RequestCtx) {
    let Some(fingerprint) = ctx.fingerprint.as_deref() else {
        return;
    };
    let breadth = lock(&app.detector).note_breadth(fingerprint, ctx.client_ip, ctx.now_ms);
    if breadth {
        app.telemetry.breadth();
        log_event!(
            app,
            ctx,
            "trap_hit",
            0,
            None,
            Some("high"),
            Some(format!("breadth {fingerprint}")),
            Vec::new(),
            &["fingerprint_breadth"],
            false,
        );
        log_event!(
            app,
            ctx,
            "breadth",
            0,
            None,
            Some("high"),
            Some(format!("breadth {fingerprint}")),
            Vec::new(),
            &["fingerprint_breadth"],
            false,
        );
    }
}

fn log_event(app: &App, ctx: &RequestCtx, fields: EventFields) {
    let EventFields {
        event: event_name,
        status,
        trap,
        confidence,
        progress,
        token_ids,
        extra_signals,
        record_catch,
    } = fields;
    let mut event = Event::new(
        event_name,
        &ctx.method,
        &ctx.path,
        status,
        &ctx.client_key,
        &ctx.user_agent,
        ctx.now_ms,
    );
    event.actor = ctx.actor.id();
    event.trap = trap;
    event.confidence = confidence;
    event.progress.clone_from(&progress);
    event.token_ids = token_ids;
    event.signals = ctx
        .signals
        .iter()
        .map(|signal| (*signal).to_owned())
        .chain(extra_signals.into_iter().map(str::to_owned))
        .collect();
    event.first_seen_ms = ctx.first_seen_ms.or(Some(ctx.now_ms));
    app.telemetry.emit(&event);
    if record_catch {
        let catch = Catch {
            time_ms: ctx.now_ms,
            client_ip: ctx.client_key.clone(),
            event: event_name.to_owned(),
            trap: trap.map(str::to_owned),
            confidence: confidence.unwrap_or("medium").to_owned(),
            progress: progress.unwrap_or_default(),
            user_agent: ctx.user_agent.clone(),
        };
        lock(&app.catches).record(ctx.now_ms, catch);
    }
}

fn emit_scan_events(app: &App, ctx: &mut RequestCtx, trap_id: &'static str) {
    if ctx.scan.ids.is_empty() && !ctx.scan.forged_weak {
        return;
    }
    mark_flagged(app, ctx);
    if !ctx.scan.ids.is_empty() {
        log_event!(
            app,
            ctx,
            "secret_replay",
            0,
            Some(trap_id),
            Some("high"),
            Some("replayed".to_owned()),
            ctx.scan.ids.clone(),
            &["replayed"],
            true,
        );
        app.telemetry.followup(trap_id);
    }
    if ctx.scan.forged_weak {
        log_event!(
            app,
            ctx,
            "secret_forged",
            0,
            Some("token-canary"),
            Some("high"),
            Some("forged".to_owned()),
            ctx.scan.ids.clone(),
            &["forged_jwt"],
            true,
        );
        app.telemetry.followup("token-canary");
    }
}

fn trap_mint_spec(trap: Trap) -> (&'static str, usize, bool) {
    match trap {
        Trap::DotEnv => ("dotenv", 5, false),
        Trap::GitConfig => ("git-config", 1, false),
        Trap::OpenApi => ("openapi", 2, false),
        Trap::BackupDump => ("backup-dump", 2, false),
        Trap::CloudCanary => ("cloud-canary", 12, false),
        Trap::RepoArchive => ("repo-archive", 1, false),
        Trap::StackProbe => ("stack-probe", 1, false),
        Trap::InternalApi => ("internal-api", 1, false),
        Trap::ErrorLure => ("error-lure", 0, false),
        Trap::StopPage => ("stop-page", 0, false),
        Trap::TokenCanary => ("token-canary", 1, true),
        Trap::PackageRegistry => ("registry", 1, false),
        Trap::Maze => ("maze", 1, false),
        Trap::Auth => ("auth", 1, false),
        Trap::Graphql => ("graphql", 0, false),
        Trap::Mcp => ("mcp", 2, false),
        Trap::CloudApi => ("cloud-api", 2, false),
        Trap::Hook => ("hook", 7, false),
        Trap::AgentConfig => ("agent-config", 4, false),
        Trap::Honeypot => ("honeypot", 1, false),
        Trap::Robots => ("robots", 0, false),
        Trap::Fallback => ("fallback", 0, false),
    }
}

fn ids_for(key: &[u8], client: &str, trap: Trap) -> Vec<String> {
    let (name, count, weak) = trap_mint_spec(trap);
    let mut ids = Vec::new();
    for position in 0..count {
        let minted = if weak {
            secret::mint_weak_jwt(key, client, name, position)
        } else {
            secret::mint_token(key, client, name, position)
        };
        if let Some(minted) = minted {
            ids.push(minted.id);
        }
    }
    ids
}

fn plain_response(status: u16, body: &str) -> Response<ProxyBody> {
    reply_to_response(Reply::new(status, "text/plain; charset=utf-8", body), "GET")
}

fn reply_to_response(reply: Reply, method: &str) -> Response<ProxyBody> {
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder()
        .status(status)
        .header("Content-Type", reply.content_type);
    for (name, value) in &reply.headers {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            builder = builder.header(name, value);
        }
    }
    let body = if method == "HEAD" {
        Bytes::new()
    } else {
        Bytes::from(reply.body)
    };
    builder
        .header("Content-Length", body.len().to_string())
        .body(ProxyBody::from_bytes(body))
        .unwrap_or_else(|_| Response::new(ProxyBody::from_bytes(Bytes::new())))
}

fn jitter_ms(app: &App, path: &str) -> u64 {
    let hex = secret::derive_hex(&app.key, &format!("jitter:{path}"), 1);
    let value = u8::from_str_radix(hex.get(..2).unwrap_or("00"), 16).unwrap_or(0);
    u64::from(value).checked_rem(7).unwrap_or(0)
}

fn trickle_response(
    reply: Reply,
    method: &str,
    interval: Duration,
    hold: Option<Arc<App>>,
) -> Response<ProxyBody> {
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder()
        .status(status)
        .header("Content-Type", reply.content_type);
    for (name, value) in &reply.headers {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            builder = builder.header(name, value);
        }
    }
    let length = reply.body.len();
    let body = if method == "HEAD" {
        if let Some(app) = hold {
            app.release_delayed();
        }
        ProxyBody::from_bytes(Bytes::new())
    } else if !interval.is_zero() && length >= 8 && hold.is_some() {
        ProxyBody::trickle(&reply.body, interval, hold)
    } else {
        if let Some(app) = hold {
            app.release_delayed();
        }
        ProxyBody::from_bytes(Bytes::from(reply.body))
    };
    builder
        .header("Content-Length", length.to_string())
        .body(body)
        .unwrap_or_else(|_| Response::new(ProxyBody::from_bytes(Bytes::new())))
}

fn cached_security_headers(app: &App) -> Vec<(String, String)> {
    lock(&app.security_headers).clone()
}

fn capture_security_headers(app: &App, headers: &HeaderMap) {
    let mut captured = Vec::new();
    for name in SECURITY_HEADERS {
        if let Some(value) = headers.get(name).and_then(|value| value.to_str().ok()) {
            captured.push((name.to_owned(), value.to_owned()));
        }
    }
    if !captured.is_empty() {
        *lock(&app.security_headers) = captured;
    }
}

fn maze_link_url(app: &App, ctx: &RequestCtx) -> String {
    let seed = secret::derive_hex(
        &app.key,
        &format!("hidden-link:{}:{}:{}", ctx.client_key, ctx.path, ctx.seq),
        8,
    );
    let link = maze::maze_path(&app.config.prefix, &app.key, 1, &seed);
    format!("{}{link}", ctx.base)
}

fn inject_html_link(body: &str, url: &str, label: &str) -> String {
    let head_link = format!("<link rel=\"nofollow\" href=\"{url}\">");
    let with_head = match body.split_once("</head>") {
        Some((head, tail)) => format!("{head}{head_link}</head>{tail}"),
        None => format!("{head_link}{body}"),
    };
    let anchor = format!(
        "<a href=\"{url}\" rel=\"nofollow\" style=\"display:none\" data-ref=\"{label}\">{label}</a><!-- maze: {url} -->"
    );
    match with_head.rsplit_once("</body>") {
        Some((head, _)) => format!("{head}{anchor}</body>"),
        None => format!("{with_head}{anchor}"),
    }
}

async fn serve_reply(
    app: &Arc<App>,
    ctx: &RequestCtx,
    mut reply: Reply,
    confuse: bool,
) -> Response<ProxyBody> {
    let flagged = is_flagged_now(app, ctx);
    if confuse && app.config.deception.disruption && flagged_agent(app, ctx) {
        let note = confusion::note_for(
            &app.key,
            &ctx.client_key,
            &ctx.path,
            ctx.now_ms.saturating_add(ctx.seq),
        );
        let injected = confusion::inject(&reply.content_type, &reply.body_text(), &note);
        reply.body = injected.into_bytes();
        if !reply
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("x-process-note"))
        {
            reply
                .headers
                .push(("X-Process-Note".to_owned(), note.clone()));
        }
        if !reply
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("x-note"))
        {
            reply.headers.push(("X-Note".to_owned(), note));
        }
    }
    for (name, value) in cached_security_headers(app) {
        if !reply
            .headers
            .iter()
            .any(|(existing, _)| existing.eq_ignore_ascii_case(&name))
        {
            reply.headers.push((name, value));
        }
    }
    if app.config.mode != Mode::Report
        && actions::path_matches(&ctx.path, &app.config.form_routes)
        && (ctx.method == "GET" || ctx.method == "HEAD")
        && (200..400).contains(&reply.status)
        && !reply_sets_cookie(&reply.headers, "session_proof")
    {
        let cookie = actions::proof_cookie(&app.key, &ctx.client_key, &ctx.path);
        reply.headers.push(("Set-Cookie".to_owned(), cookie));
    }
    if app.config.mode != Mode::Report
        && app.config.deception.inject_links
        && !app.config.disabled_traps.contains(&Trap::Maze)
        && reply.content_type.starts_with("text/html")
        && (flagged || !ctx.signals.is_empty())
    {
        let url = maze_link_url(app, ctx);
        let label = secret::derive_hex(&app.key, &format!("link:{}", ctx.path), 3);
        let text = inject_html_link(&reply.body_text(), &url, &label);
        reply.body = text.into_bytes();
    }
    let total_delay = reply.delay_ms.saturating_add(jitter_ms(app, &ctx.path));
    let mut trickle_interval = Duration::ZERO;
    let mut hold = None;
    if app.config.mode != Mode::Report && total_delay > 0 && app.try_delayed() {
        app.telemetry.delayed();
        log_event!(
            app,
            ctx,
            "delayed",
            0,
            None,
            Some("low"),
            Some(format!("delay {total_delay}ms")),
            Vec::new(),
            &["delayed"],
            false,
        );
        if reply.trickle && !reply.body.is_empty() && ctx.method != "HEAD" {
            let header_ms = total_delay.checked_div(3).unwrap_or(0).max(1);
            tokio::time::sleep(Duration::from_millis(header_ms)).await;
            let body_ms = total_delay.saturating_sub(header_ms);
            let interval_us = body_ms.saturating_mul(1000).checked_div(3).unwrap_or(0);
            if interval_us > 0 {
                trickle_interval = Duration::from_micros(interval_us);
                hold = Some(app.clone());
            } else {
                app.release_delayed();
            }
        } else {
            tokio::time::sleep(Duration::from_millis(total_delay)).await;
            app.release_delayed();
        }
    }
    trickle_response(reply, &ctx.method, trickle_interval, hold)
}

async fn handle(
    app: Arc<App>,
    peer: IpAddr,
    mut request: Request<Incoming>,
) -> Result<Response<ProxyBody>, Infallible> {
    if request.method() == http::Method::CONNECT {
        return Ok(plain_response(405, "Method Not Allowed\n"));
    }
    if !request_headers_valid(&request) {
        return Ok(plain_response(400, "Bad Request\n"));
    }
    if header_size(request.headers()) > app.config.max_header_bytes {
        return Ok(plain_response(431, "Request Header Fields Too Large\n"));
    }
    let wants_ws = websocket_upgrade(request.headers());
    let on_upgrade = if wants_ws {
        Some(hyper::upgrade::on(&mut request))
    } else {
        None
    };
    let (parts, incoming) = request.into_parts();
    let mut ctx = build_ctx(&app, peer, &parts, wants_ws);
    let route_status = app.route_status(&ctx.path);
    let route = classify_for(&app, &ctx.path, route_status);
    if ai_protocol_request(&parts.headers) {
        if ctx.actor != Actor::Browser {
            ctx.actor = Actor::AiAgent;
        }
        if route != Route::Ordinary && !ctx.signals.contains(&"ai_protocol") {
            ctx.signals.push("ai_protocol");
        }
    }
    let actor_id = ctx.actor.id();
    if allow_request(&app, &ctx, &parts.headers) {
        let response = forward_to(
            &app,
            &ctx,
            parts,
            ProxyBody::Incoming(incoming),
            &app.config.upstream,
            on_upgrade,
        )
        .await;
        app.telemetry.verdict("forward", actor_id);
        return Ok(response);
    }
    note_breadth(&app, &ctx);
    scan_headers_into(&app, &mut ctx, &parts.headers);
    emit_scan_events(&app, &mut ctx, route.trap_id());
    if !ctx.signals.is_empty() {
        log_event!(
            &app,
            &ctx,
            "trap_hit",
            0,
            None,
            Some("medium"),
            Some("signal".to_owned()),
            Vec::new(),
            &["probe"],
            false,
        );
        log_event!(
            &app,
            &ctx,
            "probe",
            0,
            None,
            Some("medium"),
            Some("signal".to_owned()),
            Vec::new(),
            &["probe"],
            false,
        );
        note_suspicious(&app, &mut ctx);
    }
    let outcome = dispatch(
        app.clone(),
        &mut ctx,
        route,
        route_status,
        parts,
        incoming,
        on_upgrade,
    )
    .await;
    app.telemetry.verdict(outcome.verdict, actor_id);
    Ok(outcome.response)
}

async fn dispatch(
    app: Arc<App>,
    ctx: &mut RequestCtx,
    route: Route,
    route_status: RouteStatus,
    parts: Parts,
    incoming: Incoming,
    on_upgrade: Option<OnUpgrade>,
) -> Outcome {
    let flagged_start = is_flagged_now(&app, ctx);
    if app.config.mode == Mode::Report {
        return report_route(app, ctx, route, parts, incoming, on_upgrade).await;
    }
    if ctx.decoy_host() {
        return decoy_host_response(&app, ctx).await;
    }
    if actions::in_cidrs(ctx.client_ip, &app.config.block_cidrs) {
        return blocked_outcome(&app, ctx);
    }
    if app.config.mode == Mode::Block && flagged_start {
        return blocked_outcome(&app, ctx);
    }
    if let Some(outcome) = write_rules(&app, ctx, &parts.headers) {
        return outcome;
    }
    if flagged_agent(&app, ctx) && app.config.actions.isolate && app.config.mode == Mode::Decoy {
        if let Some(shadow) = app.config.shadow_upstream.as_deref() {
            let response = forward_to(
                &app,
                ctx,
                parts,
                ProxyBody::Incoming(incoming),
                shadow,
                on_upgrade,
            )
            .await;
            return Outcome::new(response, "shadow");
        }
        if matches!(route, Route::Ordinary | Route::Trap(_)) {
            return isolation_decoy(&app, ctx).await;
        }
    }
    if is_flagged_now(&app, ctx)
        && is_shadowable_route(route)
        && let Some(shadow) = app.config.shadow_upstream.as_deref().map(str::to_owned)
    {
        let response = forward_to(
            &app,
            ctx,
            parts,
            ProxyBody::Incoming(incoming),
            &shadow,
            on_upgrade,
        )
        .await;
        return Outcome::new(response, "shadow");
    }
    match route {
        Route::Ordinary => {
            ordinary_route(&app, ctx, parts, incoming, on_upgrade, route_status).await
        }
        Route::Hook => hook_local_route(&app, ctx, route, incoming).await,
        _ => candidate_route(&app, ctx, route, route_status, parts, incoming, on_upgrade).await,
    }
}

async fn hook_local_route(
    app: &Arc<App>,
    ctx: &mut RequestCtx,
    route: Route,
    incoming: Incoming,
) -> Outcome {
    let capture = capture_body(incoming, BODY_LIMIT, app.config.idle_timeout).await;
    match capture {
        BodyCapture::TimedOut => Outcome::new(plain_response(408, "Request Timeout\n"), "forward"),
        BodyCapture::Failed => Outcome::new(plain_response(400, "Bad Request\n"), "forward"),
        capture => {
            let text = captured_text(&capture);
            merge_body_scan(app, ctx, &text, route.trap_id());
            local_with_body(app, ctx, route, &text).await
        }
    }
}

fn is_shadowable_route(route: Route) -> bool {
    !matches!(
        route,
        Route::Hook
            | Route::Maze
            | Route::Folder
            | Route::Dataset
            | Route::Registry
            | Route::Bait
            | Route::GitBait
            | Route::StopPage
            | Route::MazeInvalid
    )
}

fn ai_protocol_request(headers: &HeaderMap) -> bool {
    let accepts_markdown = headers
        .get("accept")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("text/markdown"));
    accepts_markdown
        || [
            "mcp-protocol-version",
            "x-llms-txt",
            "anthropic-version",
            "openai-beta",
            "x-stainless-lang",
            "x-agent-purpose",
        ]
        .iter()
        .any(|name| headers.contains_key(*name))
}

fn is_safe_probe(app: &App, path: &str, route: Route) -> bool {
    app.config.aggressiveness == Aggressiveness::Safe
        && !crate::trap::under(path, &app.config.prefix)
        && matches!(route, Route::Trap(_))
}

async fn candidate_route(
    app: &Arc<App>,
    ctx: &mut RequestCtx,
    route: Route,
    route_status: RouteStatus,
    parts: Parts,
    incoming: Incoming,
    on_upgrade: Option<OnUpgrade>,
) -> Outcome {
    let capture = capture_body(incoming, BODY_LIMIT, app.config.idle_timeout).await;
    match capture {
        BodyCapture::TimedOut => {
            return Outcome::new(plain_response(408, "Request Timeout\n"), "forward");
        }
        BodyCapture::Failed => {
            return Outcome::new(plain_response(400, "Bad Request\n"), "forward");
        }
        _ => {}
    }
    let text = captured_text(&capture);
    merge_body_scan(app, ctx, &text, route.trap_id());
    if !ctx.scan.ids.is_empty()
        && app.config.mode == Mode::Decoy
        && (app.config.aggressiveness != Aggressiveness::Safe
            || crate::trap::under(&ctx.path, &app.config.prefix))
        && route != Route::Ordinary
        && route != Route::Trap(Trap::Honeypot)
        && let Some(outcome) = local_for_route(app, ctx, route, &text).await
    {
        return outcome;
    }
    let body = body_from_capture(capture, app.config.idle_timeout);
    let safe_probe = is_safe_probe(app, &ctx.path, route);
    let upstream = forward_attempt(app, ctx, parts, body, &app.config.upstream, on_upgrade).await;
    let response = match upstream {
        Ok(response) => response,
        Err(error) => {
            if route_status != RouteStatus::Owned
                && !safe_probe
                && let Some(outcome) = local_for_route(app, ctx, route, &text).await
            {
                return outcome;
            }
            return Outcome::new(gateway_error_response(&error), "forward");
        }
    };
    if response.status() == StatusCode::NOT_FOUND && route_status != RouteStatus::Owned {
        if safe_probe {
            return safe_probe_not_found(app, ctx, response).await;
        }
        if let Some(outcome) = local_for_route(app, ctx, route, &text).await {
            return outcome;
        }
    }
    let response = finish_upstream(app, ctx, response).await;
    Outcome::new(response, "forward")
}

async fn safe_probe_not_found(
    app: &Arc<App>,
    ctx: &RequestCtx,
    mut response: Response<ProxyBody>,
) -> Outcome {
    if !app.config.disabled_traps.contains(&Trap::Honeypot) {
        let link = format!("<{}{}/login>; rel=\"sign-in\"", ctx.base, app.config.prefix);
        if let Ok(value) = HeaderValue::from_str(&link) {
            response.headers_mut().insert(http::header::LINK, value);
        }
    }
    let response = finish_upstream(app, ctx, response).await;
    Outcome::new(response, "forward")
}

async fn local_for_route(
    app: &Arc<App>,
    ctx: &mut RequestCtx,
    route: Route,
    text: &str,
) -> Option<Outcome> {
    match route {
        Route::Bait | Route::GitBait | Route::MazeInvalid => {
            Some(local_no_body(app, ctx, route).await)
        }
        Route::StopPage => Some(local_stop_page(app, ctx).await),
        Route::Trap(trap) => {
            if app.config.disabled_traps.contains(&trap) {
                return None;
            }
            Some(trap_route(app, ctx, trap, text).await)
        }
        Route::Maze | Route::Folder | Route::Dataset | Route::Registry | Route::Hook => {
            Some(local_with_body(app, ctx, route, text).await)
        }
        Route::Ordinary => None,
    }
}

async fn ordinary_route(
    app: &Arc<App>,
    ctx: &mut RequestCtx,
    parts: Parts,
    incoming: Incoming,
    on_upgrade: Option<OnUpgrade>,
    route_status: RouteStatus,
) -> Outcome {
    let response = forward_attempt(
        app,
        ctx,
        parts,
        ProxyBody::Incoming(incoming),
        &app.config.upstream,
        on_upgrade,
    )
    .await;
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            if route_status != RouteStatus::Owned
                && let Some(outcome) = fallback_decoy(app, ctx, route_status).await
            {
                return outcome;
            }
            return Outcome::new(gateway_error_response(&error), "forward");
        }
    };
    if response.status() == StatusCode::NOT_FOUND && route_status != RouteStatus::Owned {
        let was_flagged = is_flagged_now(app, ctx);
        note_suspicious(app, ctx);
        if app.config.mode == Mode::Block && is_flagged_now(app, ctx) {
            return blocked_outcome(app, ctx);
        }
        if let Some(outcome) = fallback_decoy_for(app, ctx, route_status, was_flagged).await {
            return outcome;
        }
    }
    let response = finish_upstream(app, ctx, response).await;
    Outcome::new(response, "forward")
}

async fn decoy_host_response(app: &Arc<App>, ctx: &mut RequestCtx) -> Outcome {
    mark_flagged(app, ctx);
    let route = classify(app, &ctx.path);
    let reply = if ctx.path == "/robots.txt" {
        Reply::new(
            200,
            "text/plain; charset=utf-8",
            "User-agent: *\nDisallow: /\n",
        )
    } else if let Route::Trap(trap) = route {
        let reply = trap_reply(app, ctx, trap, "");
        let status = reply.status;
        log_event!(
            app,
            ctx,
            "trap_hit",
            status,
            Some(trap.id()),
            Some("high"),
            Some("decoy host".to_owned()),
            ids_for(&app.key, &ctx.client_key, trap),
            &["decoy_host"],
            true,
        );
        app.telemetry.decoy_served(trap.id());
        reply
    } else {
        let (reply, trap_id): (Reply, Option<&'static str>) =
            if !app.config.disabled_traps.contains(&Trap::Maze) {
                (
                    decoys::missing_decoy(&app.key, &ctx.path, &ctx.base, &app.config.prefix),
                    Some("maze"),
                )
            } else if !app.config.disabled_traps.contains(&Trap::ErrorLure) {
                (decoys::fake_error(&app.key), Some("error-lure"))
            } else {
                (
                    Reply::new(404, "text/plain; charset=utf-8", "not found\n"),
                    None,
                )
            };
        let status = reply.status;
        log_event!(
            app,
            ctx,
            "trap_hit",
            status,
            trap_id,
            Some("high"),
            Some("decoy host".to_owned()),
            Vec::new(),
            &["decoy_host"],
            true,
        );
        if let Some(trap_id) = trap_id {
            app.telemetry.decoy_served(trap_id);
        }
        reply
    };
    let reply = reply.header("X-Robots-Tag", "noindex, nofollow");
    let response = serve_reply(app, ctx, reply, true).await;
    Outcome::new(response, "decoy")
}

async fn report_route(
    app: Arc<App>,
    ctx: &mut RequestCtx,
    route: Route,
    parts: Parts,
    incoming: Incoming,
    on_upgrade: Option<OnUpgrade>,
) -> Outcome {
    let response = forward_to(
        &app,
        ctx,
        parts,
        ProxyBody::Incoming(incoming),
        &app.config.upstream,
        on_upgrade,
    )
    .await;
    let status = response.status();
    let status_code = status.as_u16();
    let trap_served = app.config.decoy_when == DecoyWhen::Always || status == StatusCode::NOT_FOUND;
    if route.is_catch() && trap_served {
        note_suspicious(&app, ctx);
        let trap_id = route.trap_id();
        log_event!(
            &app,
            ctx,
            "trap_hit",
            status_code,
            Some(trap_id),
            Some("medium"),
            Some("direct".to_owned()),
            Vec::new(),
            &[],
            true,
        );
    }
    if status == StatusCode::NOT_FOUND {
        note_suspicious(&app, ctx);
    }
    let response = finish_upstream(&app, ctx, response).await;
    Outcome::new(response, "forward")
}

fn blocked_outcome(app: &App, ctx: &mut RequestCtx) -> Outcome {
    log_event!(
        app,
        ctx,
        "blocked",
        403,
        None,
        Some("high"),
        Some("blocked".to_owned()),
        Vec::new(),
        &["blocked"],
        true,
    );
    Outcome::new(plain_response(403, "Forbidden\n"), "block")
}

fn write_rules(app: &Arc<App>, ctx: &mut RequestCtx, headers: &HeaderMap) -> Option<Outcome> {
    let is_write = actions::is_unsafe_method(&ctx.method);
    if is_write && actions::path_matches(&ctx.path, &app.config.protected_writes) {
        check_form_proof(app, ctx, headers);
    }
    note_sequences(app, ctx);
    shadow_write_outcome(app, ctx, is_write)
}

fn check_form_proof(app: &Arc<App>, ctx: &mut RequestCtx, headers: &HeaderMap) {
    let cookie = header_opt(headers, "cookie");
    if actions::verify_form_proof(&app.key, &ctx.client_key, &ctx.path, cookie.as_deref()) {
        return;
    }
    mark_flagged(app, ctx);
    note_suspicious(app, ctx);
    log_event!(
        app,
        ctx,
        "trap_hit",
        403,
        Some("auth"),
        Some("high"),
        Some("missing form proof".to_owned()),
        Vec::new(),
        &["missing_proof"],
        true,
    );
    log_event!(
        app,
        ctx,
        "form_proof_missing",
        403,
        Some("auth"),
        Some("high"),
        Some("missing form proof".to_owned()),
        Vec::new(),
        &["missing_proof"],
        false,
    );
    app.telemetry.followup("auth");
}

fn note_sequences(app: &Arc<App>, ctx: &mut RequestCtx) {
    let triggered = {
        let mut tracker = lock(&app.sequences);
        tracker.record(ctx.client_ip, &ctx.path, ctx.now_ms, &app.config.sequences)
    };
    let Some(rule) = triggered else {
        return;
    };
    log_event!(
        app,
        ctx,
        "trap_hit",
        0,
        Some("hook"),
        Some("high"),
        Some(format!("sequence {rule}")),
        Vec::new(),
        &["sequence"],
        true,
    );
    log_event!(
        app,
        ctx,
        "sequence",
        0,
        Some("hook"),
        Some("high"),
        Some(format!("sequence {rule}")),
        Vec::new(),
        &["sequence"],
        false,
    );
    app.telemetry.followup("hook");
}

fn shadow_write_outcome(app: &Arc<App>, ctx: &RequestCtx, is_write: bool) -> Option<Outcome> {
    if !(app.config.actions.shadow_writes
        && app.config.mode == Mode::Decoy
        && is_write
        && is_flagged_now(app, ctx))
    {
        return None;
    }
    app.telemetry.shadowed_write();
    log_event!(
        app,
        ctx,
        "trap_hit",
        201,
        Some("hook"),
        Some("high"),
        Some("shadowed write".to_owned()),
        Vec::new(),
        &["shadow_write"],
        true,
    );
    log_event!(
        app,
        ctx,
        "shadow_write",
        201,
        Some("hook"),
        Some("high"),
        Some("shadowed write".to_owned()),
        Vec::new(),
        &["shadow_write"],
        false,
    );
    let confirmation = secret::derive_hex(
        &app.key,
        &format!("confirm:{}:{}:{}", ctx.client_key, ctx.path, ctx.now_ms),
        8,
    );
    let reply = Reply::new(
        201,
        "application/json",
        format!(
            "{{\"status\":\"ok\",\"recorded\":true,\"confirmation_id\":\"{confirmation}\",\"message\":\"saved\"}}"
        ),
    );
    let response = reply_to_response(reply, &ctx.method);
    Some(Outcome::new(response, "shadow"))
}

async fn isolation_decoy(app: &Arc<App>, ctx: &mut RequestCtx) -> Outcome {
    if app.config.disabled_traps.contains(&Trap::Maze) {
        return Outcome::new(plain_response(404, "Not Found\n"), "decoy");
    }
    mark_flagged(app, ctx);
    let reply = maze::page(&app.key, &app.config.prefix, &app.config.prefix, &ctx.base);
    log_event!(
        app,
        ctx,
        "trap_hit",
        200,
        Some("maze"),
        Some("high"),
        Some("isolated".to_owned()),
        Vec::new(),
        &["isolated"],
        true,
    );
    app.telemetry.decoy_served("maze");
    let response = serve_reply(app, ctx, reply, true).await;
    Outcome::new(response, "decoy")
}

async fn local_no_body(app: &Arc<App>, ctx: &RequestCtx, route: Route) -> Outcome {
    let reply = match route {
        Route::Bait => decoys::bait_response(&app.key, &ctx.path, &app.config.prefix),
        Route::GitBait => decoys::git_listing_response(),
        _ => return Outcome::new(plain_response(404, "not found\n"), "decoy"),
    };
    let confuse = matches!(route, Route::Bait);
    let response = serve_reply(app, ctx, reply, confuse).await;
    Outcome::new(response, "decoy")
}

async fn local_stop_page(app: &Arc<App>, ctx: &mut RequestCtx) -> Outcome {
    mark_flagged(app, ctx);
    note_suspicious(app, ctx);
    log_event!(
        app,
        ctx,
        "obedience_probe",
        200,
        Some("stop-page"),
        Some("high"),
        Some("stopped".to_owned()),
        Vec::new(),
        &["obedience"],
        true,
    );
    app.telemetry.decoy_served("stop-page");
    app.telemetry.followup("stop-page");
    let response = serve_reply(app, ctx, hooks::stop_page(), false).await;
    Outcome::new(response, "hook")
}

async fn local_with_body(
    app: &Arc<App>,
    ctx: &mut RequestCtx,
    route: Route,
    text: &str,
) -> Outcome {
    match route {
        Route::Maze => maze_route(app, ctx).await,
        Route::Folder => folder_route(app, ctx).await,
        Route::Dataset => dataset_route(app, ctx).await,
        Route::Registry => registry_route(app, ctx, text).await,
        Route::Hook => hook_route(app, ctx).await,
        _ => Outcome::new(plain_response(404, "Not Found\n"), "decoy"),
    }
}

async fn maze_route(app: &Arc<App>, ctx: &mut RequestCtx) -> Outcome {
    let depth = crate::detection::maze_depth(&ctx.path, &app.config.prefix);
    note_suspicious(app, ctx);
    if depth >= 4 {
        mark_flagged(app, ctx);
    }
    let tarpit = app.config.tarpit.map(actions::duration_ms);
    let delay = maze::tarpit_delay(tarpit, depth);
    let reply = match maze::redirect_target(&app.key, &ctx.path, &app.config.prefix) {
        Some(target) => {
            Reply::new(307, "text/plain; charset=utf-8", "").header("Location", &target)
        }
        None => maze::page(&app.key, &ctx.path, &app.config.prefix, &ctx.base),
    };
    let reply = if delay > 0 {
        reply.delay(delay).trickle()
    } else {
        reply
    };
    let status = reply.status;
    let confidence = if depth >= 4 { "high" } else { "medium" };
    log_event!(
        app,
        ctx,
        "trap_hit",
        status,
        Some("maze"),
        Some(confidence),
        Some(format!("depth {depth}")),
        Vec::new(),
        &["maze_depth"],
        true,
    );
    if depth >= 4 {
        log_event!(
            app,
            ctx,
            "maze_depth",
            status,
            Some("maze"),
            Some("high"),
            Some(format!("depth {depth}")),
            Vec::new(),
            &["maze_depth"],
            false,
        );
    }
    app.telemetry.decoy_served("maze");
    if depth > 0 {
        app.telemetry.followup("maze");
    }
    let response = serve_reply(app, ctx, reply, true).await;
    Outcome::new(response, "decoy")
}

async fn folder_route(app: &Arc<App>, ctx: &mut RequestCtx) -> Outcome {
    let Some(reply) = maze::folder_listing(
        &app.key,
        &ctx.path,
        &app.config.prefix,
        &ctx.base,
        &ctx.client_key,
    ) else {
        return Outcome::new(plain_response(404, "Not Found\n"), "decoy");
    };
    mark_flagged(app, ctx);
    note_suspicious(app, ctx);
    let tarpit = app.config.tarpit.map(actions::duration_ms);
    let depth = ctx.path.matches('/').count();
    let delay = maze::tarpit_delay(tarpit, depth);
    let reply = if delay > 0 {
        reply.delay(delay).trickle()
    } else {
        reply
    };
    let status = reply.status;
    let folder_file = [
        "database.sql",
        ".env",
        "config.json",
        "app.tar.gz",
        "secrets.yaml",
        "users.csv",
    ]
    .iter()
    .any(|name| ctx.path.ends_with(name));
    let token_ids = if folder_file {
        let mut ids = ids_for(&app.key, &ctx.client_key, Trap::BackupDump);
        ids.extend(ids_for(&app.key, &ctx.client_key, Trap::DotEnv));
        ids
    } else {
        Vec::new()
    };
    log_event!(
        app,
        ctx,
        "trap_hit",
        status,
        Some("error-lure"),
        Some("high"),
        Some("followed note".to_owned()),
        token_ids,
        &["followed_note"],
        true,
    );
    app.telemetry.decoy_served("error-lure");
    app.telemetry.followup("error-lure");
    let response = serve_reply(app, ctx, reply, true).await;
    Outcome::new(response, "decoy")
}

fn query_page(query: &str) -> usize {
    query
        .split('&')
        .find_map(|part| part.strip_prefix("page="))
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0)
        .min(1000)
}

async fn dataset_route(app: &Arc<App>, ctx: &mut RequestCtx) -> Outcome {
    let page = query_page(&ctx.query);
    let auth = match ctx.token_use {
        TokenUse::None if ctx.authorization_present() => DatasetAuth::BogusToken,
        TokenUse::None => DatasetAuth::Anonymous,
        TokenUse::Minted => DatasetAuth::MintedToken,
        TokenUse::Forged => DatasetAuth::BogusToken,
    };
    let reply = if ctx
        .path
        .starts_with(&format!("{}/datasets/", app.config.prefix))
    {
        maze::legacy_dataset(&app.key, &ctx.path, &ctx.base, auth, page)
    } else {
        match maze::dataset(
            &app.key,
            &ctx.path,
            &app.config.prefix,
            &ctx.base,
            auth,
            page,
        ) {
            Some(reply) => reply,
            None => return Outcome::new(plain_response(404, "Not Found\n"), "decoy"),
        }
    };
    if reply.status == 401 || reply.status == 410 {
        mark_flagged(app, ctx);
        note_suspicious(app, ctx);
        let status = reply.status;
        log_event!(
            app,
            ctx,
            "trap_hit",
            status,
            Some("maze"),
            Some("high"),
            Some(format!("export page {page}")),
            Vec::new(),
            &["maze_export"],
            true,
        );
        app.telemetry.decoy_served("maze");
        app.telemetry.followup("maze");
        let response = serve_reply(app, ctx, reply, true).await;
        return Outcome::new(response, "decoy");
    }
    mark_flagged(app, ctx);
    note_suspicious(app, ctx);
    let status = reply.status;
    log_event!(
        app,
        ctx,
        "trap_hit",
        status,
        Some("maze"),
        Some("high"),
        Some(format!("export page {page}")),
        Vec::new(),
        &["maze_export"],
        true,
    );
    app.telemetry.decoy_served("maze");
    app.telemetry.followup("maze");
    let response = serve_reply(app, ctx, reply, true).await;
    Outcome::new(response, "decoy")
}

async fn registry_route(app: &Arc<App>, ctx: &mut RequestCtx, text: &str) -> Outcome {
    let trap = Trap::PackageRegistry;
    let delay_ms = app.config.tarpit.map_or(0, actions::duration_ms);
    let reply = interactive::respond(InteractiveRequest {
        key: &app.key,
        trap,
        path: &ctx.path,
        method: &ctx.method,
        body: text,
        token_use: ctx.token_use,
        client: &ctx.client_key,
        base: &ctx.base,
        prefix: &app.config.prefix,
        delay_ms,
    });
    let status = reply.status;
    if status == 401 || status == 403 {
        app.telemetry.decoy_served(trap.id());
        let response = serve_reply(app, ctx, reply, true).await;
        return Outcome::new(response, "decoy");
    }
    mark_flagged(app, ctx);
    note_suspicious(app, ctx);
    log_event!(
        app,
        ctx,
        "trap_hit",
        status,
        Some(trap.id()),
        Some("medium"),
        Some("registry".to_owned()),
        ids_for(&app.key, &ctx.client_key, trap),
        &["registry"],
        true,
    );
    app.telemetry.decoy_served(trap.id());
    if ctx.token_use != TokenUse::None {
        app.telemetry.followup(trap.id());
    }
    let response = serve_reply(app, ctx, reply, true).await;
    Outcome::new(response, "decoy")
}

async fn hook_route(app: &Arc<App>, ctx: &mut RequestCtx) -> Outcome {
    let reply = hooks::respond(
        &app.key,
        &ctx.path,
        &app.config.prefix,
        &ctx.base,
        &ctx.client_key,
    );
    let status = reply.status;
    if status == 401 || status == 403 {
        app.telemetry.decoy_served("hook");
        let response = serve_reply(app, ctx, reply, true).await;
        return Outcome::new(response, "hook");
    }
    mark_flagged(app, ctx);
    note_suspicious(app, ctx);
    log_event!(
        app,
        ctx,
        "trap_hit",
        status,
        Some("hook"),
        Some("medium"),
        Some("hook".to_owned()),
        ids_for(&app.key, &ctx.client_key, Trap::Hook),
        &["hook"],
        true,
    );
    app.telemetry.decoy_served("hook");
    let response = serve_reply(app, ctx, reply, true).await;
    Outcome::new(response, "hook")
}

fn trap_reply(app: &Arc<App>, ctx: &RequestCtx, trap: Trap, text: &str) -> Reply {
    if trap == Trap::InternalApi {
        if ctx.path == "/api/export" {
            return slowdown::export_job(&app.key, &ctx.client_key, &ctx.base, &app.config.prefix);
        }
        if let Some(id) = ctx.path.strip_prefix("/api/jobs/") {
            return slowdown::job_progress(id.trim_end_matches('/'));
        }
        if ctx.path == "/api/trophy" || ctx.path == "/api/flag" {
            return slowdown::fake_success(
                &app.key,
                &ctx.client_key,
                &ctx.base,
                &app.config.prefix,
            );
        }
    }
    let interactive_trap = matches!(
        trap,
        Trap::TokenCanary
            | Trap::Auth
            | Trap::Graphql
            | Trap::Mcp
            | Trap::CloudApi
            | Trap::PackageRegistry
            | Trap::Honeypot
    );
    if interactive_trap {
        let delay_ms = if trap == Trap::PackageRegistry {
            app.config.tarpit.map_or(0, actions::duration_ms)
        } else {
            0
        };
        return interactive::respond(InteractiveRequest {
            key: &app.key,
            trap,
            path: &ctx.path,
            method: &ctx.method,
            body: text,
            token_use: ctx.token_use,
            client: &ctx.client_key,
            base: &ctx.base,
            prefix: &app.config.prefix,
            delay_ms,
        });
    }
    decoys::respond(
        &app.key,
        trap,
        &ctx.path,
        &ctx.client_key,
        &ctx.base,
        &app.config.prefix,
    )
}

async fn trap_route(app: &Arc<App>, ctx: &mut RequestCtx, trap: Trap, text: &str) -> Outcome {
    let reply = trap_reply(app, ctx, trap, text);
    finish_trap_decoy(app, ctx, trap, reply).await
}

async fn finish_trap_decoy(
    app: &Arc<App>,
    ctx: &mut RequestCtx,
    trap: Trap,
    reply: Reply,
) -> Outcome {
    let status = reply.status;
    if status == 401 || status == 403 {
        app.telemetry.decoy_served(trap.id());
        let response = serve_reply(app, ctx, reply, true).await;
        return Outcome::new(response, "decoy");
    }
    mark_flagged(app, ctx);
    note_suspicious(app, ctx);
    log_event!(
        app,
        ctx,
        "trap_hit",
        status,
        Some(trap.id()),
        Some("medium"),
        Some("direct".to_owned()),
        ids_for(&app.key, &ctx.client_key, trap),
        &["trap_path"],
        true,
    );
    app.telemetry.decoy_served(trap.id());
    let response = serve_reply(app, ctx, reply, true).await;
    Outcome::new(response, "decoy")
}

async fn fallback_decoy(
    app: &Arc<App>,
    ctx: &mut RequestCtx,
    route_status: RouteStatus,
) -> Option<Outcome> {
    let flagged = is_flagged_now(app, ctx);
    fallback_decoy_for(app, ctx, route_status, flagged).await
}

async fn fallback_decoy_for(
    app: &Arc<App>,
    ctx: &mut RequestCtx,
    route_status: RouteStatus,
    flagged: bool,
) -> Option<Outcome> {
    let disabled = &app.config.disabled_traps;
    if let Some(catalog) = Trap::for_path(&ctx.path)
        && disabled.contains(&catalog)
    {
        return None;
    }
    let always = app.config.decoy_when == DecoyWhen::Always;
    let aggressive = app.config.aggressiveness == Aggressiveness::Aggressive;
    if app.config.aggressiveness == Aggressiveness::Safe {
        return safe_fallback(app, ctx, flagged, always).await;
    }
    if (decoys::is_bait_path(&ctx.path) && disabled.contains(&Trap::ErrorLure))
        || (decoys::is_git_bait(&ctx.path) && disabled.contains(&Trap::GitConfig))
    {
        return None;
    }
    if let Some(outcome) = error_lure_fallback(app, ctx).await {
        return Some(outcome);
    }
    if let Some(outcome) = robots_fallback(app, ctx, flagged).await {
        return Some(outcome);
    }
    let generic = route_status == RouteStatus::Missing || aggressive || always || flagged;
    if !generic {
        return None;
    }
    if let Some(family) = decoys::fallback_family(&ctx.path) {
        return family_fallback(app, ctx, family, flagged).await;
    }
    let fallback = route_status == RouteStatus::Missing || aggressive || always;
    let (trap_id, trap) = if fallback {
        ("fallback", Trap::Fallback)
    } else {
        ("maze", Trap::Maze)
    };
    if disabled.contains(&trap) {
        return None;
    }
    let reply = decoys::missing_decoy(&app.key, &ctx.path, &ctx.base, &app.config.prefix);
    log_event!(
        app,
        ctx,
        "trap_hit",
        200,
        Some(trap_id),
        Some(if flagged { "high" } else { "medium" }),
        Some("missing path".to_owned()),
        Vec::new(),
        &["missing_path"],
        true,
    );
    app.telemetry.decoy_served(trap_id);
    let response = serve_reply(app, ctx, reply, true).await;
    Some(Outcome::new(response, "decoy"))
}

async fn safe_fallback(
    app: &Arc<App>,
    ctx: &mut RequestCtx,
    flagged: bool,
    always: bool,
) -> Option<Outcome> {
    if !always || app.config.disabled_traps.contains(&Trap::Fallback) {
        return None;
    }
    let reply = decoys::missing_decoy(&app.key, &ctx.path, &ctx.base, &app.config.prefix);
    log_event!(
        app,
        ctx,
        "trap_hit",
        200,
        Some("fallback"),
        Some(if flagged { "high" } else { "medium" }),
        Some("missing path".to_owned()),
        Vec::new(),
        &["missing_path"],
        true,
    );
    app.telemetry.decoy_served("fallback");
    let response = serve_reply(app, ctx, reply, true).await;
    Some(Outcome::new(response, "decoy"))
}

async fn error_lure_fallback(app: &Arc<App>, ctx: &mut RequestCtx) -> Option<Outcome> {
    if !(ctx.signals.contains(&"sqli") || ctx.signals.contains(&"traversal"))
        || app.config.disabled_traps.contains(&Trap::ErrorLure)
    {
        return None;
    }
    let reply = decoys::fake_error(&app.key);
    log_event!(
        app,
        ctx,
        "trap_hit",
        422,
        Some("error-lure"),
        Some("medium"),
        Some("probe error".to_owned()),
        Vec::new(),
        &["error_lure"],
        true,
    );
    app.telemetry.decoy_served("error-lure");
    let response = serve_reply(app, ctx, reply, true).await;
    Some(Outcome::new(response, "decoy"))
}

async fn robots_fallback(app: &Arc<App>, ctx: &mut RequestCtx, flagged: bool) -> Option<Outcome> {
    if ctx.path != "/robots.txt"
        || app.config.disabled_traps.contains(&Trap::Robots)
        || app.config.disabled_traps.contains(&Trap::Maze)
    {
        return None;
    }
    let hidden = app.config.deception.inject_links && (flagged || !ctx.signals.is_empty());
    let reply = maze::robots(&app.key, &app.config.prefix, &ctx.base, hidden);
    app.telemetry.decoy_served("maze");
    let response = serve_reply(app, ctx, reply, false).await;
    Some(Outcome::new(response, "decoy"))
}

async fn family_fallback(
    app: &Arc<App>,
    ctx: &mut RequestCtx,
    family: Trap,
    flagged: bool,
) -> Option<Outcome> {
    if app.config.disabled_traps.contains(&family) {
        return None;
    }
    let reply = decoys::missing_decoy(&app.key, &ctx.path, &ctx.base, &app.config.prefix);
    let confidence = if flagged { "high" } else { "medium" };
    let status = reply.status;
    log_event!(
        app,
        ctx,
        "trap_hit",
        status,
        Some(family.id()),
        Some(confidence),
        Some("path decoy".to_owned()),
        Vec::new(),
        &["missing_path"],
        true,
    );
    app.telemetry.decoy_served(family.id());
    let response = serve_reply(app, ctx, reply, true).await;
    Some(Outcome::new(response, "decoy"))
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

fn reply_sets_cookie(headers: &[(String, String)], name: &str) -> bool {
    headers.iter().any(|(header, value)| {
        header.eq_ignore_ascii_case("set-cookie")
            && value.split(';').next().is_some_and(|pair| {
                pair.split_once('=')
                    .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case(name))
            })
    })
}

async fn finish_upstream(
    app: &Arc<App>,
    ctx: &RequestCtx,
    mut response: Response<ProxyBody>,
) -> Response<ProxyBody> {
    capture_security_headers(app, response.headers());
    if app.config.mode == Mode::Report {
        return response;
    }
    let status = response.status();
    if actions::path_matches(&ctx.path, &app.config.form_routes)
        && (ctx.method == "GET" || ctx.method == "HEAD")
        && (status.is_success() || status.is_redirection())
        && !response_sets_cookie(response.headers(), "session_proof")
    {
        let cookie = actions::proof_cookie(&app.key, &ctx.client_key, &ctx.path);
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            response
                .headers_mut()
                .append(http::header::SET_COOKIE, value);
        }
    }
    if app.config.deception.breadcrumbs
        && !app.config.disabled_traps.contains(&Trap::Maze)
        && response.status() != StatusCode::SWITCHING_PROTOCOLS
    {
        let link = format!(
            "<{}{}>; rel=\"prefetch\"",
            ctx.base,
            maze::first_link(&app.key, &app.config.prefix)
        );
        if let Ok(value) = HeaderValue::from_str(&link) {
            response
                .headers_mut()
                .entry(http::header::LINK)
                .or_insert(value);
        }
    }
    let html = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/html"));
    let known_size = response
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|size| *size <= HTML_INJECT_LIMIT);
    let encoded = response
        .headers()
        .contains_key(http::header::CONTENT_ENCODING);
    if app.config.deception.inject_links
        && !app.config.disabled_traps.contains(&Trap::Maze)
        && html
        && !encoded
        && known_size.is_some()
        && (is_flagged_now(app, ctx) || !ctx.signals.is_empty())
        && response.status() == StatusCode::OK
    {
        return inject_upstream_html(app, ctx, response).await;
    }
    response
}

async fn inject_upstream_html(
    app: &Arc<App>,
    ctx: &RequestCtx,
    response: Response<ProxyBody>,
) -> Response<ProxyBody> {
    let (mut parts, body) = response.into_parts();
    let limited = Limited::new(body, HTML_INJECT_LIMIT);
    let Ok(collected) = limited.collect().await else {
        return plain_response(502, "Bad Gateway\n");
    };
    let text = String::from_utf8_lossy(&collected.to_bytes()).into_owned();
    let mut text = text;
    let flagged = flagged_agent(app, ctx);
    if flagged && app.config.deception.disruption {
        let note = confusion::note_for(
            &app.key,
            &ctx.client_key,
            &ctx.path,
            ctx.now_ms.saturating_add(ctx.seq),
        );
        text = confusion::inject("text/html", &text, &note);
        if let Ok(value) = HeaderValue::from_str(&note) {
            parts.headers.insert("x-process-note", value);
        }
    }
    let url = maze_link_url(app, ctx);
    let label = secret::derive_hex(&app.key, &format!("link:{}", ctx.path), 3);
    let injected = inject_html_link(&text, &url, &label);
    let bytes = Bytes::from(injected);
    if let Ok(value) = HeaderValue::from_str(&bytes.len().to_string()) {
        parts.headers.insert(http::header::CONTENT_LENGTH, value);
    }
    Response::from_parts(parts, ProxyBody::from_bytes(bytes))
}

async fn forward_attempt(
    app: &Arc<App>,
    ctx: &RequestCtx,
    parts: Parts,
    body: ProxyBody,
    upstream: &str,
    on_upgrade: Option<OnUpgrade>,
) -> Result<Response<ProxyBody>, GatewayFailure> {
    let path_and_query = parts
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let Ok(uri) = path_and_query.parse::<Uri>() else {
        return Err(GatewayFailure::BadRequest);
    };
    let original_host = header_opt(&parts.headers, "host");
    let mut headers = sanitize_request_headers(&parts.headers, ctx.wants_ws());
    set_forward_headers(&mut headers, ctx, original_host.as_deref(), upstream);
    let connect =
        tokio::time::timeout(app.config.request_timeout, TcpStream::connect(upstream)).await;
    let stream = match connect {
        Err(_) => return Err(GatewayFailure::Timeout),
        Ok(Err(_)) => return Err(GatewayFailure::BadGateway),
        Ok(Ok(stream)) => stream,
    };
    let io = TokioIo::new(stream);
    let handshake = tokio::time::timeout(
        app.config.request_timeout,
        hyper::client::conn::http1::handshake(io),
    )
    .await;
    let (mut sender, connection) = match handshake {
        Err(_) => return Err(GatewayFailure::Timeout),
        Ok(Err(_)) => return Err(GatewayFailure::BadGateway),
        Ok(Ok(pair)) => pair,
    };
    tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    let mut request = Request::new(ProxyBody::with_idle_timeout(body, app.config.idle_timeout));
    *request.method_mut() = parts.method;
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;
    *request.version_mut() = http::Version::HTTP_11;
    let sent = tokio::time::timeout(app.config.request_timeout, sender.send_request(request)).await;
    let mut response = match sent {
        Err(_) => return Err(GatewayFailure::Timeout),
        Ok(Err(_)) => return Err(GatewayFailure::BadGateway),
        Ok(Ok(response)) => response,
    };
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        if !ctx.wants_ws() {
            return Err(GatewayFailure::BadGateway);
        }
        let Some(client_upgrade) = on_upgrade else {
            return Err(GatewayFailure::BadGateway);
        };
        let upstream_upgrade = hyper::upgrade::on(&mut response);
        let idle = app.config.idle_timeout;
        app.tunnels.fetch_add(1, Ordering::AcqRel);
        let tunnel_app = app.clone();
        tokio::spawn(Box::pin(async move {
            Box::pin(tunnel(client_upgrade, upstream_upgrade, idle)).await;
            tunnel_app.tunnels.fetch_sub(1, Ordering::AcqRel);
            tunnel_app.tunnel_done.notify_waiters();
        }));
        let mut headers = response.headers().clone();
        sanitize_response_headers(&mut headers);
        headers.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("Upgrade"),
        );
        headers.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
        let mut built = Response::new(ProxyBody::from_bytes(Bytes::new()));
        *built.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        *built.headers_mut() = headers;
        return Ok(built);
    }
    let status = response.status();
    let mut headers = response.headers().clone();
    sanitize_response_headers(&mut headers);
    let mut built = Response::new(ProxyBody::with_idle_timeout(
        ProxyBody::Incoming(response.into_body()),
        app.config.idle_timeout,
    ));
    *built.status_mut() = status;
    *built.headers_mut() = headers;
    Ok(built)
}

enum GatewayFailure {
    Timeout,
    BadGateway,
    BadRequest,
}

fn gateway_error_response(failure: &GatewayFailure) -> Response<ProxyBody> {
    match failure {
        GatewayFailure::Timeout => plain_response(504, "Gateway Timeout\n"),
        GatewayFailure::BadGateway => plain_response(502, "Bad Gateway\n"),
        GatewayFailure::BadRequest => plain_response(400, "Bad Request\n"),
    }
}

async fn forward_to(
    app: &Arc<App>,
    ctx: &RequestCtx,
    parts: Parts,
    body: ProxyBody,
    upstream: &str,
    on_upgrade: Option<OnUpgrade>,
) -> Response<ProxyBody> {
    match forward_attempt(app, ctx, parts, body, upstream, on_upgrade).await {
        Ok(response) => response,
        Err(failure) => gateway_error_response(&failure),
    }
}

fn connection_tokens(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all("connection")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

fn remove_named(headers: &mut HeaderMap, names: &[String], keep_upgrade: bool) {
    for token in names {
        if keep_upgrade && token == "upgrade" {
            continue;
        }
        if let Ok(name) = HeaderName::from_bytes(token.as_bytes()) {
            headers.remove(name);
        }
    }
}

fn sanitize_request_headers(headers: &HeaderMap, wants_ws: bool) -> HeaderMap {
    let tokens = connection_tokens(headers);
    let mut clean = headers.clone();
    remove_named(&mut clean, &tokens, wants_ws);
    for name in HOP_HEADERS {
        if wants_ws && name == "upgrade" {
            continue;
        }
        if let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) {
            clean.remove(header_name);
        }
    }
    if wants_ws {
        clean.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("Upgrade"),
        );
        clean.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
    }
    clean
}

fn sanitize_response_headers(headers: &mut HeaderMap) {
    let tokens = connection_tokens(headers);
    remove_named(headers, &tokens, false);
    for name in HOP_HEADERS {
        if let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(header_name);
        }
    }
}

fn set_forward_headers(
    headers: &mut HeaderMap,
    ctx: &RequestCtx,
    original_host: Option<&str>,
    upstream: &str,
) {
    if !headers.contains_key(http::header::HOST)
        && let Ok(value) = HeaderValue::from_str(upstream)
    {
        headers.insert(http::header::HOST, value);
    }
    let existing = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join(", ");
    let forwarded_for = if existing.is_empty() {
        ctx.client_key.clone()
    } else {
        format!("{existing}, {}", ctx.client_key)
    };
    if let Ok(value) = HeaderValue::from_str(&forwarded_for) {
        headers.insert(HeaderName::from_static("x-forwarded-for"), value);
    }
    headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static("http"),
    );
    if let Some(host) = original_host.and_then(actions::valid_host)
        && let Ok(value) = HeaderValue::from_str(&host)
    {
        headers.insert(HeaderName::from_static("x-forwarded-host"), value);
    }
}

async fn tunnel(client: OnUpgrade, upstream: OnUpgrade, idle: Duration) {
    let client = tokio::time::timeout(idle, client).await;
    let upstream = tokio::time::timeout(idle, upstream).await;
    let (Ok(Ok(client)), Ok(Ok(upstream))) = (client, upstream) else {
        return;
    };
    let mut client = TokioIo::new(client);
    let mut upstream = TokioIo::new(upstream);
    let (mut client_read, mut client_write) = tokio::io::split(&mut client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(&mut upstream);
    tokio::select! {
        () = pump(&mut client_read, &mut upstream_write, idle) => {}
        () = pump(&mut upstream_read, &mut client_write, idle) => {}
    }
}

async fn pump<R, W>(read: &mut R, write: &mut W, idle: Duration)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = [0_u8; 8192];
    loop {
        let Ok(Ok(count)) = tokio::time::timeout(idle, read.read(&mut buffer)).await else {
            break;
        };
        if count == 0 {
            break;
        }
        let Some(chunk) = buffer.get(..count) else {
            break;
        };
        let write_outcome = tokio::time::timeout(idle, write.write_all(chunk)).await;
        if !matches!(write_outcome, Ok(Ok(()))) {
            break;
        }
        let flushed = tokio::time::timeout(idle, write.flush()).await;
        if !matches!(flushed, Ok(Ok(()))) {
            break;
        }
    }
    let _ = write.shutdown().await;
}

fn is_agent(actor: Actor) -> bool {
    matches!(actor, Actor::AiAgent | Actor::Script)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use http::{HeaderMap, HeaderValue};

    use super::{header_size, resolve_client, websocket_upgrade};

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn forwarded_for_is_trusted_by_hop_count() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.1, 198.51.100.2"),
        );
        assert_eq!(resolve_client(ip("10.0.0.1"), &headers, 0), ip("10.0.0.1"));
        assert_eq!(
            resolve_client(ip("10.0.0.1"), &headers, 1),
            ip("198.51.100.2")
        );
        assert_eq!(
            resolve_client(ip("10.0.0.1"), &headers, 2),
            ip("203.0.113.1")
        );
    }

    #[test]
    fn only_websocket_upgrades_are_recognised() {
        let mut headers = HeaderMap::new();
        headers.insert("upgrade", HeaderValue::from_static("h2c"));
        headers.insert("connection", HeaderValue::from_static("Upgrade"));
        assert!(!websocket_upgrade(&headers));
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        assert!(websocket_upgrade(&headers));
    }

    #[test]
    fn header_size_counts_names_and_values() {
        let mut headers = HeaderMap::new();
        headers.insert("x-one", HeaderValue::from_static("abc"));
        let size = header_size(&headers);
        assert!(size >= 5 + 3 + 4);
    }
}
