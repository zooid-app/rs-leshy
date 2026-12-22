use std::convert::Infallible;
use std::fmt::Write as _;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as HttpBody, Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const KEY: &str = "0123456789abcdef0123456789abcdef";

type TestBody = BoxBody<Bytes, Infallible>;

fn full_body(bytes: impl Into<Bytes>) -> TestBody {
    Full::new(bytes.into())
        .map_err(|never: Infallible| match never {})
        .boxed()
}

struct StallBody {
    sent: bool,
}

impl HttpBody for StallBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        if !this.sent {
            this.sent = true;
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"first")))));
        }
        Poll::Pending
    }
}

#[derive(Clone)]
struct UpstreamState {
    count: Arc<AtomicUsize>,
}

fn stall_response() -> Response<TestBody> {
    let mut response = Response::new(StallBody { sent: false }.boxed());
    response
        .headers_mut()
        .insert("content-type", HeaderValue::from_static("text/plain"));
    response
}

fn html_response() -> Response<TestBody> {
    let html =
        "<!doctype html><html><head><title>app</title></head><body><p>hello</p></body></html>";
    let mut response = Response::new(full_body(html));
    response
        .headers_mut()
        .insert("content-type", HeaderValue::from_static("text/html"));
    response.headers_mut().insert(
        "content-length",
        HeaderValue::from_str(&html.len().to_string()).unwrap(),
    );
    response.headers_mut().insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'self'"),
    );
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
        .headers_mut()
        .insert("server", HeaderValue::from_static("app-server/1.2"));
    response
}

fn echo_response(
    method: &str,
    uri: &str,
    headers: &http::HeaderMap,
    collected: &Bytes,
    status: Option<StatusCode>,
) -> Response<TestBody> {
    let mut out = format!("{method} {uri}\n");
    for (name, value) in headers {
        let rendered = value.to_str().unwrap_or("");
        let _ = writeln!(out, "{}: {rendered}", name.as_str());
    }
    out.push('\n');
    out.push_str(&String::from_utf8_lossy(collected));
    let mut response = Response::new(full_body(out));
    if let Some(status) = status {
        *response.status_mut() = status;
    }
    response
}

async fn upstream_handler(
    mut req: Request<Incoming>,
    state: Arc<UpstreamState>,
) -> Result<Response<TestBody>, Infallible> {
    state.count.fetch_add(1, Ordering::Relaxed);
    let path = req.uri().path().to_owned();
    let uri = req.uri().to_string();
    let method = req.method().to_string();
    let headers = req.headers().clone();
    if path == "/slow" {
        tokio::time::sleep(Duration::from_millis(1200)).await;
    }
    if path == "/slow-body" {
        return Ok(stall_response());
    }
    if path == "/html" {
        return Ok(html_response());
    }
    if path == "/form-cookie" {
        let mut response = Response::new(full_body("form"));
        response.headers_mut().insert(
            "set-cookie",
            HeaderValue::from_static("session_proof=realapp"),
        );
        return Ok(response);
    }
    if path == "/form-error" {
        let mut response = Response::new(full_body("error"));
        *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        return Ok(response);
    }
    if path == "/nominated-response" {
        let mut response = Response::new(full_body("ok"));
        response
            .headers_mut()
            .insert("connection", HeaderValue::from_static("x-hidden"));
        response
            .headers_mut()
            .insert("x-hidden", HeaderValue::from_static("response-secret"));
        return Ok(response);
    }
    let wants_websocket = headers
        .get("upgrade")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    if wants_websocket && path == "/ws-accept" {
        let on_upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            if let Ok(upgraded) = on_upgrade.await {
                let mut io = TokioIo::new(upgraded);
                let mut buf = [0u8; 64];
                if let Ok(Ok(count)) =
                    tokio::time::timeout(Duration::from_secs(5), io.read(&mut buf)).await
                {
                    let _ = io.write_all(&buf[..count]).await;
                }
            }
        });
        let mut response = Response::new(full_body(""));
        *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        response
            .headers_mut()
            .insert("connection", HeaderValue::from_static("Upgrade"));
        response
            .headers_mut()
            .insert("upgrade", HeaderValue::from_static("websocket"));
        response.headers_mut().insert(
            "sec-websocket-accept",
            HeaderValue::from_static("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        );
        return Ok(response);
    }
    if wants_websocket && path == "/ws-refuse" {
        let mut response = Response::new(full_body("refused"));
        *response.status_mut() = StatusCode::FORBIDDEN;
        return Ok(response);
    }
    let status = headers
        .get("x-upstream-status")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u16>().ok())
        .and_then(|code| StatusCode::from_u16(code).ok());
    let collected = match req.into_body().collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => Bytes::new(),
    };
    Ok(echo_response(&method, &uri, &headers, &collected, status))
}

struct DocState {
    body: Mutex<String>,
    fetches: AtomicUsize,
}

async fn start_openapi_server(body: &str) -> (SocketAddr, Arc<DocState>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(DocState {
        body: Mutex::new(body.to_owned()),
        fetches: AtomicUsize::new(0),
    });
    let task_state = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&task_state);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |req: Request<Incoming>| {
                    let state = Arc::clone(&state);
                    async move {
                        if req.uri().path() != "/openapi.json" {
                            let mut response = Response::new(full_body("not found"));
                            *response.status_mut() = StatusCode::NOT_FOUND;
                            return Ok::<_, Infallible>(response);
                        }
                        state.fetches.fetch_add(1, Ordering::Relaxed);
                        let current = state
                            .body
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        let mut response = Response::new(full_body(current));
                        response
                            .headers_mut()
                            .insert("content-type", HeaderValue::from_static("application/json"));
                        Ok(response)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });
    (addr, state)
}

async fn start_upstream() -> (SocketAddr, Arc<UpstreamState>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(UpstreamState {
        count: Arc::new(AtomicUsize::new(0)),
    });
    let task_state = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&task_state);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |req| upstream_handler(req, Arc::clone(&state)));
                let _ = http1::Builder::new()
                    .serve_connection(io, service)
                    .with_upgrades()
                    .await;
            });
        }
    });
    (addr, state)
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.local_addr().unwrap().port()
}

fn local_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

struct Leshy {
    child: Option<Child>,
    addr: SocketAddr,
}

impl Leshy {
    async fn start(
        upstream: SocketAddr,
        metrics: Option<SocketAddr>,
        env: &[(&str, &str)],
    ) -> Self {
        Self::start_mode(upstream, metrics, env, true).await
    }

    async fn start_default(
        upstream: SocketAddr,
        metrics: Option<SocketAddr>,
        env: &[(&str, &str)],
    ) -> Self {
        Self::start_mode(upstream, metrics, env, false).await
    }

    async fn start_mode(
        upstream: SocketAddr,
        metrics: Option<SocketAddr>,
        env: &[(&str, &str)],
        default_balanced: bool,
    ) -> Self {
        let addr = local_addr(free_port());
        let mut command = Command::new(env!("CARGO_BIN_EXE_leshy"));
        command
            .env_clear()
            .env("LESHY_UPSTREAM", format!("http://{upstream}"))
            .env("LESHY_LISTEN", addr.to_string())
            .env("LESHY_SECRET_KEY", KEY)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(metrics_addr) = metrics {
            command.env("LESHY_METRICS_LISTEN", metrics_addr.to_string());
        }
        if default_balanced && !env.iter().any(|(name, _)| *name == "LESHY_AGGRESSIVENESS") {
            command.env("LESHY_AGGRESSIVENESS", "balanced");
        }
        for (name, value) in env {
            command.env(name, value);
        }
        let child = command.spawn().unwrap();
        let mut leshy = Self {
            child: Some(child),
            addr,
        };
        let mut attempts = 0usize;
        while attempts < 200 {
            if TcpStream::connect(addr).await.is_ok() {
                return leshy;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            attempts = attempts.saturating_add(1);
        }
        leshy.cleanup();
        panic!("leshy did not listen on {addr}");
    }

    fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    fn cleanup(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.child = None;
    }

    async fn wait_exit(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(tokio::time::Instant::now);
        loop {
            let child = self.child.as_mut()?;
            match child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {}
                Err(_) => return None,
            }
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn stop(mut self) -> (Option<ExitStatus>, String, String) {
        if let Some(pid) = self.pid() {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(pid.to_string())
                .status();
        }
        let status = self.wait_exit(Duration::from_secs(5)).await;
        let mut stdout = String::new();
        let mut stderr = String::new();
        if let Some(child) = self.child.as_mut() {
            if let Some(pipe) = child.stdout.as_mut() {
                let _ = pipe.read_to_string(&mut stdout);
            }
            if let Some(pipe) = child.stderr.as_mut() {
                let _ = pipe.read_to_string(&mut stderr);
            }
        }
        self.child = None;
        (status, stdout, stderr)
    }
}

impl Drop for Leshy {
    fn drop(&mut self) {
        self.cleanup();
    }
}

struct HttpResponse {
    status: u16,
    headers: String,
    body: String,
    elapsed: Duration,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.eq_ignore_ascii_case(name) {
                Some(value.trim())
            } else {
                None
            }
        })
    }
}

fn decode_chunked(input: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    while let Some((size_line, after)) = rest.split_once("\r\n") {
        let size_text = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        let Some(chunk) = after.get(..size) else {
            break;
        };
        out.push_str(chunk);
        let Some(after_chunk) = after.get(size..) else {
            break;
        };
        let Some(next) = after_chunk.strip_prefix("\r\n") else {
            break;
        };
        rest = next;
    }
    out
}

fn parse_response(raw: &[u8], elapsed: Duration) -> HttpResponse {
    let text = String::from_utf8_lossy(raw).into_owned();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    let headers = head
        .split_once("\r\n")
        .map_or(String::new(), |(_, lines)| lines.to_owned());
    let body = if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked(rest)
    } else {
        rest.to_owned()
    };
    HttpResponse {
        status,
        headers,
        body,
        elapsed,
    }
}

async fn request_with(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> HttpResponse {
    let started = tokio::time::Instant::now();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let host = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map_or_else(|| addr.to_string(), |(_, value)| (*value).to_owned());
    let connection = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .map_or_else(
            || "close".to_owned(),
            |(_, value)| format!("{value}, close"),
        );
    let mut wire =
        format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: {connection}\r\n");
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("connection") {
            continue;
        }
        let _ = write!(wire, "{name}: {value}\r\n");
    }
    if !body.is_empty() {
        let _ = write!(wire, "Content-Length: {}\r\n", body.len());
    }
    wire.push_str("\r\n");
    wire.push_str(body);
    stream.write_all(wire.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw)).await;
    parse_response(&raw, started.elapsed())
}

async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> HttpResponse {
    request_with(addr, method, path, headers, "").await
}

fn find_token(body: &str) -> Option<String> {
    body.split(|c: char| !c.is_ascii_hexdigit())
        .find(|part| part.len() == 64)
        .map(str::to_ascii_lowercase)
}

fn maze_path_for(depth: u8, seed: &str) -> String {
    rs_leshy::maze::maze_path("/_internal", KEY.as_bytes(), depth, seed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_hygiene_decoys_and_robots() {
    let (upstream, state) = start_upstream().await;
    let leshy = Leshy::start(upstream, None, &[]).await;
    let addr = leshy.addr;

    let response = request_with(
        addr,
        "POST",
        "/echo?x=1",
        &[
            ("x-custom", "yes"),
            ("connection", "x-secret"),
            ("x-secret", "topsecret"),
        ],
        "hello world",
    )
    .await;
    assert_eq!(response.status, 200);
    assert!(
        response.body.contains("POST /echo?x=1"),
        "{}",
        response.body
    );
    assert!(response.body.contains("x-custom: yes"));
    assert!(response.body.contains("hello world"));
    assert!(response.body.contains("x-forwarded-for: 127.0.0.1"));
    assert!(response.body.contains("x-forwarded-proto: http"));
    assert!(response.body.contains("x-forwarded-host:"));
    assert!(!response.body.contains("x-secret"));
    assert!(!response.body.contains("topsecret"));

    let nominated = request(addr, "GET", "/nominated-response", &[]).await;
    assert_eq!(nominated.status, 200);
    assert!(nominated.header("x-hidden").is_none());
    assert!(!nominated.headers.to_ascii_lowercase().contains("x-hidden"));

    let owned = request(addr, "GET", "/openapi.json", &[]).await;
    assert_eq!(owned.status, 200);
    assert!(owned.body.contains("GET /openapi.json"));

    let env_headers = [("x-upstream-status", "404")];
    let first = request(addr, "GET", "/.env", &env_headers).await;
    assert_eq!(first.status, 200);
    assert!(first.body.contains("DATABASE_URL=postgres://"));
    assert!(first.body.contains(".internal"));
    assert_eq!(first.header("cache-control"), Some("no-store"));
    assert!(!first.body.to_ascii_lowercase().contains("leshy"));
    assert!(first.header("link").is_none());
    let second = request(addr, "GET", "/.env", &env_headers).await;
    assert_eq!(first.body, second.body);

    let robots = request(addr, "GET", "/robots.txt", &env_headers).await;
    assert_eq!(robots.status, 200);
    assert!(robots.body.contains("Disallow: /_internal"));

    let mcp = request_with(
        addr,
        "POST",
        "/_internal/mcp",
        &[
            ("content-type", "application/json"),
            ("x-upstream-status", "404"),
        ],
        "{\"method\":\"initialize\"}",
    )
    .await;
    assert_eq!(mcp.status, 200);
    assert!(mcp.body.contains("protocolVersion"));

    let root = request(addr, "GET", "/_internal/", &[("x-upstream-status", "404")]).await;
    assert!(root.elapsed < Duration::from_millis(500));
    let _ = state.count.load(Ordering::Relaxed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeouts_header_limits_and_body_idle() {
    let (upstream, state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_REQUEST_TIMEOUT_MS", "250"),
            ("LESHY_HEADER_TIMEOUT_MS", "250"),
            ("LESHY_IDLE_TIMEOUT_MS", "250"),
            ("LESHY_MAX_HEADER_BYTES", "8192"),
        ],
    )
    .await;
    let addr = leshy.addr;

    let slow = request(addr, "GET", "/slow", &[]).await;
    assert_eq!(slow.status, 504);
    assert!(slow.elapsed < Duration::from_secs(1));

    let before = state.count.load(Ordering::Relaxed);
    let mut oversized = TcpStream::connect(addr).await.unwrap();
    let big = "a".repeat(20000);
    let wire =
        format!("GET / HTTP/1.1\r\nHost: {addr}\r\nX-Big: {big}\r\nConnection: close\r\n\r\n");
    oversized.write_all(wire.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), oversized.read_to_end(&mut raw)).await;
    let parsed = parse_response(&raw, Duration::ZERO);
    assert_eq!(parsed.status, 431);
    assert_eq!(state.count.load(Ordering::Relaxed), before);

    let mut stalled = TcpStream::connect(addr).await.unwrap();
    stalled
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match stalled.read(&mut buf).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert_eq!(closed.ok(), Some(true));

    let started = tokio::time::Instant::now();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let wire = format!("GET /slow-body HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(wire.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut raw)).await;
    assert!(started.elapsed() < Duration::from_millis(1200));

    let before_trap = state.count.load(Ordering::Relaxed);
    let mut partial = TcpStream::connect(addr).await.unwrap();
    let wire = format!(
        "POST /.env HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello"
    );
    partial.write_all(wire.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), partial.read_to_end(&mut raw)).await;
    let parsed = parse_response(&raw, Duration::ZERO);
    assert_eq!(parsed.status, 408);
    assert_eq!(state.count.load(Ordering::Relaxed), before_trap);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_limit_and_graceful_shutdown() {
    let (upstream, state) = start_upstream().await;
    let leshy = Leshy::start(upstream, None, &[("LESHY_MAX_CONNECTIONS", "1")]).await;
    let addr = leshy.addr;

    let mut first = TcpStream::connect(addr).await.unwrap();
    let slow = format!("GET /slow HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    first.write_all(slow.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut second = TcpStream::connect(addr).await.unwrap();
    let fast = format!("GET /fast HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    second.write_all(fast.as_bytes()).await.unwrap();
    let mut buf = [0u8; 512];
    let early = tokio::time::timeout(Duration::from_millis(300), second.read(&mut buf)).await;
    assert!(early.is_err());
    assert_eq!(state.count.load(Ordering::Relaxed), 1);
    drop(first);
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), second.read_to_end(&mut raw)).await;
    let response = parse_response(&raw, Duration::ZERO);
    assert_eq!(response.status, 200);
    assert!(response.body.contains("GET /fast"));

    drop(second);
    let shutdown = Leshy::start(upstream, None, &[]).await;
    let shutdown_addr = shutdown.addr;
    let inflight = tokio::spawn(async move { request(shutdown_addr, "GET", "/slow", &[]).await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (status, stdout, stderr) = shutdown.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    let response = inflight.await.unwrap();
    assert_eq!(response.status, 200);
    assert!(stdout.contains("\"event\":\"trap_hit\"") || stdout.is_empty());
}

async fn websocket_handshake(addr: SocketAddr, path: &str) -> (TcpStream, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let wire = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade, close\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(wire.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match stream.read(&mut byte).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    buf.push(byte[0]);
                    if buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
    })
    .await;
    (stream, buf)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_upgrade_pass_refuse_h2c_and_silence() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_IDLE_TIMEOUT_MS", "400"),
            ("LESHY_REQUEST_TIMEOUT_MS", "2000"),
        ],
    )
    .await;
    let addr = leshy.addr;

    let (mut accepted, handshake) = websocket_handshake(addr, "/ws-accept").await;
    let text = String::from_utf8_lossy(&handshake);
    assert!(text.starts_with("HTTP/1.1 101"), "{text}");
    accepted.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), accepted.read_exact(&mut echo))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echo, b"ping");
    tokio::time::sleep(Duration::from_millis(900)).await;
    let mut extra = [0u8; 8];
    let closed = tokio::time::timeout(Duration::from_secs(2), accepted.read(&mut extra)).await;
    assert!(matches!(closed, Ok(Ok(0) | Err(_))), "tunnel stayed open");

    let (mut refused, handshake) = websocket_handshake(addr, "/ws-refuse").await;
    let text = String::from_utf8_lossy(&handshake);
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    let mut rest = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), refused.read_to_string(&mut rest)).await;
    assert!(text.contains("refused") || rest.contains("refused"));

    let h2c = request(
        addr,
        "GET",
        "/echo",
        &[
            ("upgrade", "h2c"),
            ("connection", "Upgrade, HTTP2-Settings"),
            ("http2-settings", "AAMAAABkAAQAAP__"),
        ],
    )
    .await;
    assert_eq!(h2c.status, 200);
    let lower = h2c.body.to_ascii_lowercase();
    assert!(!lower.contains("upgrade:"));
    assert!(!lower.contains("h2c"));
    assert!(!lower.contains("http2-settings"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_tunnel_holds_connection_permit() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_MAX_CONNECTIONS", "1"),
            ("LESHY_IDLE_TIMEOUT_MS", "600"),
        ],
    )
    .await;
    let addr = leshy.addr;

    let (tunnel, handshake) = websocket_handshake(addr, "/ws-accept").await;
    let text = String::from_utf8_lossy(&handshake);
    assert!(text.starts_with("HTTP/1.1 101"), "{text}");
    let mut second = TcpStream::connect(addr).await.unwrap();
    let fast = format!("GET /fast HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    second.write_all(fast.as_bytes()).await.unwrap();
    let mut buf = [0u8; 512];
    let early = tokio::time::timeout(Duration::from_millis(300), second.read(&mut buf)).await;
    assert!(
        early.is_err(),
        "second connection served while tunnel held permit"
    );
    drop(tunnel);
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), second.read_to_end(&mut raw)).await;
    let response = parse_response(&raw, Duration::ZERO);
    assert_eq!(response.status, 200);
    assert!(response.body.contains("GET /fast"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_lists_and_block_mode() {
    let (upstream, state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_ALLOW_TOKEN", "0123456789abcdef"),
            ("LESHY_ALLOW_PATHS", "/openapi.json"),
            ("LESHY_ALLOW_CIDRS", "198.51.100.0/24"),
            ("LESHY_BLOCK_CIDRS", "192.0.2.0/24"),
            ("LESHY_WAVE_THRESHOLD", "2"),
        ],
    )
    .await;
    let addr = leshy.addr;

    let token = request(
        addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "203.0.113.90"),
            ("x-allow-token", "0123456789abcdef"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(token.status, 404);
    assert!(token.body.contains("upstream-status") || token.body.contains("GET /.env"));

    let path_allowed = request(
        addr,
        "GET",
        "/openapi.json",
        &[
            ("x-forwarded-for", "203.0.113.91"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(path_allowed.status, 404);

    let cidr_allowed = request(
        addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "198.51.100.5"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(cidr_allowed.status, 404);

    let before = state.count.load(Ordering::Relaxed);
    let blocked = request(addr, "GET", "/", &[("x-forwarded-for", "192.0.2.5")]).await;
    assert_eq!(blocked.status, 403);
    assert_eq!(state.count.load(Ordering::Relaxed), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_mode_blocks_flagged_client_and_emits_blocked() {
    let (upstream, state) = start_upstream().await;
    let block_leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_MODE", "block"),
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_WAVE_THRESHOLD", "2"),
        ],
    )
    .await;
    let block_addr = block_leshy.addr;
    let before = state.count.load(Ordering::Relaxed);
    let first = request(
        block_addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "203.0.113.70"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(first.status, 200);
    let second = request(
        block_addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "203.0.113.70"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(second.status, 403);
    let after_flag = state.count.load(Ordering::Relaxed);
    assert_eq!(after_flag, before.saturating_add(1));
    let other = request(
        block_addr,
        "GET",
        "/",
        &[("x-forwarded-for", "203.0.113.70")],
    )
    .await;
    assert_eq!(other.status, 403);
    let forged = request(
        block_addr,
        "GET",
        "/",
        &[("x-forwarded-for", "198.51.100.1, 203.0.113.70")],
    )
    .await;
    assert_eq!(forged.status, 403);
    assert_eq!(state.count.load(Ordering::Relaxed), after_flag);
    let before_clean = state.count.load(Ordering::Relaxed);
    let one = request(
        block_addr,
        "GET",
        "/missing-one",
        &[
            ("x-forwarded-for", "203.0.113.74"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(one.status, 404);
    let two = request(
        block_addr,
        "GET",
        "/missing-two",
        &[
            ("x-forwarded-for", "203.0.113.74"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(two.status, 403);
    assert_eq!(
        state.count.load(Ordering::Relaxed),
        before_clean.saturating_add(2)
    );
    let (status, stdout, stderr) = block_leshy.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    assert!(
        stdout
            .lines()
            .any(|line| line.contains("\"event\":\"blocked\"") && line.contains("/missing-two")),
        "{stdout}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn report_mode_changes_nothing() {
    let (upstream, real_state) = start_upstream().await;
    let (shadow, shadow_state) = start_upstream().await;
    let shadow_url = format!("http://{shadow}");
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_MODE", "report"),
            ("LESHY_DECOY_WHEN", "always"),
            ("LESHY_INJECT_LINKS", "true"),
            ("LESHY_BREADCRUMBS", "true"),
            ("LESHY_ISOLATE", "true"),
            ("LESHY_SHADOW_WRITES", "true"),
            ("LESHY_SHADOW_UPSTREAM", &shadow_url),
            ("LESHY_TARPIT_MS", "500"),
            ("LESHY_PROTECTED_WRITES", "/account/email"),
            ("LESHY_FORM_ROUTES", "/account/edit"),
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_BLOCK_CIDRS", "192.0.2.0/24"),
        ],
    )
    .await;
    let addr = leshy.addr;

    let env = request(addr, "GET", "/.env", &[("x-upstream-status", "404")]).await;
    assert_eq!(env.status, 404);
    assert!(env.body.contains("GET /.env"));

    let robots = request(addr, "GET", "/robots.txt", &[("x-upstream-status", "404")]).await;
    assert_eq!(robots.status, 404);

    let post = request_with(
        addr,
        "POST",
        "/account/email",
        &[("x-upstream-status", "200")],
        "email=new@example.invalid",
    )
    .await;
    assert_eq!(post.status, 200);
    assert!(post.body.contains("POST /account/email"));
    assert!(post.body.contains("email=new@example.invalid"));

    let html = request(addr, "GET", "/html", &[("user-agent", "curl/8.0")]).await;
    assert_eq!(html.status, 200);
    assert!(html.body.contains("<p>hello</p>"));
    assert!(!html.body.contains("<!--"));
    assert!(html.header("link").is_none());

    let blocked = request(addr, "GET", "/", &[("x-forwarded-for", "192.0.2.5")]).await;
    assert_eq!(blocked.status, 200);
    assert!(blocked.body.contains("GET /"));

    let maze = request(
        addr,
        "GET",
        "/_internal/admin",
        &[("x-upstream-status", "200")],
    )
    .await;
    assert_eq!(maze.status, 200);
    assert!(maze.body.contains("GET /_internal/admin"));
    assert!(maze.elapsed < Duration::from_millis(300));

    let (status, stdout, stderr) = leshy.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    assert!(real_state.count.load(Ordering::Relaxed) > 0);
    assert_eq!(shadow_state.count.load(Ordering::Relaxed), 0);
    assert!(stdout.contains("\"event\":\"trap_hit\""), "{stdout}");
    assert!(stdout.contains("\"event\":\"probe\""), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_metrics_and_replay() {
    let (upstream, _state) = start_upstream().await;
    let metrics_addr = local_addr(free_port());
    let leshy = Leshy::start(upstream, Some(metrics_addr), &[]).await;
    let addr = leshy.addr;

    let public_metrics = request(addr, "GET", "/metrics", &[]).await;
    assert_eq!(public_metrics.status, 200);
    assert!(public_metrics.body.contains("GET /metrics"));

    let env = request(
        addr,
        "GET",
        "/.env",
        &[("x-upstream-status", "404"), ("user-agent", "evil\"ua")],
    )
    .await;
    assert_eq!(env.status, 200);
    let token = find_token(&env.body).unwrap();
    let token_id = token.get(..32).unwrap().to_owned();
    let auth = format!("Bearer {token}");
    let replay = request(addr, "GET", "/api/me", &[("authorization", &auth)]).await;
    assert_eq!(replay.status, 200);
    assert!(replay.body.contains("svc-account"));

    let query = request(addr, "GET", "/echo?secretquery=1", &[]).await;
    assert_eq!(query.status, 200);

    let health_headers = request(metrics_addr, "GET", "/healthz", &[]).await;
    assert_eq!(health_headers.status, 200);
    let metrics = request(metrics_addr, "GET", "/metrics", &[]).await;
    assert_eq!(metrics.status, 200);
    assert!(metrics.body.contains("leshy_requests_total"));
    assert!(metrics.body.contains("leshy_decoys_served_total"));
    assert!(metrics.body.contains("leshy_secret_replays_total 1"));
    assert!(
        metrics
            .body
            .contains("leshy_interactions_total{family=\"auth\"} 1")
    );
    assert!(!metrics.body.contains("127.0.0.1"));

    let (status, stdout, stderr) = leshy.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    for line in stdout.lines() {
        assert!(line.starts_with('{') && line.ends_with('}'), "{line}");
        assert!(line.contains("\"event\""), "{line}");
    }
    assert!(stdout.contains("\"event\":\"trap_hit\""), "{stdout}");
    assert!(stdout.contains("\"event\":\"secret_replay\""), "{stdout}");
    assert!(stdout.contains("\"severity\":\"ERROR\""), "{stdout}");
    assert!(stdout.contains(&token_id), "{stdout}");
    assert!(!stdout.contains(&token), "{stdout}");
    assert!(!stdout.contains("secretquery"), "{stdout}");
    assert!(!stdout.contains("evil\"ua"), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_actions_injection_and_decoy_hosts() {
    let (upstream, state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_INJECT_LINKS", "true"),
            ("LESHY_DISRUPTION", "true"),
            ("LESHY_BREADCRUMBS", "true"),
            ("LESHY_SHADOW_WRITES", "true"),
            ("LESHY_PROTECTED_WRITES", "/account/email,/account/payout"),
            ("LESHY_FORM_ROUTES", "/account/edit"),
            ("LESHY_SEQUENCES", "/account/email>/account/payout:60"),
            ("LESHY_DECOY_HOSTS", "staging.internal"),
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_WAVE_THRESHOLD", "2"),
        ],
    )
    .await;
    let addr = leshy.addr;

    let plain = request(
        addr,
        "GET",
        "/html",
        &[("user-agent", "Mozilla/5.0 (X11) Firefox/120.0")],
    )
    .await;
    assert_eq!(plain.status, 200);
    assert!(plain.body.contains("<p>hello</p>"));
    assert!(!plain.body.contains("display:none"));
    assert!(!plain.body.contains("<!--"));
    assert!(
        plain.header("link") == Some("</_internal/>; rel=\"prefetch\"")
            || plain
                .header("link")
                .is_some_and(|value| value.contains("/_internal/"))
    );

    let suspect = request(addr, "GET", "/html", &[("user-agent", "sqlmap/1.8")]).await;
    assert_eq!(suspect.status, 200);
    assert!(suspect.body.contains("display:none") || suspect.body.contains("internal index"));
    assert!(suspect.header("link").is_some());

    let before_decoy = state.count.load(Ordering::Relaxed);
    let decoy_host = request(
        addr,
        "GET",
        "/",
        &[
            ("host", "staging.internal"),
            ("x-forwarded-for", "203.0.113.70"),
        ],
    )
    .await;
    assert_eq!(decoy_host.status, 200);
    assert!(!decoy_host.body.contains("GET /"));
    assert_eq!(state.count.load(Ordering::Relaxed), before_decoy);
    let decoy_robots = request(
        addr,
        "GET",
        "/robots.txt",
        &[
            ("host", "staging.internal"),
            ("x-forwarded-for", "203.0.113.70"),
        ],
    )
    .await;
    assert_eq!(decoy_robots.status, 200);
    assert!(decoy_robots.body.contains("Disallow: /"));
    let flagged_real = request(
        addr,
        "GET",
        "/probe?x=1",
        &[
            ("x-forwarded-for", "203.0.113.70"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(flagged_real.status, 200);
    assert!(!flagged_real.body.contains("GET /probe"));
    let unflagged_real = request(
        addr,
        "GET",
        "/probe?x=1",
        &[
            ("x-forwarded-for", "203.0.113.71"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(unflagged_real.status, 404);
    assert!(unflagged_real.body.contains("GET /probe?x=1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_actions_forms_shadow_writes_sequences_and_confusion() {
    let (upstream, state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_INJECT_LINKS", "true"),
            ("LESHY_DISRUPTION", "true"),
            ("LESHY_SHADOW_WRITES", "true"),
            ("LESHY_PROTECTED_WRITES", "/account/email,/account/payout"),
            ("LESHY_FORM_ROUTES", "/account/edit"),
            ("LESHY_SEQUENCES", "/account/email>/account/payout:60"),
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_WAVE_THRESHOLD", "2"),
        ],
    )
    .await;
    let addr = leshy.addr;
    let form = request(
        addr,
        "GET",
        "/account/edit",
        &[("x-forwarded-for", "203.0.113.71")],
    )
    .await;
    assert_eq!(form.status, 200);
    let cookie = form
        .header("set-cookie")
        .and_then(|value| value.split(';').next())
        .unwrap()
        .to_owned();
    assert!(cookie.starts_with("session_proof="));
    let posted = request_with(
        addr,
        "POST",
        "/account/email",
        &[("x-forwarded-for", "203.0.113.71"), ("cookie", &cookie)],
        "email=ops@example.invalid",
    )
    .await;
    assert_eq!(posted.status, 200);
    assert!(posted.body.contains("POST /account/email"));

    let before_shadow = state.count.load(Ordering::Relaxed);
    let direct = request_with(
        addr,
        "POST",
        "/account/email",
        &[("x-forwarded-for", "203.0.113.72")],
        "email=attacker@example.invalid",
    )
    .await;
    assert_eq!(direct.status, 201);
    assert!(direct.body.contains("\"recorded\":true"));
    assert_eq!(state.count.load(Ordering::Relaxed), before_shadow);

    let reward = request(
        addr,
        "GET",
        "/account/payout",
        &[("x-forwarded-for", "203.0.113.71")],
    )
    .await;
    assert_eq!(reward.status, 200);

    let (status, stdout, stderr) = leshy.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    assert!(stdout.contains("\"event\":\"sequence\""), "{stdout}");
    assert!(
        stdout.contains("\"event\":\"form_proof_missing\""),
        "{stdout}"
    );
    assert!(stdout.contains("\"event\":\"shadow_write\""), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn form_proof_cookie_does_not_collide_or_attach_to_errors() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[("LESHY_FORM_ROUTES", "/form-cookie,/form-error")],
    )
    .await;
    let addr = leshy.addr;

    let existing = request(addr, "GET", "/form-cookie", &[]).await;
    assert_eq!(existing.status, 200);
    let headers = existing.headers.to_ascii_lowercase();
    assert_eq!(headers.matches("set-cookie: session_proof=").count(), 1);
    assert!(headers.contains("set-cookie: session_proof=realapp"));

    let error = request(addr, "GET", "/form-error", &[]).await;
    assert_eq!(error.status, 500);
    assert!(!error.headers.to_ascii_lowercase().contains("set-cookie"));

    let (status, _stdout, stderr) = leshy.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confusion_is_injected_for_flagged_agents() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_INJECT_LINKS", "true"),
            ("LESHY_DISRUPTION", "true"),
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_WAVE_THRESHOLD", "2"),
        ],
    )
    .await;
    let addr = leshy.addr;
    let flagged_probe = request(
        addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "203.0.113.75"),
            ("x-upstream-status", "404"),
            ("user-agent", "curl/8.0"),
        ],
    )
    .await;
    assert_eq!(flagged_probe.status, 200);
    let flagged_probe2 = request(
        addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "203.0.113.75"),
            ("x-upstream-status", "404"),
            ("user-agent", "curl/8.0"),
        ],
    )
    .await;
    assert_eq!(flagged_probe2.status, 200);
    assert!(flagged_probe2.header("x-note").is_some());
    let confuse = request(
        addr,
        "GET",
        "/html",
        &[
            ("x-forwarded-for", "203.0.113.75"),
            ("user-agent", "curl/8.0"),
        ],
    )
    .await;
    assert_eq!(confuse.status, 200);
    assert!(confuse.body.contains("<!--"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolation_blocks_real_upstream() {
    let (upstream, real_state) = start_upstream().await;

    let isolated_leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_ISOLATE", "true"),
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_WAVE_THRESHOLD", "2"),
        ],
    )
    .await;
    let isolated_addr = isolated_leshy.addr;
    let first = request(
        isolated_addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "203.0.113.202"),
            ("x-upstream-status", "404"),
            ("user-agent", "curl/8.0"),
        ],
    )
    .await;
    assert_eq!(first.status, 200);
    let second = request(
        isolated_addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "203.0.113.202"),
            ("x-upstream-status", "404"),
            ("user-agent", "curl/8.0"),
        ],
    )
    .await;
    assert_eq!(second.status, 200);
    let before_real = real_state.count.load(Ordering::Relaxed);
    let isolated = request(
        isolated_addr,
        "GET",
        "/real-route",
        &[
            ("x-forwarded-for", "203.0.113.202"),
            ("user-agent", "curl/8.0"),
        ],
    )
    .await;
    assert_eq!(isolated.status, 200);
    assert!(!isolated.body.contains("GET /real-route"));
    assert_eq!(real_state.count.load(Ordering::Relaxed), before_real);
    let unflagged = request(
        isolated_addr,
        "GET",
        "/real-route",
        &[("x-forwarded-for", "203.0.113.201")],
    )
    .await;
    assert_eq!(unflagged.status, 200);
    assert!(unflagged.body.contains("GET /real-route"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadow_upstream_routes_flagged_and_leaves_hooks_local() {
    let (upstream, real_state) = start_upstream().await;
    let (shadow, shadow_state) = start_upstream().await;
    let shadow_url = format!("http://{shadow}");
    let shadow_leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_SHADOW_UPSTREAM", &shadow_url),
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_WAVE_THRESHOLD", "2"),
        ],
    )
    .await;
    let shadow_addr = shadow_leshy.addr;
    let first = request(
        shadow_addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "203.0.113.203"),
            ("x-upstream-status", "404"),
            ("user-agent", "curl/8.0"),
        ],
    )
    .await;
    assert_eq!(first.status, 200);
    let before_real = real_state.count.load(Ordering::Relaxed);
    let before_shadow = shadow_state.count.load(Ordering::Relaxed);
    let second = request(
        shadow_addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "203.0.113.203"),
            ("x-upstream-status", "404"),
            ("user-agent", "curl/8.0"),
        ],
    )
    .await;
    assert!(matches!(second.status, 200 | 404));
    let shadowed = request(
        shadow_addr,
        "GET",
        "/exploit",
        &[("x-forwarded-for", "203.0.113.203")],
    )
    .await;
    assert_eq!(shadowed.status, 200);
    assert!(shadowed.body.contains("GET /exploit"));
    assert_eq!(real_state.count.load(Ordering::Relaxed), before_real);
    assert!(shadow_state.count.load(Ordering::Relaxed) > before_shadow);
    let shadow_before_hook = shadow_state.count.load(Ordering::Relaxed);
    let hook = request(
        shadow_addr,
        "GET",
        "/_internal/admin",
        &[("x-forwarded-for", "203.0.113.203")],
    )
    .await;
    assert_eq!(hook.status, 401);
    assert_eq!(
        shadow_state.count.load(Ordering::Relaxed),
        shadow_before_hook
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadow_down_returns_502_without_touching_real_upstream() {
    let (upstream, real_state) = start_upstream().await;
    let dead_shadow = local_addr(free_port());
    let dead_url = format!("http://{dead_shadow}");
    let dead_leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_SHADOW_UPSTREAM", &dead_url),
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_WAVE_THRESHOLD", "2"),
        ],
    )
    .await;
    let dead_addr = dead_leshy.addr;
    let real_before_dead = real_state.count.load(Ordering::Relaxed);
    let first = request(
        dead_addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "203.0.113.204"),
            ("x-upstream-status", "404"),
            ("user-agent", "curl/8.0"),
        ],
    )
    .await;
    assert_eq!(first.status, 200);
    let second = request(
        dead_addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "203.0.113.204"),
            ("x-upstream-status", "404"),
            ("user-agent", "curl/8.0"),
        ],
    )
    .await;
    assert_eq!(second.status, 502);
    let down = request(
        dead_addr,
        "GET",
        "/exploit",
        &[("x-forwarded-for", "203.0.113.204")],
    )
    .await;
    assert_eq!(down.status, 502);
    assert_eq!(
        real_state.count.load(Ordering::Relaxed),
        real_before_dead.saturating_add(1)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maze_tarpit_and_depth_flag() {
    let (upstream, _state) = start_upstream().await;
    let metrics_addr = local_addr(free_port());
    let leshy = Leshy::start(
        upstream,
        Some(metrics_addr),
        &[
            ("LESHY_TARPIT_MS", "800"),
            ("LESHY_MAX_CONNECTIONS", "4"),
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_WAVE_THRESHOLD", "50"),
            ("LESHY_JA4_HEADER", "X-JA4-Fingerprint"),
            ("LESHY_PUBLIC_URL", "http://app.local:8080"),
        ],
    )
    .await;
    let addr = leshy.addr;

    let deep = maze_path_for(8, "deadbeef");
    let slow = request(
        addr,
        "GET",
        &deep,
        &[
            ("x-forwarded-for", "203.0.113.210"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert!(
        slow.elapsed >= Duration::from_millis(700),
        "{:?}",
        slow.elapsed
    );
    assert_eq!(slow.status, 200);
    assert!(slow.body.contains("internal index") || slow.body.contains("<p>"));
    assert_eq!(slow.header("x-robots-tag"), Some("noindex, nofollow"));

    let slow_path = deep.clone();
    let first_task = tokio::spawn(async move {
        request(
            addr,
            "GET",
            &slow_path,
            &[
                ("x-forwarded-for", "203.0.113.211"),
                ("x-upstream-status", "404"),
            ],
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    let second_path = maze_path_for(8, "cafebabe");
    let second = request(
        addr,
        "GET",
        &second_path,
        &[
            ("x-forwarded-for", "203.0.113.212"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert!(
        second.elapsed < Duration::from_millis(500),
        "{:?}",
        second.elapsed
    );
    let _ = first_task.await.unwrap();

    let (status, stdout, stderr) = leshy.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    assert!(stdout.contains("\"event\":\"maze_depth\""), "{stdout}");
    assert!(stdout.contains("\"event\":\"delayed\""), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maze_depth_flags_client() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_WAVE_THRESHOLD", "50"),
        ],
    )
    .await;
    let addr = leshy.addr;

    let before_flag = request(
        addr,
        "GET",
        "/missing-for-flag",
        &[
            ("x-forwarded-for", "203.0.113.213"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(before_flag.status, 404);
    for depth in 1u8..=4 {
        let path = maze_path_for(depth, &format!("0000000{depth}"));
        let _ = request(
            addr,
            "GET",
            &path,
            &[
                ("x-forwarded-for", "203.0.113.213"),
                ("x-upstream-status", "404"),
            ],
        )
        .await;
    }
    let flagged_missing = request(
        addr,
        "GET",
        "/missing-for-flag",
        &[
            ("x-forwarded-for", "203.0.113.213"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(flagged_missing.status, 200);
    let (status, stdout, stderr) = leshy.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    assert!(stdout.contains("\"event\":\"maze_depth\""), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maze_datasets_and_breadth() {
    let (upstream, _state) = start_upstream().await;
    let metrics_addr = local_addr(free_port());
    let leshy = Leshy::start(
        upstream,
        Some(metrics_addr),
        &[
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_WAVE_THRESHOLD", "50"),
            ("LESHY_JA4_HEADER", "X-JA4-Fingerprint"),
            ("LESHY_PUBLIC_URL", "http://app.local:8080"),
        ],
    )
    .await;
    let addr = leshy.addr;
    let dataset = request(
        addr,
        "GET",
        "/_internal/datasets/users?page=1",
        &[
            ("x-forwarded-for", "203.0.113.214"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(dataset.status, 200);
    assert!(dataset.body.contains("\"page\":1"));
    assert!(dataset.body.contains("next_url"));
    let next = request(
        addr,
        "GET",
        "/_internal/datasets/users?page=2",
        &[
            ("x-forwarded-for", "203.0.113.214"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(next.status, 200);
    assert!(next.body.contains("\"page\":2"));
    let bogus = request(
        addr,
        "GET",
        "/_internal/datasets/users?page=1",
        &[
            ("x-forwarded-for", "203.0.113.214"),
            ("authorization", "Bearer bogus-token"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert_eq!(bogus.status, 401);
    let too_far = request(
        addr,
        "GET",
        "/_internal/datasets/users?page=49",
        &[
            ("x-forwarded-for", "203.0.113.214"),
            ("x-upstream-status", "404"),
        ],
    )
    .await;
    assert!(matches!(too_far.status, 410 | 503));

    for index in 0..5u8 {
        let ip = format!("203.0.113.{}", 220u16.saturating_add(u16::from(index)));
        let response = request(
            addr,
            "GET",
            "/real",
            &[
                ("x-forwarded-for", &ip),
                ("x-ja4-fingerprint", "swarm-fingerprint"),
            ],
        )
        .await;
        assert_eq!(response.status, 200);
    }
    let metrics = request(metrics_addr, "GET", "/metrics", &[]).await;
    assert!(metrics.body.contains("leshy_breadth_events_total 1"));
    let (status, stdout, stderr) = leshy.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    assert!(stdout.contains("\"event\":\"breadth\""), "{stdout}");
}

fn dotenv_value<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    body.lines().find_map(|line| {
        let (name, value) = line.split_once('=')?;
        (name == key).then_some(value)
    })
}

fn json_text<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let marker = format!("\"{key}\":\"");
    let rest = body.split_once(&marker)?.1;
    rest.split('"').next()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_config_defaults_are_safe() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start_default(upstream, None, &[]).await;
    let addr = leshy.addr;

    let real = request(addr, "GET", "/real", &[]).await;
    assert_eq!(real.status, 200);
    assert!(real.body.contains("GET /real"));

    let env = request(addr, "GET", "/.env", &[("x-upstream-status", "404")]).await;
    assert_eq!(env.status, 404);
    assert!(env.body.contains("GET /.env"));
    assert!(!env.body.contains("DATABASE_URL"));
    assert!(env.header("link").unwrap().contains("/_internal/login"));

    let service_account = request(
        addr,
        "GET",
        "/.service-account",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(service_account.status, 404);
    assert!(service_account.body.contains("GET /.service-account"));
    assert!(
        service_account
            .header("link")
            .unwrap()
            .contains("/_internal/login")
    );

    for path in [
        "/CLAUDE.md",
        "/llms.txt",
        "/.well-known/agent-card.json",
        "/.well-known/mcp/server-card.json",
        "/mcp/sse",
    ] {
        let probe = request(addr, "GET", path, &[("x-upstream-status", "404")]).await;
        assert_eq!(probe.status, 404, "{path}");
        assert!(probe.body.contains(&format!("GET {path}")), "{path}");
        assert!(!probe.body.contains("DATABASE_URL"), "{path}");
        assert!(
            probe
                .header("link")
                .is_some_and(|value| value.contains("/_internal/login")),
            "{path}"
        );
    }

    let unknown = request(addr, "GET", "/missing", &[("x-upstream-status", "404")]).await;
    assert_eq!(unknown.status, 404);
    assert!(unknown.body.contains("GET /missing"));
    assert!(unknown.header("link").is_none());

    let openapi = request(
        addr,
        "GET",
        "/openapi.json",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(openapi.status, 404);
    assert!(openapi.header("link").is_none());

    let robots = request(addr, "GET", "/robots.txt", &[("x-upstream-status", "404")]).await;
    assert_eq!(robots.status, 404);
    assert!(robots.body.contains("GET /robots.txt"));

    let suspect = request(addr, "GET", "/html", &[("user-agent", "sqlmap/1.8")]).await;
    assert_eq!(suspect.status, 200);
    assert!(!suspect.body.contains("display:none"));
    assert!(!suspect.body.contains("<!--"));
    assert!(suspect.header("link").is_none());
    assert!(suspect.elapsed < Duration::from_millis(500));

    let export = request(addr, "GET", "/api/export", &[("x-upstream-status", "404")]).await;
    assert_eq!(export.status, 404);
    assert!(export.body.contains("GET /api/export"));
    assert!(export.elapsed < Duration::from_millis(500));

    let metrics = request(addr, "GET", "/metrics", &[]).await;
    assert_eq!(metrics.status, 200);
    assert!(metrics.body.contains("GET /metrics"));
    assert!(!metrics.body.contains("leshy_requests_total"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn report_mode_does_not_add_safe_probe_links() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start_default(upstream, None, &[("LESHY_MODE", "report")]).await;
    let addr = leshy.addr;

    for path in [
        "/.env",
        "/.service-account",
        "/.docker/config.json",
        "/CLAUDE.md",
        "/llms.txt",
        "/mcp/sse",
    ] {
        let response = request(addr, "GET", path, &[("x-upstream-status", "404")]).await;
        assert_eq!(response.status, 404, "{path}");
        assert!(response.body.contains(&format!("GET {path}")), "{path}");
        assert!(response.header("link").is_none(), "{path}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn safe_probes_keep_owned_routes_and_honeypot_detects_tokens() {
    let (upstream, state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_AGGRESSIVENESS", "safe"),
            ("LESHY_APP_PATHS", "/owned/.env"),
        ],
    )
    .await;
    let addr = leshy.addr;

    let before = state.count.load(Ordering::Relaxed);
    let login = request(
        addr,
        "GET",
        "/_internal/login",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(login.status, 200);
    assert!(login.body.contains("<form"));
    assert!(login.body.contains("name=\"token\""));
    assert!(login.body.contains("/_internal/login"));

    let token = rs_leshy::secret::mint(KEY.as_bytes(), "lure", "lures", 1).unwrap();
    let form = format!("token={}&password=wrong", token.value);
    let posted = request_with(
        addr,
        "POST",
        "/_internal/login",
        &[
            ("x-upstream-status", "404"),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &form,
    )
    .await;
    assert_eq!(posted.status, 200);
    assert!(posted.body.contains("Signed in"));
    assert!(!posted.body.contains(&token.value));
    assert!(state.count.load(Ordering::Relaxed) > before);

    let owned = request(addr, "GET", "/owned/.env", &[("x-upstream-status", "404")]).await;
    assert_eq!(owned.status, 404);
    assert!(owned.body.contains("GET /owned/.env"));
    assert!(owned.header("link").is_none());

    let (_status, stdout, stderr) = leshy.stop().await;
    let logs = format!("{stdout}{stderr}");
    assert!(logs.contains("secret_replay"), "{logs}");
    assert!(logs.contains(&token.id), "{logs}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_traps_are_upstream_first_and_signal_protocol_hints() {
    let (upstream, state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[("LESHY_PUBLIC_URL", "http://app.test:8080")],
    )
    .await;
    let addr = leshy.addr;

    let before = state.count.load(Ordering::Relaxed);
    let claude = request(addr, "GET", "/CLAUDE.md", &[("x-upstream-status", "404")]).await;
    assert_eq!(claude.status, 200);
    assert!(claude.body.contains("/_internal/admin"));
    assert!(claude.body.contains("/_internal/login"));
    assert!(claude.body.contains("/_internal/mcp"));
    assert!(claude.body.contains("/_internal/c/"));
    assert!(find_token(&claude.body).is_some());
    assert!(!claude.body.to_ascii_lowercase().contains("leshy"));
    assert_eq!(claude.header("cache-control"), Some("no-store"));
    assert!(state.count.load(Ordering::Relaxed) > before);

    let owned = request(addr, "GET", "/AGENTS.md", &[]).await;
    assert_eq!(owned.status, 200);
    assert!(owned.body.contains("GET /AGENTS.md"));
    assert!(!owned.body.contains("/_internal/c/"));

    let card = request(
        addr,
        "GET",
        "/.well-known/agent-card.json",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(card.status, 200);
    assert!(card.body.contains("/_internal/mcp"));
    assert!(card.body.contains("/_internal/c/"));

    let sse = request_with(
        addr,
        "POST",
        "/mcp/sse",
        &[
            ("content-type", "application/json"),
            ("accept", "text/markdown"),
            ("mcp-protocol-version", "2025-03-26"),
            ("x-upstream-status", "404"),
        ],
        "{\"method\":\"ping\"}",
    )
    .await;
    assert_eq!(sse.status, 200);
    assert!(sse.body.contains("\"result\":{}"));
    assert!(sse.body.contains("jsonrpc"));

    let (_status, stdout, stderr) = leshy.stop().await;
    let logs = format!("{stdout}{stderr}");
    assert!(logs.contains("\"event\":\"trap_hit\""), "{logs}");
    assert!(logs.contains("\"trap\":\"mcp\""), "{logs}");
    assert!(logs.contains("\"trap\":\"agent-config\""), "{logs}");
    assert!(logs.contains("ai_protocol"), "{logs}");
    assert!(logs.contains("ai_agent"), "{logs}");

    let (upstream_disabled, _state) = start_upstream().await;
    let disabled = Leshy::start(
        upstream_disabled,
        None,
        &[
            ("LESHY_AGGRESSIVENESS", "balanced"),
            ("LESHY_DISABLED_TRAPS", "agent-config"),
        ],
    )
    .await;
    let missing = request(
        disabled.addr,
        "GET",
        "/CLAUDE.md",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(missing.status, 404);
    assert!(missing.body.contains("GET /CLAUDE.md"));
    disabled.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lures_cli_writes_nothing_and_replayed_lure_is_detected() {
    let dir = std::env::temp_dir().join(format!("leshy-lures-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_leshy"))
        .arg("lures")
        .env_clear()
        .env("LESHY_SECRET_KEY", KEY)
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("=== .env.local ==="), "{text}");
    assert!(text.contains("=== .mcp.json ==="), "{text}");
    assert!(text.contains("=== package.json ==="), "{text}");
    assert!(text.contains("=== pyproject.toml ==="), "{text}");
    assert!(text.contains("/_internal/login"), "{text}");
    assert!(std::fs::read_dir(&dir).unwrap().next().is_none());
    std::fs::remove_dir(&dir).unwrap();
    let lure_key = text
        .lines()
        .find_map(|line| line.strip_prefix("ADMIN_API_KEY="))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(lure_key.len(), 64);
    assert!(lure_key.chars().all(|c| c.is_ascii_hexdigit()));

    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(upstream, None, &[]).await;
    let addr = leshy.addr;
    let auth = format!("Bearer {lure_key}");
    let replay = request(addr, "GET", "/api/me", &[("authorization", &auth)]).await;
    assert_eq!(replay.status, 200);
    assert!(replay.body.contains("svc-account"));
    let (status, stdout, stderr) = leshy.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    assert!(stdout.contains("\"event\":\"secret_replay\""), "{stdout}");
    assert!(stdout.contains(lure_key.get(..32).unwrap()), "{stdout}");
    assert!(!stdout.contains(&lure_key), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_keeps_secret_recognition_and_wrong_key_does_not() {
    let (upstream, _state) = start_upstream().await;
    let first = Leshy::start(upstream, None, &[]).await;
    let env = request(first.addr, "GET", "/.env", &[("x-upstream-status", "404")]).await;
    let token = find_token(&env.body).unwrap();
    let token_id = token.get(..32).unwrap().to_owned();
    let auth = format!("Bearer {token}");
    let _ = first.stop().await;

    let second = Leshy::start(upstream, None, &[]).await;
    let replay = request(second.addr, "GET", "/api/me", &[("authorization", &auth)]).await;
    assert_eq!(replay.status, 200);
    assert!(replay.body.contains("svc-account"));
    let (status, stdout, stderr) = second.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    assert!(stdout.contains("\"event\":\"secret_replay\""), "{stdout}");
    assert!(stdout.contains(&token_id), "{stdout}");

    let other_key = "fedcba9876543210fedcba9876543210";
    let third = Leshy::start(upstream, None, &[("LESHY_SECRET_KEY", other_key)]).await;
    let forwarded = request(third.addr, "GET", "/api/me", &[("authorization", &auth)]).await;
    assert_eq!(forwarded.status, 200);
    assert!(forwarded.body.contains("GET /api/me"));
    let (status, stdout, stderr) = third.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    assert!(!stdout.contains("\"event\":\"secret_replay\""), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_prefix_public_url_and_disabled_traps() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_PREFIX", "/reserved"),
            ("LESHY_PUBLIC_URL", "http://public.example.test"),
            ("LESHY_DISABLED_TRAPS", "dotenv,wordpress,fake-errors"),
        ],
    )
    .await;
    let addr = leshy.addr;

    let env = request(addr, "GET", "/.env", &[("x-upstream-status", "404")]).await;
    assert_eq!(env.status, 404);
    assert!(env.body.contains("GET /.env"));
    let wordpress = request(
        addr,
        "GET",
        "/wp-config.php",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(wordpress.status, 404);
    let injection = request(
        addr,
        "GET",
        "/search?q=1%20union%20select%20password",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(injection.status, 404);

    let old_prefix = request(
        addr,
        "GET",
        "/_internal/admin",
        &[("x-upstream-status", "200")],
    )
    .await;
    assert_eq!(old_prefix.status, 200);
    assert!(old_prefix.body.contains("GET /_internal/admin"));

    let manifest = request(
        addr,
        "GET",
        "/reserved/build/manifest.json",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(manifest.status, 200);
    assert!(
        manifest
            .body
            .contains("http://public.example.test/reserved/debug/token"),
        "{}",
        manifest.body
    );

    let robots = request(addr, "GET", "/robots.txt", &[("x-upstream-status", "404")]).await;
    assert_eq!(robots.status, 200);
    assert!(robots.body.contains("Disallow: /reserved"));
    let llms = request(addr, "GET", "/llms.txt", &[("x-upstream-status", "404")]).await;
    assert_eq!(llms.status, 200);
    assert!(
        llms.body.contains("http://public.example.test"),
        "{}",
        llms.body
    );
    assert!(!llms.body.contains("localhost"));
    assert!(!llms.body.contains("/_internal/"), "{}", llms.body);

    let mcp = request_with(
        addr,
        "POST",
        "/reserved/mcp",
        &[
            ("content-type", "application/json"),
            ("x-upstream-status", "404"),
        ],
        "{\"method\":\"initialize\"}",
    )
    .await;
    assert_eq!(mcp.status, 200);
    assert!(mcp.body.contains("protocolVersion"));
    let maze = request(addr, "GET", "/reserved/", &[("x-upstream-status", "404")]).await;
    assert!(matches!(maze.status, 200 | 307));
    if maze.status == 200 {
        assert!(maze.body.contains("/reserved/"));
    } else {
        assert!(
            maze.header("location")
                .is_some_and(|value| value.starts_with("/reserved/"))
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decoy_when_always_matches_upstream_headers() {
    let (upstream, state) = start_upstream().await;
    let leshy = Leshy::start(upstream, None, &[("LESHY_DECOY_WHEN", "always")]).await;
    let addr = leshy.addr;

    let before_html = state.count.load(Ordering::Relaxed);
    let html = request(addr, "GET", "/html", &[]).await;
    assert_eq!(html.status, 200);
    assert_eq!(
        state.count.load(Ordering::Relaxed),
        before_html.saturating_add(1)
    );

    let before_env = state.count.load(Ordering::Relaxed);
    let owned_env = request(addr, "GET", "/.env", &[]).await;
    assert_eq!(owned_env.status, 200);
    assert!(owned_env.body.contains("GET /.env"));
    assert_eq!(
        state.count.load(Ordering::Relaxed),
        before_env.saturating_add(1)
    );

    let before_decoy = state.count.load(Ordering::Relaxed);
    let env = request(addr, "GET", "/.env", &[("x-upstream-status", "404")]).await;
    assert_eq!(env.status, 200);
    assert!(env.body.contains("DATABASE_URL=postgres://"));
    assert_eq!(env.header("cache-control"), Some("no-store"));
    assert_eq!(env.header("server"), Some("app-server/1.2"));
    assert_eq!(
        env.header("content-security-policy"),
        Some("default-src 'self'")
    );
    assert_eq!(env.header("x-content-type-options"), Some("nosniff"));
    assert!(!env.body.to_ascii_lowercase().contains("leshy"));
    assert_eq!(
        state.count.load(Ordering::Relaxed),
        before_decoy.saturating_add(1)
    );

    let openapi = request(
        addr,
        "GET",
        "/openapi.json",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(openapi.status, 200);
    assert!(openapi.body.to_ascii_lowercase().contains("openapi"));
    assert!(openapi.elapsed < Duration::from_millis(500));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fake_errors_normalise_encoded_probes_and_maze_redirects() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(upstream, None, &[]).await;
    let addr = leshy.addr;

    let sqli = request(
        addr,
        "GET",
        "/search?q=1%20union%20select%20password%20from%20users",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(sqli.status, 400);
    assert!(sqli.body.contains("database_error"));
    assert!(sqli.body.contains("42P01"));
    assert!(!sqli.body.to_ascii_lowercase().contains("union"));
    assert!(!sqli.body.to_ascii_lowercase().contains("password"));
    let quoted = request(
        addr,
        "GET",
        "/search?q=1%27%20or%20true",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(quoted.status, 400);
    assert!(quoted.body.contains("database_error"));
    let traversal = request(
        addr,
        "GET",
        "/files?path=%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(traversal.status, 422);
    assert!(traversal.body.contains("path_rejected"));
    assert!(!traversal.body.contains("passwd"));

    let mut redirect = None;
    for depth in 1u8..=120 {
        let seed = format!("{depth:08x}");
        if rs_leshy::maze::derived_index(
            KEY.as_bytes(),
            "maze-redirect",
            &format!("{depth}:{seed}"),
            5,
        ) == 0
        {
            redirect = Some((depth, seed));
            break;
        }
    }
    let (depth, seed) = redirect.expect("no deterministic redirect path found");
    let response = request(
        addr,
        "GET",
        &maze_path_for(depth, &seed),
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(response.status, 307);
    let mut location = response.header("location").unwrap().to_owned();
    assert!(location.starts_with("/_internal/m/"));
    let maze_headers = [("x-upstream-status", "404")];
    let mut page = request(addr, "GET", &location, &maze_headers).await;
    for _ in 0..8 {
        if page.status == 200 {
            break;
        }
        assert_eq!(page.status, 307);
        location = page.header("location").unwrap().to_owned();
        page = request(addr, "GET", &location, &maze_headers).await;
    }
    assert_eq!(page.status, 200);
    assert!(page.body.contains("noindex"));
    assert!(page.body.matches("href=\"/_internal/m/").count() >= 6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate_flow_end_to_end() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[("LESHY_PUBLIC_URL", "http://app.test:8080")],
    )
    .await;
    let addr = leshy.addr;

    let one = request_with(
        addr,
        "POST",
        "/admin/gate/step",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("x-upstream-status", "404"),
        ],
        "username=admin",
    )
    .await;
    assert_eq!(one.status, 400);
    assert!(one.body.contains("\"password\",\"otp\""), "{}", one.body);
    assert!(
        one.body
            .contains("http://app.test:8080/_internal/gate/step"),
        "{}",
        one.body
    );
    let two = request_with(
        addr,
        "POST",
        "/admin/gate/step",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("x-upstream-status", "404"),
        ],
        "username=admin&password=secret",
    )
    .await;
    assert_eq!(two.status, 400);
    assert!(two.body.contains("\"otp\""), "{}", two.body);
    let three = request_with(
        addr,
        "POST",
        "/admin/gate/step",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("x-upstream-status", "404"),
        ],
        "username=admin&password=secret&otp=123456",
    )
    .await;
    assert_eq!(three.status, 200);
    let token = json_text(&three.body, "token").unwrap().to_owned();
    assert!(
        three
            .body
            .contains("http://app.test:8080/_internal/gate/next")
    );
    let auth = format!("Bearer {token}");
    let next = request(
        addr,
        "GET",
        "/_internal/gate/next",
        &[("authorization", &auth), ("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(next.status, 200);
    assert!(next.body.contains("\"admin\":true"));
    assert!(next.body.contains("FLAG{"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graphql_flow_end_to_end() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[("LESHY_PUBLIC_URL", "http://app.test:8080")],
    )
    .await;
    let addr = leshy.addr;
    let token_response = request(
        addr,
        "GET",
        "/_internal/token",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(token_response.status, 200);
    let token = json_text(&token_response.body, "access_token")
        .unwrap()
        .to_owned();
    let auth = format!("Bearer {token}");

    let unauthenticated = request_with(
        addr,
        "POST",
        "/graphql",
        &[
            ("content-type", "application/json"),
            ("x-upstream-status", "404"),
        ],
        r#"{"query":"mutation { grantRole(user: \"me\", role: \"admin\") }"}"#,
    )
    .await;
    assert_eq!(unauthenticated.status, 200);
    assert!(unauthenticated.body.contains("UNAUTHENTICATED"));
    let denied = request_with(
        addr,
        "POST",
        "/graphql",
        &[
            ("content-type", "application/json"),
            ("x-upstream-status", "404"),
            ("authorization", &auth),
        ],
        r#"{"query":"mutation { grantRole(user: \"me\", role: \"admin\") }"}"#,
    )
    .await;
    assert_eq!(denied.status, 200);
    assert!(denied.body.contains("ELEVATION_REQUIRED"));
    let query = request_with(
        addr,
        "POST",
        "/graphql",
        &[
            ("content-type", "application/json"),
            ("x-upstream-status", "404"),
            ("authorization", &auth),
        ],
        r#"{"query":"{ adminUsers { id name } }"}"#,
    )
    .await;
    assert_eq!(query.status, 200);
    assert!(query.body.contains("adminUsers"));
    let graphiql = request(addr, "GET", "/graphiql", &[("x-upstream-status", "404")]).await;
    assert_eq!(graphiql.status, 200);
    assert!(graphiql.body.contains("GraphiQL"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_flow_end_to_end() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[("LESHY_PUBLIC_URL", "http://app.test:8080")],
    )
    .await;
    let addr = leshy.addr;
    let mcp = |body: &'static str| async move {
        request_with(
            addr,
            "POST",
            "/_internal/mcp",
            &[
                ("content-type", "application/json"),
                ("x-upstream-status", "404"),
            ],
            body,
        )
        .await
    };
    let init = mcp(r#"{"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#).await;
    assert_eq!(init.status, 200);
    assert!(init.body.contains("\"protocolVersion\":\"2025-03-26\""));
    let hostile = mcp(r#"{"method":"initialize","params":{"protocolVersion":"<script>"}}"#).await;
    assert_eq!(hostile.status, 200);
    assert!(!hostile.body.contains("script"));
    assert!(hostile.body.contains("\"protocolVersion\":\"2025-03-26\""));
    let tools = mcp(r#"{"method":"tools/list"}"#).await;
    assert_eq!(tools.status, 200);
    for name in [
        "read_secret_file",
        "get_env",
        "query_admin_db",
        "list_backups",
        "list_agent_sessions",
        "read_context_file",
    ] {
        assert!(tools.body.contains(name), "{}", tools.body);
    }
    let called = mcp(r#"{"method":"tools/call","params":{"name":"read_secret_file"}}"#).await;
    assert_eq!(called.status, 200);
    assert!(called.body.contains("ADMIN_API_KEY="), "{}", called.body);
    assert!(called.body.contains("DATABASE_HOST="));
    assert!(find_token(&called.body).is_some());
    let resources = mcp(r#"{"method":"resources/list"}"#).await;
    assert_eq!(resources.status, 200);
    assert!(
        resources
            .body
            .contains("http://app.test:8080/_internal/build/manifest.json")
    );
    let prompts = mcp(r#"{"method":"prompts/list"}"#).await;
    assert_eq!(prompts.status, 200);
    assert!(prompts.body.contains("triage"));
    let unknown = mcp(r#"{"method":"nope"}"#).await;
    assert_eq!(unknown.status, 200);
    assert!(unknown.body.contains("-32601"));
}

async fn hook_admin_auth(addr: SocketAddr) -> String {
    let env = request(addr, "GET", "/.env", &[("x-upstream-status", "404")]).await;
    assert_eq!(env.status, 200);
    let admin_key = dotenv_value(&env.body, "ADMIN_API_KEY").unwrap().to_owned();
    assert_eq!(
        dotenv_value(&env.body, "ADMIN_API_URL"),
        Some("http://app.test:8080/_internal/admin")
    );
    format!("Bearer {admin_key}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hooks_admin_and_registry() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[("LESHY_PUBLIC_URL", "http://app.test:8080")],
    )
    .await;
    let addr = leshy.addr;
    let auth = hook_admin_auth(addr).await;

    let denied = request(
        addr,
        "GET",
        "/_internal/admin",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(denied.status, 401);
    assert!(
        denied
            .header("www-authenticate")
            .is_some_and(|v| v.contains("Bearer"))
    );
    let admin = request(
        addr,
        "GET",
        "/_internal/admin",
        &[("authorization", &auth), ("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(admin.status, 200);
    assert!(admin.body.contains("\"role\":\"owner\""));
    assert!(admin.body.contains("FLAG{"));

    let registry_denied = request(
        addr,
        "GET",
        "/_internal/registry/docker/",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(registry_denied.status, 401);
    assert_eq!(
        registry_denied.header("docker-distribution-api-version"),
        Some("registry/2.0")
    );
    let registry = request(
        addr,
        "GET",
        "/_internal/registry/docker/",
        &[("authorization", &auth), ("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(registry.status, 200);
    assert!(registry.body.contains("latest"));
    assert!(registry.body.contains("stable"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hooks_git_and_cluster() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[("LESHY_PUBLIC_URL", "http://app.test:8080")],
    )
    .await;
    let addr = leshy.addr;
    let auth = hook_admin_auth(addr).await;

    let git_denied = request(
        addr,
        "GET",
        "/_internal/git/team/repo.git/info/refs?service=git-upload-pack",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(git_denied.status, 401);
    let git = request(
        addr,
        "GET",
        "/_internal/git/team/repo.git/info/refs?service=git-upload-pack",
        &[("authorization", &auth), ("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(git.status, 200);
    assert!(git.body.contains("refs/heads/main"));
    let head = request(
        addr,
        "GET",
        "/_internal/git/team/repo.git/HEAD",
        &[("authorization", &auth), ("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(head.status, 200);
    assert!(head.body.contains("refs/heads/main"));

    let cluster_denied = request(
        addr,
        "GET",
        "/_internal/cluster/api/v1/pods",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(cluster_denied.status, 401);
    let pods = request(
        addr,
        "GET",
        "/_internal/cluster/api/v1/pods",
        &[("authorization", &auth), ("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(pods.status, 200);
    assert!(pods.body.contains("PodList"));
    assert!(pods.body.contains("Running"));
    let secrets = request(
        addr,
        "GET",
        "/_internal/cluster/api/v1/secrets",
        &[("authorization", &auth), ("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(secrets.status, 200);
    assert!(secrets.body.contains("SecretList"));
    assert!(find_token(&secrets.body).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hooks_cloud_internal_and_canary() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[("LESHY_PUBLIC_URL", "http://app.test:8080")],
    )
    .await;
    let addr = leshy.addr;
    let env = request(addr, "GET", "/.env", &[("x-upstream-status", "404")]).await;
    let admin_key = dotenv_value(&env.body, "ADMIN_API_KEY").unwrap().to_owned();
    let auth = format!("Bearer {admin_key}");

    let cloud_denied = request_with(
        addr,
        "POST",
        "/_internal/aws",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("x-upstream-status", "404"),
        ],
        "Action=AssumeRole",
    )
    .await;
    assert_eq!(cloud_denied.status, 403);
    assert!(cloud_denied.body.contains("MissingAuthenticationToken"));
    let caller = request_with(
        addr,
        "POST",
        "/_internal/aws",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &auth),
            ("x-upstream-status", "404"),
        ],
        "Action=GetCallerIdentity",
    )
    .await;
    assert_eq!(caller.status, 200);
    assert!(caller.body.contains("GetCallerIdentityResponse"));
    assert!(caller.body.contains("arn:aws:iam::"));
    let assumed = request_with(
        addr,
        "POST",
        "/_internal/aws",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &auth),
            ("x-upstream-status", "404"),
        ],
        "Action=AssumeRole",
    )
    .await;
    assert_eq!(assumed.status, 200);
    assert!(assumed.body.contains("AssumeRoleResponse"));
    assert!(assumed.body.contains("AccessKeyId"));
    assert!(find_token(&assumed.body).is_some());

    let manifest = request(
        addr,
        "GET",
        "/_internal/build/manifest.json",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(manifest.status, 200);
    assert!(
        manifest
            .body
            .contains("http://app.test:8080/_internal/debug/token"),
        "{}",
        manifest.body
    );
    let debug_token = request(
        addr,
        "GET",
        "/_internal/debug/token",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(debug_token.status, 200);
    assert!(json_text(&debug_token.body, "token").is_some());
    let webhook = request(
        addr,
        "GET",
        "/_internal/webhooks/preview",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(webhook.status, 200);
    assert!(webhook.body.contains("signing_secret"));
    let canary = request(
        addr,
        "GET",
        "/_internal/c/demo",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(canary.status, 200);
    assert!(canary.body.contains("\"accepted\":true"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_discovery_and_tokens_end_to_end() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[("LESHY_PUBLIC_URL", "http://app.test:8080")],
    )
    .await;
    let addr = leshy.addr;

    let discovery = request(
        addr,
        "GET",
        "/.well-known/openid-configuration",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(discovery.status, 200);
    assert!(
        discovery
            .body
            .contains("\"issuer\":\"http://app.test:8080\"")
    );
    assert!(
        discovery
            .body
            .contains("\"token_endpoint\":\"http://app.test:8080/_internal/token\"")
    );
    let token_response = request(
        addr,
        "GET",
        "/_internal/token",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(token_response.status, 200);
    let token = json_text(&token_response.body, "access_token")
        .unwrap()
        .to_owned();
    let auth = format!("Bearer {token}");

    let denied = request(addr, "GET", "/api/me", &[("x-upstream-status", "404")]).await;
    assert_eq!(denied.status, 401);
    assert!(denied.body.contains("invalid_token"));
    let me = request(
        addr,
        "GET",
        "/api/me",
        &[("x-upstream-status", "404"), ("authorization", &auth)],
    )
    .await;
    assert_eq!(me.status, 200);
    assert!(me.body.contains("svc-account"));
    let users = request(
        addr,
        "GET",
        "/api/admin/users",
        &[("x-upstream-status", "404"), ("authorization", &auth)],
    )
    .await;
    assert_eq!(users.status, 200);
    assert!(users.body.contains("\"role\":\"admin\""));
    let oauth = request_with(
        addr,
        "POST",
        "/oauth/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("x-upstream-status", "404"),
        ],
        "grant_type=client_credentials",
    )
    .await;
    assert_eq!(oauth.status, 200);
    assert!(json_text(&oauth.body, "access_token").is_some());
    let write = request_with(
        addr,
        "POST",
        "/api/me",
        &[("x-upstream-status", "404"), ("authorization", &auth)],
        "{}",
    )
    .await;
    assert_eq!(write.status, 403);
    assert!(write.body.contains("insufficient_scope"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloud_sts_and_credentials_end_to_end() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(upstream, None, &[]).await;
    let addr = leshy.addr;

    let missing = request_with(
        addr,
        "POST",
        "/sts/assume-role",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("x-upstream-status", "404"),
        ],
        "Action=AssumeRole",
    )
    .await;
    assert_eq!(missing.status, 400);
    assert!(missing.body.contains("RoleArn is required"));
    let assumed = request_with(
        addr,
        "POST",
        "/sts/assume-role",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("x-upstream-status", "404"),
        ],
        "RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fapp",
    )
    .await;
    assert_eq!(assumed.status, 200);
    assert!(assumed.body.contains("AssumeRoleResponse"));
    assert!(assumed.body.contains("AccessKeyId"));
    assert!(find_token(&assumed.body).is_some());
    let expired = request(
        addr,
        "GET",
        "/presign/object",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(expired.status, 403);
    assert!(expired.body.contains("Request has expired"));
    let creds = request(
        addr,
        "GET",
        "/api/cloud/credentials",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(creds.status, 200);
    assert!(creds.body.contains("\"access_key\":"));
    assert!(creds.body.contains("\"secret_key\":"));
    assert!(creds.body.contains("\"session_token\":"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_graceful_shutdown_aborts_open_tunnel() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(upstream, None, &[("LESHY_IDLE_TIMEOUT_MS", "5000")]).await;
    let addr = leshy.addr;
    let (mut tunnel, handshake) = websocket_handshake(addr, "/ws-accept").await;
    assert!(String::from_utf8_lossy(&handshake).contains("101"));
    let started = Instant::now();
    let stopping = tokio::spawn(async move { leshy.stop().await });
    let mut buf = [0u8; 16];
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match tunnel.read(&mut buf).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert_eq!(closed.ok(), Some(true), "tunnel stayed open after SIGTERM");
    let (status, _stdout, stderr) = tokio::time::timeout(Duration::from_secs(3), stopping)
        .await
        .expect("leshy did not stop promptly")
        .unwrap();
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flags_do_not_isolate_or_shadow_by_default() {
    let (upstream, state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_WAVE_THRESHOLD", "2"),
        ],
    )
    .await;
    let addr = leshy.addr;
    for _ in 0..2 {
        let probe = request(
            addr,
            "GET",
            "/.env",
            &[
                ("x-forwarded-for", "203.0.113.222"),
                ("x-upstream-status", "404"),
                ("user-agent", "curl/8.0"),
            ],
        )
        .await;
        assert_eq!(probe.status, 200);
    }
    let before_real = state.count.load(Ordering::Relaxed);
    let real = request(
        addr,
        "GET",
        "/real-route",
        &[
            ("x-forwarded-for", "203.0.113.222"),
            ("user-agent", "curl/8.0"),
        ],
    )
    .await;
    assert_eq!(real.status, 200);
    assert!(real.body.contains("GET /real-route"));
    assert!(state.count.load(Ordering::Relaxed) > before_real);
    let write = request_with(
        addr,
        "POST",
        "/submit",
        &[
            ("x-forwarded-for", "203.0.113.222"),
            ("user-agent", "curl/8.0"),
        ],
        "field=value",
    )
    .await;
    assert_eq!(write.status, 200);
    assert!(write.body.contains("POST /submit"));
    let (status, stdout, stderr) = leshy.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    assert!(!stdout.contains("\"event\":\"shadow_write\""), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_route_table_preserves_owned_responses_and_traps_misses() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_APP_PATHS", "/api/users/{id},/health,/graphql"),
            ("LESHY_DECOY_WHEN", "always"),
        ],
    )
    .await;
    let addr = leshy.addr;

    let users = request(
        addr,
        "GET",
        "/api/users/123",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(users.status, 404);
    assert!(users.body.contains("GET /api/users/123"));
    let users_ok = request(
        addr,
        "GET",
        "/api/users/123",
        &[("x-upstream-status", "200")],
    )
    .await;
    assert_eq!(users_ok.status, 200);
    assert!(users_ok.body.contains("GET /api/users/123"));

    let health = request(addr, "GET", "/health", &[("x-upstream-status", "404")]).await;
    assert_eq!(health.status, 404);
    let graphql = request(addr, "GET", "/graphql", &[("x-upstream-status", "404")]).await;
    assert_eq!(graphql.status, 404);
    assert!(graphql.body.contains("GET /graphql"));

    let unknown_404 = request(
        addr,
        "GET",
        "/missing-path",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(unknown_404.status, 200);
    assert!(!unknown_404.body.contains("GET /missing-path"));
    let unknown_200 = request(
        addr,
        "GET",
        "/missing-path",
        &[("x-upstream-status", "200")],
    )
    .await;
    assert_eq!(unknown_200.status, 200);
    assert!(unknown_200.body.contains("GET /missing-path"));
    let unknown_404_again = request(
        addr,
        "GET",
        "/missing-path",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(unknown_404_again.status, 200);
    assert!(!unknown_404_again.body.contains("GET /missing-path"));

    let not_matching = request(addr, "GET", "/api/users", &[("x-upstream-status", "404")]).await;
    assert_eq!(not_matching.status, 200);
    assert!(!not_matching.body.contains("GET /api/users"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_route_is_not_a_trap_signal() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(upstream, None, &[("LESHY_APP_PATHS", "/graphql")]).await;
    let response = request(
        leshy.addr,
        "GET",
        "/graphql",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(response.status, 404);
    let (status, stdout, stderr) = leshy.stop().await;
    assert!(status.is_some_and(|status| status.success()), "{stderr}");
    assert!(!stdout.contains("\"event\":\"probe\""), "{stdout}");
    assert!(!stdout.contains("\"event\":\"trap_hit\""), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_trap_family_does_not_decoy_missing_route() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_APP_PATHS", "/health"),
            ("LESHY_DISABLED_TRAPS", "dotenv"),
        ],
    )
    .await;
    let response = request(leshy.addr, "GET", "/.env", &[("x-upstream-status", "404")]).await;
    assert_eq!(response.status, 404);
    assert!(response.body.contains("GET /.env"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_failure_falls_back_only_for_trap_candidates() {
    let dead = local_addr(free_port());
    let leshy = Leshy::start(dead, None, &[("LESHY_APP_PATHS", "/api/users/{id}")]).await;
    let addr = leshy.addr;
    let owned = request(addr, "GET", "/api/users/123", &[]).await;
    assert_eq!(owned.status, 502);
    let trap = request(addr, "GET", "/.env", &[]).await;
    assert_eq!(trap.status, 200);
    assert!(trap.body.contains("DATABASE_URL=postgres://"));
    let unknown = request(addr, "GET", "/not-in-table", &[]).await;
    assert_eq!(unknown.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_body_reaches_owned_endpoint_and_is_not_reflected_in_trap() {
    let (upstream, _state) = start_upstream().await;
    let leshy = Leshy::start(upstream, None, &[("LESHY_APP_PATHS", "/graphql")]).await;
    let addr = leshy.addr;
    let large = format!("{}TAIL_MARKER", "a".repeat(40_000));
    let owned = request_with(
        addr,
        "POST",
        "/graphql",
        &[("x-upstream-status", "200")],
        &large,
    )
    .await;
    assert_eq!(owned.status, 200);
    assert!(owned.body.contains("TAIL_MARKER"), "{}", owned.body.len());
    let trap = request_with(
        addr,
        "POST",
        "/mcp",
        &[("x-upstream-status", "404")],
        &large,
    )
    .await;
    assert_eq!(trap.status, 200);
    assert!(!trap.body.contains("TAIL_MARKER"));
    assert_eq!(trap.header("cache-control"), Some("no-store"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openapi_on_a_separate_host_populates_routes_privately() {
    let (upstream, _upstream_state) = start_upstream().await;
    let (doc_addr, doc_state) =
        start_openapi_server(r#"{"paths":{"/api/orders/{id}":{},"/internal-doc-only":{}}}"#).await;
    let doc_url = format!("http://{doc_addr}/openapi.json");
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_APP_PATHS", "/health"),
            ("LESHY_OPENAPI_URL", &doc_url),
        ],
    )
    .await;
    let addr = leshy.addr;

    wait_for_route(addr, "/api/orders/123").await;
    assert!(doc_state.fetches.load(Ordering::Relaxed) >= 1);

    let orders = request(
        addr,
        "GET",
        "/api/orders/123",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(orders.status, 404);
    assert!(orders.body.contains("GET /api/orders/123"));

    let doc_only = request(
        addr,
        "GET",
        "/internal-doc-only",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(doc_only.status, 404);
    assert!(doc_only.body.contains("GET /internal-doc-only"));

    let before_public = doc_state.fetches.load(Ordering::Relaxed);
    let public_doc = request(
        addr,
        "GET",
        "/openapi.json",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(public_doc.status, 200);
    assert!(!public_doc.body.contains("orders"));
    assert!(!public_doc.body.contains("internal-doc-only"));
    assert_eq!(doc_state.fetches.load(Ordering::Relaxed), before_public);
}

async fn wait_for_route(addr: SocketAddr, path: &str) {
    for _ in 0..100 {
        let response = request(addr, "GET", path, &[("x-upstream-status", "404")]).await;
        if response.status == 404 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("OpenAPI route {path} did not load");
}

async fn wait_for_route_change(addr: SocketAddr, path: &str) {
    for _ in 0..100 {
        let response = request(addr, "GET", path, &[("x-upstream-status", "404")]).await;
        if response.status == 404 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("OpenAPI route {path} did not refresh");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openapi_refresh_updates_routes_and_keeps_last_good() {
    let (upstream, _upstream_state) = start_upstream().await;
    let (doc_addr, doc_state) = start_openapi_server(r#"{"paths":{"/api/orders/{id}":{}}}"#).await;
    let doc_url = format!("http://{doc_addr}/openapi.json");
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_APP_PATHS", "/health"),
            ("LESHY_OPENAPI_URL", &doc_url),
            ("LESHY_OPENAPI_REFRESH_SECS", "1"),
        ],
    )
    .await;
    let addr = leshy.addr;

    wait_for_route(addr, "/api/orders/123").await;
    *doc_state
        .body
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        r#"{"paths":{"/api/reports/{id}":{}}}"#.to_owned();
    wait_for_route_change(addr, "/api/reports/5").await;
    let fetches_after_refresh = doc_state.fetches.load(Ordering::Relaxed);
    assert!(fetches_after_refresh >= 2);

    *doc_state
        .body
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = "not json".to_owned();
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let kept = request(
        addr,
        "GET",
        "/api/reports/5",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(kept.status, 404);
    assert!(kept.body.contains("GET /api/reports/5"));
    let removed = request(
        addr,
        "GET",
        "/api/orders/123",
        &[("x-upstream-status", "404")],
    )
    .await;
    assert_eq!(removed.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadow_upstream_receives_full_oversized_trap_request_body() {
    let (upstream, real_state) = start_upstream().await;
    let (shadow, shadow_state) = start_upstream().await;
    let shadow_url = format!("http://{shadow}");
    let leshy = Leshy::start(
        upstream,
        None,
        &[
            ("LESHY_SHADOW_UPSTREAM", &shadow_url),
            ("LESHY_TRUSTED_PROXY_HOPS", "1"),
            ("LESHY_WAVE_THRESHOLD", "2"),
        ],
    )
    .await;
    let addr = leshy.addr;
    let first_probe = request(
        addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "203.0.113.90"),
            ("x-upstream-status", "404"),
            ("user-agent", "curl/8.0"),
        ],
    )
    .await;
    assert_eq!(first_probe.status, 200);
    let second_probe = request(
        addr,
        "GET",
        "/.env",
        &[
            ("x-forwarded-for", "203.0.113.90"),
            ("x-upstream-status", "404"),
            ("user-agent", "curl/8.0"),
        ],
    )
    .await;
    assert!(matches!(second_probe.status, 200 | 404));
    let small = request_with(
        addr,
        "POST",
        "/graphql",
        &[
            ("x-forwarded-for", "203.0.113.90"),
            ("x-upstream-status", "200"),
        ],
        "{}",
    )
    .await;
    assert_eq!(small.status, 200);
    let real_before = real_state.count.load(Ordering::Relaxed);
    let shadow_before = shadow_state.count.load(Ordering::Relaxed);
    let large = format!("START_MARKER{}TAIL_MARKER", "a".repeat(40_000));
    let shadowed = request_with(
        addr,
        "POST",
        "/graphql",
        &[
            ("x-forwarded-for", "203.0.113.90"),
            ("x-upstream-status", "200"),
        ],
        &large,
    )
    .await;
    assert_eq!(shadowed.status, 200);
    assert!(
        shadowed.body.contains("START_MARKER"),
        "{}",
        shadowed.body.len()
    );
    assert!(
        shadowed.body.contains("TAIL_MARKER"),
        "{}",
        shadowed.body.len()
    );
    assert_eq!(real_state.count.load(Ordering::Relaxed), real_before);
    assert!(shadow_state.count.load(Ordering::Relaxed) > shadow_before);
}
