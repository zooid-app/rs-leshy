use std::sync::Arc;

use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SMALL_SIZE: usize = 2048;
const LARGE_SIZE: usize = 65_536;
const PAGE: &[u8] = concat!(
    "<!doctype html><html><head><title>real page</title></head>",
    "<body><main>Hello from the real application.</main></body></html>"
)
.as_bytes();

struct Responses {
    small: Vec<u8>,
    large: Vec<u8>,
}

fn response(size: usize) -> Vec<u8> {
    let size = size.max(PAGE.len());
    let mut body = vec![b' '; size];
    if let Some(target) = body.get_mut(..PAGE.len()) {
        target.copy_from_slice(PAGE);
    }
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {size}\r\nConnection: keep-alive\r\n\r\n"
    );
    let mut out = header.into_bytes();
    out.extend_from_slice(&body);
    out
}

fn headers_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .and_then(|position| position.checked_add(4))
}

async fn serve_connection(mut stream: TcpStream, responses: Arc<Responses>) {
    let _ = stream.set_nodelay(true);
    let mut buffer = BytesMut::with_capacity(4096);
    loop {
        let end = loop {
            if let Some(end) = headers_end(&buffer) {
                break end;
            }
            match stream.read_buf(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        };
        let response = if buffer.starts_with(b"GET /large") {
            responses.large.as_slice()
        } else {
            responses.small.as_slice()
        };
        if stream.write_all(response).await.is_err() {
            return;
        }
        let _ = buffer.split_to(end);
    }
}

fn port_arg() -> Option<u16> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--port" {
            return args.next().and_then(|value| value.parse().ok());
        }
    }
    None
}

#[tokio::main]
async fn main() {
    let Some(port) = port_arg() else {
        eprintln!("usage: bench_upstream --port PORT");
        return;
    };
    let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await else {
        eprintln!("failed to bind 127.0.0.1:{port}");
        return;
    };
    let responses = Arc::new(Responses {
        small: response(SMALL_SIZE),
        large: response(LARGE_SIZE),
    });
    loop {
        if let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve_connection(stream, Arc::clone(&responses)));
        }
    }
}
