//! Shared loopback HTTP mock used by updater tests.
//!
//! Accepted sockets are forced into blocking mode with explicit timeouts so
//! Windows cannot inherit non-blocking state from the listener. Every request
//! is fully consumed before the response is written, and every response ends
//! with a graceful write shutdown plus a short peer-close drain.

use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(2);
const PEER_CLOSE_WAIT: Duration = Duration::from_millis(200);
const LISTENER_POLL_INTERVAL: Duration = Duration::from_millis(5);
const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

pub struct MockHttpRequest {
    /// Request target as sent on the wire (absolute-form when talking to a proxy).
    #[allow(dead_code)]
    pub target: String,
    pub path: String,
    /// Read by engine unit tests to assert validator replay.
    #[allow(dead_code)]
    pub if_none_match: String,
    #[allow(dead_code)]
    pub range: String,
}

pub struct MockHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    truncate_after: Option<usize>,
    disconnect: bool,
}

impl MockHttpResponse {
    pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body,
            truncate_after: None,
            disconnect: false,
        }
    }

    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    /// Writes the full Content-Length header but closes after `bytes` bytes.
    #[allow(dead_code)]
    pub fn truncate_after(mut self, bytes: usize) -> Self {
        self.truncate_after = Some(bytes);
        self
    }

    /// Accepts the request and closes the socket without any HTTP response.
    #[allow(dead_code)]
    pub fn disconnect() -> Self {
        Self {
            status: 0,
            headers: Vec::new(),
            body: Vec::new(),
            truncate_after: None,
            disconnect: true,
        }
    }
}

pub struct MockHttpServer {
    base: String,
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockHttpServer {
    pub fn start<F, H>(build_handler: F) -> Self
    where
        F: FnOnce(&str) -> H,
        H: FnMut(&MockHttpRequest) -> MockHttpResponse + Send + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock HTTP server");
        listener
            .set_nonblocking(true)
            .expect("nonblocking mock HTTP listener");
        let port = listener.local_addr().expect("mock HTTP addr").port();
        let base = format!("http://127.0.0.1:{port}");
        let mut handler = build_handler(&base);
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => handle_connection(stream, &mut handler),
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(LISTENER_POLL_INTERVAL);
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            base,
            port,
            stop,
            handle: Some(handle),
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    #[allow(dead_code)]
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_connection<H>(stream: TcpStream, handler: &mut H)
where
    H: FnMut(&MockHttpRequest) -> MockHttpResponse,
{
    let mut stream = match configure_stream(stream) {
        Ok(stream) => stream,
        Err(_) => return,
    };
    match read_request(&mut stream) {
        Ok(Some(request)) => {
            let response = handler(&request);
            let _ = write_response(&mut stream, &response);
        }
        Ok(None) | Err(_) => {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

fn configure_stream(stream: TcpStream) -> io::Result<TcpStream> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT))?;
    Ok(stream)
}

fn read_request(stream: &mut TcpStream) -> io::Result<Option<MockHttpRequest>> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(None);
    }
    let target = request_line.split_whitespace().nth(1).unwrap_or("");
    let path = path_from_target(target);
    let mut content_length = 0usize;
    let mut if_none_match = String::new();
    let mut range = String::new();
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse::<usize>().map_err(|_| {
                io::Error::new(ErrorKind::InvalidData, "invalid request Content-Length")
            })?;
            if content_length > MAX_REQUEST_BODY_BYTES {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "request body exceeds mock limit",
                ));
            }
        } else if name.eq_ignore_ascii_case("if-none-match") {
            if_none_match = value.trim().to_string();
        } else if name.eq_ignore_ascii_case("range") {
            range = value.trim().to_string();
        }
    }
    let mut remaining = content_length;
    let mut scratch = [0u8; 512];
    while remaining > 0 {
        let limit = remaining.min(scratch.len());
        let read = reader.read(&mut scratch[..limit])?;
        if read == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "incomplete request body",
            ));
        }
        remaining -= read;
    }
    Ok(Some(MockHttpRequest {
        target: target.to_string(),
        path,
        if_none_match,
        range,
    }))
}

fn path_from_target(target: &str) -> String {
    let path_part = if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        match rest.find('/') {
            Some(index) => &rest[index..],
            None => "/",
        }
    } else {
        target
    };
    path_part.split('?').next().unwrap_or("").to_string()
}

fn write_response(stream: &mut TcpStream, response: &MockHttpResponse) -> io::Result<()> {
    if response.disconnect {
        return Ok(());
    }
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        response.status,
        reason_phrase(response.status)
    );
    for (name, value) in &response.headers {
        if name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        response.body.len()
    ));
    let body = match response.truncate_after {
        Some(limit) => &response.body[..limit.min(response.body.len())],
        None => response.body.as_slice(),
    };
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
    let deadline = Instant::now() + PEER_CLOSE_WAIT;
    let mut drain = [0u8; 64];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        if stream.set_read_timeout(Some(remaining)).is_err() {
            break;
        }
        match stream.read(&mut drain) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    Ok(())
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Response",
    }
}
