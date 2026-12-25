use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use serde_json::Value;

pub const MIHOMO_API_MAX_RESPONSE: usize = 8 * 1024 * 1024;
/// Hot reload can synchronously load geodata, rule providers and proxy
/// providers in the running core; match the offline preflight timeout budget.
const CONFIG_RELOAD_TIMEOUT: Duration = Duration::from_secs(20);
/// Upper bound for the sanitized core error body embedded in a reload error.
const CORE_ERROR_BODY_MAX_CHARS: usize = 400;

/// Classification of a failed hot reload request, derived from the stable
/// error prefixes produced by [`put_configs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReloadErrorKind {
    Timeout,
    Connect,
    Transport,
    Protocol,
    Http(u16),
}

fn connect_error_text(err: &std::io::Error, timeout: Duration) -> String {
    match err.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            format!("timeout during connect after {}ms", timeout.as_millis())
        }
        ErrorKind::ConnectionRefused => "connect failed: connection refused".to_string(),
        _ => format!("connect failed: {err}"),
    }
}

fn transfer_error_text(stage: &str, err: &std::io::Error) -> String {
    match err.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => format!("timeout during {stage}"),
        _ => format!("transport error during {stage}: {err}"),
    }
}

fn timeout_label(timeout: Duration) -> String {
    if timeout.subsec_millis() == 0 {
        format!("{}s", timeout.as_secs())
    } else {
        format!("{}ms", timeout.as_millis())
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Redacts credentials, URLs, tokens and local user paths, then collapses
/// whitespace and bounds the length. Used for both transport errors and core
/// HTTP error bodies before they reach config issues or logs.
fn redact_core_text(raw: &str, secret: &str) -> String {
    let mut text = weir_diagnostics::redact_text(raw);
    let secret = secret.trim();
    if secret.len() >= 4 {
        text = text.replace(secret, "[secret-redacted]");
    }
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&collapsed, CORE_ERROR_BODY_MAX_CHARS)
}

fn extract_core_message(body: &str) -> String {
    let trimmed = body.trim();
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
        for key in ["message", "error"] {
            if let Some(text) = map.get(key).and_then(Value::as_str) {
                let text = text.trim();
                if !text.is_empty() {
                    return text.to_string();
                }
            }
        }
    }
    trimmed.to_string()
}

fn sanitize_core_body(body: &str, secret: &str) -> String {
    let message = extract_core_message(body);
    redact_core_text(&message, secret)
}

pub(crate) fn classify_reload_error(err: &str) -> ReloadErrorKind {
    if err.starts_with("PUT /configs -> timeout") {
        return ReloadErrorKind::Timeout;
    }
    if err.starts_with("PUT /configs -> connect") {
        return ReloadErrorKind::Connect;
    }
    if err.starts_with("PUT /configs -> transport") {
        return ReloadErrorKind::Transport;
    }
    if let Some(rest) = err.strip_prefix("PUT /configs -> HTTP ") {
        let status = rest
            .split(|ch: char| !ch.is_ascii_digit())
            .next()
            .and_then(|digits| digits.parse::<u16>().ok())
            .unwrap_or(0);
        return ReloadErrorKind::Http(status);
    }
    ReloadErrorKind::Protocol
}

pub fn http_request(
    port: u16,
    method: &str,
    path: &str,
    secret: &str,
    body: Option<&str>,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream =
        TcpStream::connect_timeout(&addr, timeout).map_err(|e| connect_error_text(&e, timeout))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let body = body.unwrap_or("");
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if !body.is_empty() {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream
        .write_all(request.as_bytes())
        .map_err(|e| transfer_error_text("request write", &e))?;
    stream
        .flush()
        .map_err(|e| transfer_error_text("request flush", &e))?;
    let mut raw = Vec::new();
    let mut limited = stream.take((MIHOMO_API_MAX_RESPONSE as u64).saturating_add(1));
    limited
        .read_to_end(&mut raw)
        .map_err(|e| transfer_error_text("response read", &e))?;
    if raw.len() > MIHOMO_API_MAX_RESPONSE {
        return Err("mihomo API response exceeded size limit".to_string());
    }
    let head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let head = String::from_utf8_lossy(raw.get(..head_end).unwrap_or(&[]));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "missing HTTP status".to_string())?;
    let mut body = raw.get(head_end + 4..).unwrap_or(&[]);
    let decoded;
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decoded = decode_chunked(body)?;
        body = &decoded;
    }
    Ok((status, String::from_utf8_lossy(body).to_string()))
}

fn decode_chunked(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let Some(line_end) = rest.windows(2).position(|window| window == b"\r\n") else {
            break;
        };
        let line_bytes = rest
            .get(..line_end)
            .ok_or_else(|| "malformed chunk header".to_string())?;
        let size_line = std::str::from_utf8(line_bytes)
            .map_err(|_| "invalid chunk size encoding".to_string())?;
        let size_text = size_line.split(';').next().unwrap_or("").trim();
        let size =
            usize::from_str_radix(size_text, 16).map_err(|_| "invalid chunk size".to_string())?;
        let after = rest
            .get(
                line_end
                    .checked_add(2)
                    .ok_or_else(|| "chunk header overflow".to_string())?..,
            )
            .ok_or_else(|| "truncated chunk header".to_string())?;
        if size == 0 {
            break;
        }
        let needed = size
            .checked_add(2)
            .ok_or_else(|| "chunk size overflow".to_string())?;
        if after.len() < needed {
            return Err("truncated chunked response".to_string());
        }
        let chunk = after
            .get(..size)
            .ok_or_else(|| "invalid chunk bounds".to_string())?;
        let terminator = after
            .get(size..needed)
            .ok_or_else(|| "invalid chunk terminator".to_string())?;
        if terminator != b"\r\n" {
            return Err("malformed chunk terminator".to_string());
        }
        if out.len().saturating_add(chunk.len()) > MIHOMO_API_MAX_RESPONSE {
            return Err("chunked response exceeded size limit".to_string());
        }
        out.extend_from_slice(chunk);
        rest = after
            .get(needed..)
            .ok_or_else(|| "truncated chunked response".to_string())?;
    }
    Ok(out)
}

#[cfg(target_os = "windows")]
pub fn tcp_listener_owner(port: u16) -> Result<Option<u32>, String> {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct MibTcpRowOwnerPid {
        state: u32,
        local_addr: u32,
        local_port: u32,
        remote_addr: u32,
        remote_port: u32,
        owning_pid: u32,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetExtendedTcpTable(
            table: *mut c_void,
            size: *mut u32,
            order: i32,
            af: u32,
            table_class: i32,
            reserved: u32,
        ) -> u32;
    }

    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_LISTENER: i32 = 3;
    const NO_ERROR: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    let mut size = 0_u32;
    let probe = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if probe != ERROR_INSUFFICIENT_BUFFER && probe != NO_ERROR {
        return Err(format!("GetExtendedTcpTable size query failed: {probe}"));
    }
    if size == 0 {
        return Ok(None);
    }
    let mut buffer = vec![0_u8; size as usize];
    let status = unsafe {
        GetExtendedTcpTable(
            buffer.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if status == ERROR_INSUFFICIENT_BUFFER {
        return Err("GetExtendedTcpTable buffer too small".to_string());
    }
    if status != NO_ERROR {
        return Err(format!("GetExtendedTcpTable failed: {status}"));
    }
    let bytes = buffer.get(..size as usize).unwrap_or(&buffer);
    if bytes.len() < std::mem::size_of::<u32>() {
        return Ok(None);
    }
    let count = bytes
        .get(..4)
        .and_then(|head| head.try_into().ok())
        .map(u32::from_ne_bytes)
        .unwrap_or(0) as usize;
    let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
    let rows_offset = std::mem::size_of::<u32>();
    let mut owner: Option<u32> = None;
    for index in 0..count {
        let start = rows_offset.saturating_add(index.saturating_mul(row_size));
        let Some(row_bytes) = start
            .checked_add(row_size)
            .and_then(|end| bytes.get(start..end))
        else {
            break;
        };
        // SAFETY: MibTcpRowOwnerPid is plain-old-data and unaligned reads are valid.
        let row: MibTcpRowOwnerPid =
            unsafe { std::ptr::read_unaligned(row_bytes.as_ptr().cast::<MibTcpRowOwnerPid>()) };
        let local_port = u16::from_be((row.local_port & 0xffff) as u16);
        if local_port == port {
            owner = Some(row.owning_pid);
            break;
        }
    }
    Ok(owner)
}

#[cfg(not(target_os = "windows"))]
pub fn tcp_listener_owner(_port: u16) -> Result<Option<u32>, String> {
    Ok(None)
}

pub fn get_version(api_port: u16, secret: &str, timeout: Duration) -> Result<Value, String> {
    let (status, body) = http_request(api_port, "GET", "/version", secret, None, timeout)?;
    if status != 200 {
        return Err(format!("GET /version -> HTTP {status}: {}", body.trim()));
    }
    serde_json::from_str(&body).map_err(|e| format!("invalid /version JSON: {e}"))
}

pub fn put_configs(api_port: u16, secret: &str, path: &str) -> Result<u16, String> {
    put_configs_with_timeout(api_port, secret, path, CONFIG_RELOAD_TIMEOUT)
}

fn put_configs_with_timeout(
    api_port: u16,
    secret: &str,
    path: &str,
    timeout: Duration,
) -> Result<u16, String> {
    let normalized = path.replace('\\', "/");
    let body = serde_json::json!({ "path": normalized }).to_string();
    let (status, response) = match http_request(
        api_port,
        "PUT",
        "/configs?force=true",
        secret,
        Some(&body),
        timeout,
    ) {
        Ok(result) => result,
        Err(err) => {
            let redacted = redact_core_text(&err, secret);
            if err.starts_with("timeout") {
                return Err(format!(
                    "PUT /configs -> timeout after {}: {redacted}",
                    timeout_label(timeout)
                ));
            }
            if err.starts_with("connect failed") || err.starts_with("transport error") {
                return Err(format!("PUT /configs -> {redacted}"));
            }
            return Err(format!("PUT /configs -> protocol error: {redacted}"));
        }
    };
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        let snippet = sanitize_core_body(&response, secret);
        if snippet.is_empty() {
            Err(format!("PUT /configs -> HTTP {status}"))
        } else {
            Err(format!("PUT /configs -> HTTP {status}: {snippet}"))
        }
    }
}

pub fn patch_configs(api_port: u16, secret: &str, body: &Value) -> Result<(), String> {
    let payload = body.to_string();
    let (status, response) = http_request(
        api_port,
        "PATCH",
        "/configs",
        secret,
        Some(&payload),
        Duration::from_millis(1500),
    )?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!(
            "PATCH /configs -> HTTP {status}: {}",
            response.trim()
        ))
    }
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for byte in input.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn get_configs(api_port: u16, secret: &str) -> Result<Value, String> {
    let (status, body) = http_request(
        api_port,
        "GET",
        "/configs",
        secret,
        None,
        Duration::from_millis(900),
    )?;
    if status != 200 {
        return Err(format!("GET /configs -> HTTP {status}: {}", body.trim()));
    }
    serde_json::from_str(&body).map_err(|e| format!("invalid /configs JSON: {e}"))
}

pub fn get_proxies(api_port: u16, secret: &str) -> Result<Value, String> {
    let (status, body) = http_request(
        api_port,
        "GET",
        "/proxies",
        secret,
        None,
        Duration::from_millis(900),
    )?;
    if status != 200 {
        return Err(format!("GET /proxies -> HTTP {status}: {}", body.trim()));
    }
    serde_json::from_str(&body).map_err(|e| format!("invalid /proxies JSON: {e}"))
}

pub fn put_proxy(api_port: u16, secret: &str, group: &str, name: &str) -> Result<(), String> {
    let path = format!("/proxies/{}", percent_encode(group));
    let body = serde_json::json!({ "name": name }).to_string();
    let (status, response) = http_request(
        api_port,
        "PUT",
        &path,
        secret,
        Some(&body),
        Duration::from_millis(1800),
    )?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("PUT {path} -> HTTP {status}: {}", response.trim()))
    }
}

fn delay_expected_status(test_url: &str) -> u16 {
    let path = test_url
        .split(['?', '#'])
        .next()
        .unwrap_or(test_url)
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if path.ends_with("/generate_204") || path.ends_with("/204") {
        204
    } else {
        // Custom non-204 probe targets commonly answer 200; never accept an
        // interception page such as 403/502 for either expectation.
        200
    }
}

fn delay_path(name: &str, test_url: &str, timeout_ms: u64) -> String {
    format!(
        "/proxies/{}/delay?timeout={}&url={}&expected={}",
        percent_encode(name),
        timeout_ms,
        percent_encode(test_url),
        delay_expected_status(test_url)
    )
}

pub fn get_delay(
    api_port: u16,
    secret: &str,
    name: &str,
    test_url: &str,
    timeout_ms: u64,
) -> Result<u16, String> {
    let path = delay_path(name, test_url, timeout_ms);
    let wait = Duration::from_millis(timeout_ms + 900);
    let (status, body) = http_request(api_port, "GET", &path, secret, None, wait)?;
    if status != 200 {
        return Err(format!("HTTP {status}: {}", body.trim()));
    }
    let value: Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
    value
        .get("delay")
        .and_then(Value::as_u64)
        .filter(|delay| *delay > 0)
        .map(|delay| delay.min(u16::MAX as u64) as u16)
        .ok_or_else(|| "missing or non-positive delay field".to_string())
}

pub fn get_connections(api_port: u16, secret: &str) -> Result<Value, String> {
    let (status, body) = http_request(
        api_port,
        "GET",
        "/connections",
        secret,
        None,
        Duration::from_millis(900),
    )?;
    if status != 200 {
        return Err(format!(
            "GET /connections -> HTTP {status}: {}",
            body.trim()
        ));
    }
    serde_json::from_str(&body).map_err(|e| format!("invalid /connections JSON: {e}"))
}

pub fn delete_connection(api_port: u16, secret: &str, id: &str) -> Result<(), String> {
    let path = format!("/connections/{}", percent_encode(id));
    let (status, response) = http_request(
        api_port,
        "DELETE",
        &path,
        secret,
        None,
        Duration::from_millis(1500),
    )?;
    if (200..300).contains(&status) || status == 404 {
        Ok(())
    } else {
        Err(format!(
            "DELETE {path} -> HTTP {status}: {}",
            response.trim()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::{Shutdown, TcpListener};
    use std::thread::JoinHandle;
    use std::time::Instant;

    // Socket I/O bound applied to every accepted mock connection.
    const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(2);
    // Grace period to drain peer input after our write side is shut down.
    const PEER_CLOSE_WAIT: Duration = Duration::from_millis(200);
    // Poll interval while waiting for a mock listener to accept one connection.
    const LISTENER_POLL_INTERVAL: Duration = Duration::from_millis(5);
    // Upper bound for a mock server waiting for one loopback connection.
    const ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
    // Sane caps for request headers and bodies read by mock servers.
    const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;
    const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

    #[test]
    fn decode_chunked_handles_multibyte_utf8_boundaries() {
        let raw = b"2\r\n\xc3\xa9\r\n3\r\n\xe4\xb8\xad\r\n0\r\n\r\n";
        let decoded = decode_chunked(raw).expect("valid chunked body");
        assert_eq!(
            String::from_utf8(decoded).expect("valid utf8"),
            "\u{e9}\u{4e2d}"
        );
    }

    #[test]
    fn decode_chunked_rejects_overflow_and_truncation() {
        let overflow = format!("{:x}\r\nxx\r\n", usize::MAX);
        assert!(decode_chunked(overflow.as_bytes()).is_err());
        assert!(decode_chunked(b"5\r\nhello").is_err());
        assert!(decode_chunked(b"2\r\nab\r\n5\r\nab").is_err());
    }

    fn configure_test_stream(stream: TcpStream) -> std::io::Result<TcpStream> {
        // Windows can inherit non-blocking state from a non-blocking listener.
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT))?;
        stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT))?;
        Ok(stream)
    }

    fn read_test_request(stream: &mut TcpStream) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream);
        let mut request_line = String::new();
        if reader.read_line(&mut request_line)? == 0 {
            return Err(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "empty HTTP request",
            ));
        }
        let mut header_bytes = request_line.len();
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            let read = reader.read_line(&mut line)?;
            header_bytes += read;
            if header_bytes > MAX_REQUEST_HEADER_BYTES {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    "HTTP request headers exceed mock limit",
                ));
            }
            if read == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().map_err(|_| {
                    std::io::Error::new(ErrorKind::InvalidData, "invalid Content-Length")
                })?;
                if content_length > MAX_REQUEST_BODY_BYTES {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        "HTTP request body exceeds mock limit",
                    ));
                }
            }
        }
        let mut remaining = content_length;
        let mut scratch = [0u8; 512];
        while remaining > 0 {
            let limit = remaining.min(scratch.len());
            let read = reader.read(&mut scratch[..limit])?;
            if read == 0 {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "incomplete HTTP request body",
                ));
            }
            remaining -= read;
        }
        Ok(())
    }

    fn drain_peer_close(stream: &mut TcpStream) {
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
    }

    fn write_test_response(
        stream: &mut TcpStream,
        status_line: &str,
        content_type: Option<&str>,
        body: &str,
    ) -> std::io::Result<()> {
        let mut head = format!("HTTP/1.1 {status_line}\r\n");
        if let Some(content_type) = content_type {
            head.push_str("Content-Type: ");
            head.push_str(content_type);
            head.push_str("\r\n");
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        stream.write_all(head.as_bytes())?;
        stream.write_all(body.as_bytes())?;
        stream.flush()?;
        let _ = stream.shutdown(Shutdown::Write);
        drain_peer_close(stream);
        Ok(())
    }

    fn serve_config_connection(
        stream: TcpStream,
        status_line: &str,
        content_type: Option<&str>,
        body: &str,
        delay: Duration,
    ) -> std::io::Result<()> {
        let mut stream = configure_test_stream(stream)?;
        read_test_request(&mut stream)?;
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
        write_test_response(&mut stream, status_line, content_type, body)
    }

    #[test]
    fn put_configs_waits_for_slow_core_reload() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind slow config API");
        listener
            .set_nonblocking(true)
            .expect("nonblocking slow config API");
        let port = listener.local_addr().expect("slow API address").port();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + ACCEPT_TIMEOUT;
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        serve_config_connection(
                            stream,
                            "204 No Content",
                            None,
                            "",
                            Duration::from_millis(2_700),
                        )
                        .expect("write slow reload response");
                        break;
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(LISTENER_POLL_INTERVAL);
                    }
                    Err(_) => break,
                }
            }
        });
        let status = put_configs(port, "test-secret", "C:/weir/run/config.json")
            .expect("slow reload should not be rejected by a short client timeout");
        assert_eq!(status, 204);
        server.join().expect("slow config API thread");
    }

    fn serve_once(
        status_line: &'static str,
        body: String,
        delay: Duration,
    ) -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fake config API");
        listener
            .set_nonblocking(true)
            .expect("nonblocking fake config API");
        let port = listener.local_addr().expect("fake API address").port();
        let handle = std::thread::spawn(move || {
            let deadline = Instant::now() + ACCEPT_TIMEOUT;
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = serve_config_connection(
                            stream,
                            status_line,
                            Some("application/json"),
                            &body,
                            delay,
                        );
                        break;
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(LISTENER_POLL_INTERVAL);
                    }
                    Err(_) => break,
                }
            }
        });
        (port, handle)
    }

    fn serve_delay_once(
        status_line: &'static str,
        body: String,
        delay: Duration,
    ) -> (u16, JoinHandle<String>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fake delay API");
        listener
            .set_nonblocking(true)
            .expect("nonblocking fake delay API");
        let port = listener
            .local_addr()
            .expect("fake delay API address")
            .port();
        let handle = std::thread::spawn(move || {
            let mut request_line = String::new();
            let deadline = Instant::now() + ACCEPT_TIMEOUT;
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let mut stream = configure_test_stream(stream).expect("configure mock");
                        let mut reader = BufReader::new(&mut stream);
                        let _ = reader.read_line(&mut request_line);
                        let mut line = String::new();
                        loop {
                            line.clear();
                            match reader.read_line(&mut line) {
                                Ok(0) | Err(_) => break,
                                Ok(_) if line == "\r\n" || line == "\n" => break,
                                Ok(_) => {}
                            }
                        }
                        drop(reader);
                        if !delay.is_zero() {
                            std::thread::sleep(delay);
                        }
                        let _ = write_test_response(
                            &mut stream,
                            status_line,
                            Some("application/json"),
                            &body,
                        );
                        break;
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(LISTENER_POLL_INTERVAL);
                    }
                    Err(_) => break,
                }
            }
            request_line
        });
        (port, handle)
    }

    #[test]
    fn get_delay_uses_expected_204_and_api_delay_not_wall_clock() {
        let (port, server) = serve_delay_once(
            "200 OK",
            r#"{"delay":37}"#.to_string(),
            Duration::from_millis(120),
        );
        let delay = get_delay(
            port,
            "test-secret",
            "node-a",
            "http://www.gstatic.com/generate_204",
            1_500,
        )
        .expect("delay probe");
        let request_line = server.join().expect("fake delay API thread");
        assert_eq!(delay, 37, "must return the core API delay value");
        assert!(request_line.contains("expected=204"), "{request_line}");
        assert!(
            request_line.contains("url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204"),
            "{request_line}"
        );
    }

    #[test]
    fn delay_path_expects_204_for_default_and_200_for_custom_targets() {
        let default_path = delay_path("node-a", "http://www.gstatic.com/generate_204", 4_500);
        assert!(default_path.ends_with("&expected=204"), "{default_path}");
        let custom_path = delay_path("node-a", "https://probe.example/health", 4_500);
        assert!(custom_path.ends_with("&expected=200"), "{custom_path}");
        let custom_204 = delay_path("node-a", "https://probe.example/204", 4_500);
        assert!(custom_204.ends_with("&expected=204"), "{custom_204}");
    }

    #[test]
    fn get_delay_rejects_non_204_interception_and_zero_delay() {
        let (port, server) = serve_once(
            "504 Gateway Timeout",
            r#"{"message":"delay test failed: status code error: 403 Forbidden"}"#.to_string(),
            Duration::ZERO,
        );
        let err = get_delay(
            port,
            "test-secret",
            "node-a",
            "http://www.gstatic.com/generate_204",
            1_500,
        )
        .expect_err("non-204 interception must fail the probe");
        server.join().expect("fake delay API thread");
        assert!(err.contains("HTTP 504"), "{err}");

        let (port, server) = serve_once("200 OK", r#"{"delay":0}"#.to_string(), Duration::ZERO);
        let err = get_delay(
            port,
            "test-secret",
            "node-a",
            "http://www.gstatic.com/generate_204",
            1_500,
        )
        .expect_err("zero delay must not be treated as a valid latency");
        server.join().expect("fake delay API thread");
        assert!(err.contains("non-positive delay"), "{err}");
    }

    #[test]
    fn put_configs_keeps_sanitized_core_message_for_http_400() {
        let body = r#"{"message":"listen tcp 0.0.0.0:53: bind: address already in use"}"#;
        let (port, server) = serve_once("400 Bad Request", body.to_string(), Duration::ZERO);
        let err = put_configs(port, "test-secret", "C:/weir/run/config.json")
            .expect_err("HTTP 400 must be reported");
        server.join().expect("fake API thread");
        assert_eq!(
            err,
            "PUT /configs -> HTTP 400: listen tcp 0.0.0.0:53: bind: address already in use"
        );
        assert_eq!(classify_reload_error(&err), ReloadErrorKind::Http(400));
    }

    #[test]
    fn put_configs_reports_short_client_timeout_as_timeout() {
        let (port, server) =
            serve_once("204 No Content", String::new(), Duration::from_millis(500));
        let err = put_configs_with_timeout(
            port,
            "test-secret",
            "C:/weir/run/config.json",
            Duration::from_millis(200),
        )
        .expect_err("slow core must hit the client timeout");
        server.join().expect("fake API thread");
        assert!(
            err.starts_with("PUT /configs -> timeout after 200ms"),
            "core timeout error must keep its operation prefix"
        );
        assert_eq!(classify_reload_error(&err), ReloadErrorKind::Timeout);
    }

    #[test]
    fn put_configs_reports_connection_refused_as_connect_failure() {
        // The listener must be released so the port is closed for the connect
        // attempt below; another process binding it in between is a small,
        // bounded race accepted by this negative test.
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("reserve closed port");
        let port = listener.local_addr().expect("reserved address").port();
        drop(listener);
        let err = put_configs(port, "test-secret", "C:/weir/run/config.json")
            .expect_err("closed port must fail to connect");
        assert!(
            err.starts_with("PUT /configs -> connect failed"),
            "connect failure must keep its operation prefix"
        );
        assert_eq!(classify_reload_error(&err), ReloadErrorKind::Connect);
    }

    #[test]
    fn put_configs_redacts_urls_tokens_secrets_and_user_paths_in_core_body() {
        let message = "initial rule provider download failed: Get \"https://rules.example.test/rules.yaml?token=supersecrettoken\": dial tcp 127.0.0.1:9: connectex refused; secret=topsecretpassword; local C:\\Users\\alice\\Desktop\\weir\\config.json";
        let body = serde_json::json!({ "message": message }).to_string();
        let (port, server) = serve_once("400 Bad Request", body, Duration::ZERO);
        let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let err = put_configs(port, secret, "C:/weir/run/config.json")
            .expect_err("HTTP 400 must be reported");
        server.join().expect("fake API thread");
        assert!(
            err.starts_with("PUT /configs -> HTTP 400: "),
            "core HTTP error must keep its status prefix"
        );
        assert!(
            err.contains("[redacted-url]"),
            "core error must include a redacted URL marker"
        );
        assert!(
            err.contains("[secret-redacted]"),
            "core error must include a redacted secret marker"
        );
        assert!(
            err.contains("C:\\Users\\[user]"),
            "core error must include a redacted user path"
        );
        for (idx, leaked) in [
            "supersecrettoken",
            "rules.example.test",
            "topsecretpassword",
            "alice",
            secret,
        ]
        .iter()
        .enumerate()
        {
            assert!(
                !err.contains(*leaked),
                "unexpected sensitive token at index {idx}"
            );
        }
        assert_eq!(classify_reload_error(&err), ReloadErrorKind::Http(400));
    }

    #[test]
    fn put_configs_bounds_long_core_error_bodies() {
        let long = "x".repeat(2_000);
        let body = serde_json::json!({ "message": long }).to_string();
        let (port, server) = serve_once("400 Bad Request", body, Duration::ZERO);
        let err = put_configs(port, "test-secret", "C:/weir/run/config.json")
            .expect_err("HTTP 400 must be reported");
        server.join().expect("fake API thread");
        assert!(err.chars().count() <= 430, "{}", err.chars().count());
        assert!(
            err.ends_with('…'),
            "bounded core error must end with an ellipsis"
        );
        assert_eq!(classify_reload_error(&err), ReloadErrorKind::Http(400));
    }
}
