use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use serde_json::Value;

pub const MIHOMO_API_MAX_RESPONSE: usize = 8 * 1024 * 1024;

pub fn http_request(
    port: u16,
    method: &str,
    path: &str,
    secret: &str,
    body: Option<&str>,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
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
        .map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let mut limited = stream.take((MIHOMO_API_MAX_RESPONSE as u64).saturating_add(1));
    limited.read_to_end(&mut raw).map_err(|e| e.to_string())?;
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
    let normalized = path.replace('\\', "/");
    let body = serde_json::json!({ "path": normalized }).to_string();
    let (status, response) = http_request(
        api_port,
        "PUT",
        "/configs?force=true",
        secret,
        Some(&body),
        Duration::from_millis(2500),
    )?;
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(format!(
            "PUT /configs -> HTTP {status}: {}",
            response.trim()
        ))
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

pub fn get_delay(
    api_port: u16,
    secret: &str,
    name: &str,
    test_url: &str,
    timeout_ms: u64,
) -> Result<u16, String> {
    let path = format!(
        "/proxies/{}/delay?timeout={}&url={}",
        percent_encode(name),
        timeout_ms,
        percent_encode(test_url)
    );
    let wait = Duration::from_millis(timeout_ms + 900);
    let (status, body) = http_request(api_port, "GET", &path, secret, None, wait)?;
    if status != 200 {
        return Err(format!("HTTP {status}: {}", body.trim()));
    }
    let value: Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
    value
        .get("delay")
        .and_then(Value::as_u64)
        .map(|delay| delay.min(u16::MAX as u64) as u16)
        .ok_or_else(|| "missing delay field".to_string())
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
}
