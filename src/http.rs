//! Bounded pure-stdlib HTTP/1.1 server framing, wall-clock deadlines, client disconnect
//! detection, and streaming/pooled HTTP/1.1 client.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::dial::DialStream;

pub const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;
pub const MAX_HEADERS: usize = 128;
const INITIAL_BODY_CAP: usize = 64 * 1024;
const DISCONNECT_POLL_SLICE: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub userinfo: Option<String>,
}

impl ParsedUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            ("https".to_owned(), r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            ("http".to_owned(), r)
        } else {
            return Err(format!("URL must start with http:// or https://: {trimmed}"));
        };
        let default_port: u16 = if scheme == "https" { 443 } else { 80 };
        let without_frag = rest.split_once('#').map_or(rest, |(a, _)| a);
        let (authority, path_and_query) = match without_frag.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => match without_frag.split_once('?') {
                Some((a, q)) => (a, format!("/?{q}")),
                None => (without_frag, "/".to_owned()),
            },
        };
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, hp)) => (Some(u.to_owned()), hp),
            None => (None, authority),
        };
        let (host, port) = if let Some(bracketed) = hostport.strip_prefix('[') {
            let (h, after) = bracketed.split_once(']').ok_or_else(|| "unclosed IPv6 literal in URL".to_owned())?;
            let port = if after.is_empty() {
                default_port
            } else {
                let p_str = after.strip_prefix(':').ok_or_else(|| "invalid port separator in URL".to_owned())?;
                p_str.parse::<u16>().map_err(|_| format!("invalid port '{p_str}'"))?
            };
            (h.to_ascii_lowercase(), port)
        } else if let Some((h, p_str)) = hostport.rsplit_once(':') {
            let port = p_str.parse::<u16>().map_err(|_| format!("invalid port '{p_str}'"))?;
            (h.to_ascii_lowercase(), port)
        } else {
            (hostport.to_ascii_lowercase(), default_port)
        };
        if host.is_empty() || port == 0 {
            return Err("URL missing host or valid port".to_owned());
        }
        Ok(Self { scheme, host, port, path_and_query, userinfo })
    }

    #[must_use]
    pub fn host_header(&self) -> String {
        let default_port: u16 = if self.scheme == "https" { 443 } else { 80 };
        let host_fmt = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == default_port { host_fmt } else { format!("{host_fmt}:{}", self.port) }
    }
}

#[must_use]
pub const fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        499 => "Client Closed Request",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

/// Checks whether a response header value can safely travel on HTTP/1.1 wire (Latin-1, no CR/LF/NUL).
#[must_use]
pub fn is_sendable_header_value(value: &str) -> bool {
    !value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) && value.chars().all(|c| u32::from(c) <= 0xFF)
}

/// Checks whether an outgoing request header value is printable ASCII (`0x20..=0x7E` or tab, no CR/LF/NUL).
#[must_use]
pub fn is_valid_request_header_value(value: &str) -> bool {
    value.bytes().all(|b| (0x20..=0x7E).contains(&b) || b == b'\t')
}

const fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

#[must_use]
pub fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_http_tchar)
}

/// Wraps a `TcpStream` so all reads share a single wall-clock deadline (anti-slowloris).
#[derive(Debug)]
pub struct DeadlineReader {
    stream: TcpStream,
    deadline: Instant,
}

impl DeadlineReader {
    #[must_use]
    pub fn new(stream: TcpStream, timeout: Duration) -> Self {
        Self { stream, deadline: Instant::now().checked_add(timeout).unwrap_or_else(Instant::now) }
    }

    pub fn extend_deadline(&mut self, timeout: Duration) {
        self.deadline = Instant::now().checked_add(timeout).unwrap_or_else(Instant::now);
    }
}

impl Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(remaining) = self.deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(ErrorKind::TimedOut, "I/O deadline exceeded"));
        };
        if remaining.is_zero() {
            return Err(io::Error::new(ErrorKind::TimedOut, "I/O deadline exceeded"));
        }
        let _ = self.stream.set_read_timeout(Some(remaining));
        self.stream.read(buf)
    }
}

/// Non-intrusive check for whether the downstream HTTP caller disconnected after sending its body.
pub trait DisconnectMonitor: Send + Sync {
    fn is_disconnected(&self) -> bool;
}

/// Production TCP disconnect monitor using `SO_RCVTIMEO` + `peek` (never modifies `O_NONBLOCK`).
#[derive(Debug)]
pub struct TcpDisconnectMonitor {
    stream: TcpStream,
}

impl TcpDisconnectMonitor {
    #[must_use]
    pub const fn new(stream: TcpStream) -> Self {
        Self { stream }
    }
}

impl DisconnectMonitor for TcpDisconnectMonitor {
    fn is_disconnected(&self) -> bool {
        let _ = self.stream.set_read_timeout(Some(Duration::from_millis(1)));
        let mut byte = [0u8; 1];
        match self.stream.peek(&mut byte) {
            Ok(0) => true,
            Ok(_) => false,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => false,
            Err(_) => true,
        }
    }
}

/// No-op disconnect monitor for in-memory tests.
#[derive(Debug, Default)]
pub struct NeverDisconnect;

impl DisconnectMonitor for NeverDisconnect {
    fn is_disconnected(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone)]
pub struct HttpHead {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub content_length: Option<usize>,
    pub chunked: bool,
}

impl HttpHead {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpReadError {
    BadRequest(String),
    TooLarge(String),
    Timeout,
    Io(String),
}

pub fn read_line_bounded<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Option<String>, HttpReadError> {
    let mut line = Vec::new();
    loop {
        let avail = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(HttpReadError::Timeout);
            }
            Err(err) => return Err(HttpReadError::Io(format!("read error: {err}"))),
        };
        if avail.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let (take, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos.saturating_add(1), true),
            None => (avail.len(), false),
        };
        if line.len().saturating_add(take) > max_bytes {
            return Err(HttpReadError::TooLarge("HTTP line exceeds limit".to_owned()));
        }
        if let Some(slice) = avail.get(..take) {
            line.extend_from_slice(slice);
        }
        reader.consume(take);
        if done {
            break;
        }
    }
    if line.ends_with(b"\n") {
        let _ = line.pop();
    }
    if line.ends_with(b"\r") {
        let _ = line.pop();
    }
    Ok(Some(latin1_to_string(&line)))
}

fn latin1_to_string(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    bytes.iter().map(|&b| char::from(b)).collect()
}

/// Reads the HTTP/1.1 request line and headers without touching the body.
/// Rejects ambiguous `Content-Length` + `Transfer-Encoding` smuggling and non-`chunked` TEs.
pub fn read_http_head<R: BufRead>(reader: &mut R) -> Result<Option<HttpHead>, HttpReadError> {
    let Some(req_line) = read_line_bounded(reader, MAX_HEADER_LINE_BYTES)? else {
        return Ok(None);
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or_else(|| HttpReadError::BadRequest("missing HTTP method".to_owned()))?;
    let target = parts.next().ok_or_else(|| HttpReadError::BadRequest("missing request target".to_owned()))?;
    let version = parts.next().ok_or_else(|| HttpReadError::BadRequest("missing HTTP version".to_owned()))?;
    if !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return Err(HttpReadError::BadRequest("unsupported HTTP version or malformed request line".to_owned()));
    }
    let path = target.split_once('?').map_or(target, |(p, _)| p).to_owned();

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut count = 0usize;
    loop {
        let Some(line) = read_line_bounded(reader, MAX_HEADER_LINE_BYTES)? else {
            return Err(HttpReadError::BadRequest("unexpected EOF in headers".to_owned()));
        };
        if line.is_empty() {
            break;
        }
        count = count.saturating_add(1);
        if count > MAX_HEADERS {
            return Err(HttpReadError::TooLarge("too many HTTP headers".to_owned()));
        }
        let (name_raw, val_raw) =
            line.split_once(':').ok_or_else(|| HttpReadError::BadRequest("malformed HTTP header".to_owned()))?;
        // Reject obs-fold / whitespace before colon (RFC 9112 §5.1 request smuggling vector).
        if name_raw.is_empty() || !is_valid_header_name(name_raw) {
            return Err(HttpReadError::BadRequest("invalid HTTP header name".to_owned()));
        }
        let lower = name_raw.to_ascii_lowercase();
        let val = val_raw.trim().to_owned();
        if let Some(existing) = headers.get_mut(&lower) {
            existing.push_str(", ");
            existing.push_str(&val);
        } else {
            headers.insert(lower, val);
        }
    }

    let has_te = headers.contains_key("transfer-encoding");
    let has_cl = headers.contains_key("content-length");
    if has_te && has_cl {
        return Err(HttpReadError::BadRequest("ambiguous content-length and transfer-encoding".to_owned()));
    }

    let chunked = if let Some(te) = headers.get("transfer-encoding") {
        let normalized = te.trim().to_ascii_lowercase();
        if normalized == "chunked" {
            true
        } else {
            return Err(HttpReadError::BadRequest("unsupported transfer-encoding".to_owned()));
        }
    } else {
        false
    };

    let content_length = match headers.get("content-length") {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpReadError::BadRequest("invalid content-length".to_owned()));
            }
            let n = trimmed
                .parse::<usize>()
                .map_err(|_| HttpReadError::TooLarge("content-length exceeds platform limit".to_owned()))?;
            Some(n)
        }
        None => None,
    };

    Ok(Some(HttpHead { method: method.to_owned(), path, headers, content_length, chunked }))
}

/// Tracks bytes leased from a process-wide in-flight request body memory budget.
#[derive(Debug)]
pub struct BodyBudgetLease {
    used: Arc<AtomicUsize>,
    max: usize,
    held: usize,
}

impl BodyBudgetLease {
    #[must_use]
    pub const fn new(used: Arc<AtomicUsize>, max: usize) -> Self {
        Self { used, max, held: 0 }
    }

    pub fn try_reserve(&mut self, additional: usize) -> bool {
        if additional == 0 {
            return true;
        }
        loop {
            let cur = self.used.load(Ordering::Relaxed);
            let Some(next) = cur.checked_add(additional) else {
                return false;
            };
            if next > self.max {
                return false;
            }
            if self.used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                self.held = self.held.saturating_add(additional);
                return true;
            }
        }
    }
}

impl Drop for BodyBudgetLease {
    fn drop(&mut self) {
        if self.held > 0 {
            self.used.fetch_sub(self.held, Ordering::AcqRel);
        }
    }
}

/// Reads the HTTP/1.1 request body incrementally bounded by `limit`, rejecting non-`identity` `Content-Encoding`.
pub fn read_http_body<R: BufRead>(reader: &mut R, head: &HttpHead, limit: usize) -> Result<Vec<u8>, HttpBodyError> {
    read_http_body_budgeted(reader, head, limit, None)
}

/// Reads the HTTP/1.1 request body incrementally bounded by `limit` and an optional global byte budget lease.
pub fn read_http_body_budgeted<R: BufRead>(
    reader: &mut R,
    head: &HttpHead,
    limit: usize,
    mut lease: Option<&mut BodyBudgetLease>,
) -> Result<Vec<u8>, HttpBodyError> {
    if let Some(enc) = head.header("content-encoding") {
        let trimmed = enc.trim().to_ascii_lowercase();
        if !trimmed.is_empty() && trimmed != "identity" {
            return Err(HttpBodyError::UnsupportedEncoding);
        }
    }
    if let Some(declared) = head.content_length {
        if declared > limit {
            return Err(HttpBodyError::TooLarge(limit));
        }
        // Incremental allocation: prevents memory DoS from fake large Content-Length on empty sockets.
        let mut out = Vec::with_capacity(declared.min(INITIAL_BODY_CAP));
        let mut remaining = declared;
        let mut scratch = [0u8; 16 * 1024];
        while remaining > 0 {
            let want = remaining.min(scratch.len());
            let Some(dst) = scratch.get_mut(..want) else {
                break;
            };
            match reader.read(dst) {
                Ok(0) => return Err(HttpBodyError::Io("unexpected EOF reading request body".to_owned())),
                Ok(n) => {
                    if let Some(ref mut l) = lease
                        && !l.try_reserve(n)
                    {
                        return Err(HttpBodyError::BudgetExceeded);
                    }
                    if let Some(slice) = dst.get(..n) {
                        out.extend_from_slice(slice);
                    }
                    remaining = remaining.saturating_sub(n);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(HttpBodyError::Io(e.to_string())),
            }
        }
        return Ok(out);
    }
    if head.chunked {
        return read_chunked_body(reader, limit, lease);
    }
    Ok(Vec::new())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpBodyError {
    TooLarge(usize),
    BudgetExceeded,
    UnsupportedEncoding,
    BadFraming(String),
    Io(String),
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    limit: usize,
    mut lease: Option<&mut BodyBudgetLease>,
) -> Result<Vec<u8>, HttpBodyError> {
    let mut out = Vec::new();
    let mut scratch = [0u8; 16 * 1024];
    loop {
        let line = read_line_bounded(reader, 1024)
            .map_err(|e| HttpBodyError::BadFraming(format!("{e:?}")))?
            .ok_or_else(|| HttpBodyError::BadFraming("unexpected EOF in chunked body".to_owned()))?;
        let hex = line.split(';').next().unwrap_or("").trim();
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HttpBodyError::BadFraming("invalid chunk size".to_owned()));
        }
        let size = usize::from_str_radix(hex, 16).map_err(|_| HttpBodyError::TooLarge(limit))?;
        if size == 0 {
            for _ in 0..=MAX_HEADERS {
                let trailer = read_line_bounded(reader, 1024)
                    .map_err(|e| HttpBodyError::BadFraming(format!("{e:?}")))?
                    .unwrap_or_default();
                if trailer.is_empty() {
                    return Ok(out);
                }
            }
            return Err(HttpBodyError::BadFraming("chunked trailer limit exceeded".to_owned()));
        }
        let next_len = out.len().checked_add(size).ok_or(HttpBodyError::TooLarge(limit))?;
        if next_len > limit {
            return Err(HttpBodyError::TooLarge(limit));
        }
        let mut remaining = size;
        while remaining > 0 {
            let want = remaining.min(scratch.len());
            let Some(dst) = scratch.get_mut(..want) else {
                break;
            };
            match reader.read(dst) {
                Ok(0) => return Err(HttpBodyError::Io("unexpected EOF in chunk".to_owned())),
                Ok(n) => {
                    if let Some(ref mut l) = lease
                        && !l.try_reserve(n)
                    {
                        return Err(HttpBodyError::BudgetExceeded);
                    }
                    if let Some(slice) = dst.get(..n) {
                        out.extend_from_slice(slice);
                    }
                    remaining = remaining.saturating_sub(n);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(HttpBodyError::Io(e.to_string())),
            }
        }
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|e| HttpBodyError::Io(e.to_string()))?;
        if crlf != *b"\r\n" {
            return Err(HttpBodyError::BadFraming("missing CRLF after chunk data".to_owned()));
        }
    }
}

pub fn write_http_response<W: Write>(
    writer: &mut W,
    status: u16,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> io::Result<()> {
    let mut head = String::with_capacity(256);
    let _ = write!(head, "HTTP/1.1 {status} {}\r\n", status_reason(status));
    for (k, v) in headers {
        if !matches!(k.as_str(), "content-length" | "transfer-encoding" | "connection") && is_sendable_header_value(v) {
            let _ = write!(head, "{k}: {v}\r\n");
        }
    }
    let _ = write!(head, "content-length: {}\r\nconnection: close\r\n\r\n", body.len());
    writer.write_all(head.as_bytes())?;
    if !body.is_empty() {
        writer.write_all(body)?;
    }
    writer.flush()
}

pub fn write_stream_head<W: Write>(writer: &mut W, status: u16, headers: &BTreeMap<String, String>) -> io::Result<()> {
    let mut head = String::with_capacity(256);
    let _ = write!(head, "HTTP/1.1 {status} {}\r\n", status_reason(status));
    for (k, v) in headers {
        if !matches!(k.as_str(), "content-length" | "transfer-encoding" | "connection") && is_sendable_header_value(v) {
            let _ = write!(head, "{k}: {v}\r\n");
        }
    }
    head.push_str("transfer-encoding: chunked\r\nconnection: close\r\n\r\n");
    writer.write_all(head.as_bytes())?;
    writer.flush()
}

pub fn write_stream_chunk<W: Write>(writer: &mut W, chunk: &[u8]) -> io::Result<()> {
    if chunk.is_empty() {
        return Ok(());
    }
    let header = format!("{:x}\r\n", chunk.len());
    writer.write_all(header.as_bytes())?;
    writer.write_all(chunk)?;
    writer.write_all(b"\r\n")?;
    writer.flush()
}

pub fn write_stream_end<W: Write>(writer: &mut W) -> io::Result<()> {
    writer.write_all(b"0\r\n\r\n")?;
    writer.flush()
}

// ---- Outbound HTTP/1.1 client -----------------------------------------------------

pub fn write_client_request(
    stream: &mut DialStream,
    method: &str,
    target_uri: &str,
    host_header: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    keep_alive: bool,
) -> Result<(), String> {
    for (k, v) in headers {
        if !is_valid_header_name(k) || !is_valid_request_header_value(v) {
            return Err(format!("invalid outgoing header '{k}'"));
        }
    }
    let mut head = String::with_capacity(512);
    let _ = write!(head, "{method} {target_uri} HTTP/1.1\r\nHost: {host_header}\r\n");
    for (k, v) in headers {
        if !matches!(k.as_str(), "host" | "content-length" | "connection") {
            let _ = write!(head, "{k}: {v}\r\n");
        }
    }
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let _ = write!(head, "content-length: {}\r\nconnection: {conn}\r\n\r\n", body.len());
    stream.write_all(head.as_bytes()).map_err(|e| format!("request header write failed: {e}"))?;
    if !body.is_empty() {
        stream.write_all(body).map_err(|e| format!("request body write failed: {e}"))?;
    }
    stream.flush().map_err(|e| format!("request flush failed: {e}"))
}

#[derive(Debug)]
pub enum BodyMode {
    Chunked { remaining_in_chunk: usize, awaiting_crlf: bool, draining_trailers: bool, done: bool },
    ContentLength { remaining: usize },
    UntilEof,
}

#[derive(Debug)]
pub struct ClientResponseStream {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    reader: BufReader<DialStream>,
    mode: BodyMode,
    chunk_line_buf: Vec<u8>,
    server_keep_alive: bool,
    eof_clean: bool,
}

#[derive(Debug)]
pub enum ChunkEvent {
    Data(Vec<u8>),
    Eof,
    TimedOut,
}

#[derive(Debug)]
pub enum ClientReadError {
    Timeout,
    Abandoned,
    Protocol(String),
    Io(String),
}

impl ClientResponseStream {
    pub fn read_head(
        stream: DialStream,
        first_byte_timeout: Duration,
        disconnect: &dyn DisconnectMonitor,
    ) -> Result<Self, ClientReadError> {
        let deadline = Instant::now().checked_add(first_byte_timeout).unwrap_or_else(Instant::now);
        let mut reader = BufReader::new(stream);

        let mut status = 0u16;
        let mut http_11 = true;
        let mut headers: BTreeMap<String, String> = BTreeMap::new();

        // Skip up to 4 interim 1xx responses (e.g., 100 Continue).
        for _ in 0..5 {
            let status_line = read_client_line_deadline(&mut reader, deadline, MAX_HEADER_LINE_BYTES, disconnect)?
                .ok_or_else(|| ClientReadError::Io("upstream closed before status line".to_owned()))?;
            let mut parts = status_line.split_whitespace();
            let version = parts.next().unwrap_or("");
            http_11 = version == "HTTP/1.1";
            status = parts
                .next()
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| ClientReadError::Protocol(format!("malformed status line: {status_line}")))?;

            headers.clear();
            let mut count = 0usize;
            loop {
                let Some(line) = read_client_line_deadline(&mut reader, deadline, MAX_HEADER_LINE_BYTES, disconnect)?
                else {
                    return Err(ClientReadError::Io("upstream closed before end of headers".to_owned()));
                };
                if line.is_empty() {
                    break;
                }
                count = count.saturating_add(1);
                if count > MAX_HEADERS {
                    return Err(ClientReadError::Protocol("upstream sent too many headers".to_owned()));
                }
                if let Some((name_raw, val_raw)) = line.split_once(':') {
                    let lower = name_raw.trim().to_ascii_lowercase();
                    let val = val_raw.trim().to_owned();
                    if let Some(existing) = headers.get_mut(&lower) {
                        existing.push_str(", ");
                        existing.push_str(&val);
                    } else {
                        headers.insert(lower, val);
                    }
                }
            }
            if !(100..200).contains(&status) {
                break;
            }
        }
        if (100..200).contains(&status) {
            return Err(ClientReadError::Protocol("too many interim 1xx responses".to_owned()));
        }

        let conn_hdr = headers.get("connection").map_or("", String::as_str).to_ascii_lowercase();
        let conn_close = conn_hdr.split(',').any(|p| p.trim() == "close");
        let conn_ka = conn_hdr.split(',').any(|p| p.trim() == "keep-alive");

        let chunked = headers
            .get("transfer-encoding")
            .is_some_and(|te| te.to_ascii_lowercase().split(',').any(|p| p.trim() == "chunked"));
        let (mode, can_keep_alive) = if matches!(status, 204 | 304) {
            (BodyMode::ContentLength { remaining: 0 }, http_11 && !conn_close)
        } else if chunked {
            (
                BodyMode::Chunked {
                    remaining_in_chunk: 0,
                    awaiting_crlf: false,
                    draining_trailers: false,
                    done: false,
                },
                (http_11 || conn_ka) && !conn_close,
            )
        } else if let Some(cl) = headers.get("content-length").and_then(|v| v.trim().parse::<usize>().ok()) {
            (BodyMode::ContentLength { remaining: cl }, (http_11 || conn_ka) && !conn_close)
        } else {
            (BodyMode::UntilEof, false)
        };

        let eof_clean = matches!(mode, BodyMode::ContentLength { remaining: 0 });
        Ok(Self {
            status,
            headers,
            reader,
            mode,
            chunk_line_buf: Vec::new(),
            server_keep_alive: can_keep_alive,
            eof_clean,
        })
    }

    /// Reads the next available body chunk, waiting at most `poll_timeout`.
    /// Returns `ChunkEvent::TimedOut` cleanly (preserving any partial chunk header state)
    /// so SSE keep-alive, hold renewal, and disconnect checks can tick without losing bytes.
    pub fn next_chunk(&mut self, poll_timeout: Duration) -> Result<ChunkEvent, ClientReadError> {
        let _ = self.reader.get_ref().set_read_timeout(Some(poll_timeout));
        match self.mode {
            BodyMode::ContentLength { .. } => self.next_chunk_content_length(),
            BodyMode::UntilEof => self.next_chunk_until_eof(),
            BodyMode::Chunked { .. } => self.next_chunk_chunked(),
        }
    }

    fn next_chunk_content_length(&mut self) -> Result<ChunkEvent, ClientReadError> {
        let BodyMode::ContentLength { remaining } = &mut self.mode else {
            return Ok(ChunkEvent::Eof);
        };
        if *remaining == 0 {
            self.eof_clean = true;
            return Ok(ChunkEvent::Eof);
        }
        let want = (*remaining).min(16 * 1024);
        let mut buf = vec![0u8; want];
        match self.reader.read(&mut buf) {
            Ok(0) => Err(ClientReadError::Io("upstream closed before content-length".to_owned())),
            Ok(n) => {
                buf.truncate(n);
                *remaining = remaining.saturating_sub(n);
                if *remaining == 0 {
                    self.eof_clean = true;
                }
                Ok(ChunkEvent::Data(buf))
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                Ok(ChunkEvent::TimedOut)
            }
            Err(e) => Err(ClientReadError::Io(e.to_string())),
        }
    }

    fn next_chunk_until_eof(&mut self) -> Result<ChunkEvent, ClientReadError> {
        let mut buf = vec![0u8; 16 * 1024];
        match self.reader.read(&mut buf) {
            Ok(0) => Ok(ChunkEvent::Eof),
            Ok(n) => {
                buf.truncate(n);
                Ok(ChunkEvent::Data(buf))
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                Ok(ChunkEvent::TimedOut)
            }
            Err(e) => Err(ClientReadError::Io(e.to_string())),
        }
    }

    fn drain_chunked_trailers(&mut self) -> Result<ChunkEvent, ClientReadError> {
        let BodyMode::Chunked { done, .. } = &mut self.mode else {
            return Ok(ChunkEvent::Eof);
        };
        for _ in 0..=MAX_HEADERS {
            match read_partial_line(&mut self.reader, &mut self.chunk_line_buf, 1024) {
                Ok(LinePoll::Line(line)) if line.is_empty() => {
                    *done = true;
                    self.eof_clean = true;
                    return Ok(ChunkEvent::Eof);
                }
                Ok(LinePoll::Line(_)) => {}
                Ok(LinePoll::TimedOut) => return Ok(ChunkEvent::TimedOut),
                Ok(LinePoll::Eof) => {
                    *done = true;
                    return Ok(ChunkEvent::Eof);
                }
                Err(e) => return Err(e),
            }
        }
        Err(ClientReadError::Protocol("too many chunked trailers".to_owned()))
    }

    fn next_chunk_chunked(&mut self) -> Result<ChunkEvent, ClientReadError> {
        let BodyMode::Chunked {
            remaining_in_chunk: remaining_val,
            awaiting_crlf: awaiting_crlf_flag,
            draining_trailers: draining_flag,
            done: done_flag,
        } = self.mode
        else {
            return Ok(ChunkEvent::Eof);
        };
        if done_flag {
            self.eof_clean = true;
            return Ok(ChunkEvent::Eof);
        }
        if draining_flag {
            return self.drain_chunked_trailers();
        }
        if awaiting_crlf_flag {
            match read_partial_line(&mut self.reader, &mut self.chunk_line_buf, 1024) {
                Ok(LinePoll::Line(_)) => {
                    if let BodyMode::Chunked { awaiting_crlf, .. } = &mut self.mode {
                        *awaiting_crlf = false;
                    }
                }
                Ok(LinePoll::TimedOut) => return Ok(ChunkEvent::TimedOut),
                Ok(LinePoll::Eof) => return Err(ClientReadError::Io("EOF awaiting chunk CRLF".to_owned())),
                Err(e) => return Err(e),
            }
        }
        if remaining_val == 0 {
            match read_partial_line(&mut self.reader, &mut self.chunk_line_buf, 1024) {
                Ok(LinePoll::Line(line)) => {
                    let hex = line.split(';').next().unwrap_or("").trim();
                    let size = usize::from_str_radix(hex, 16)
                        .map_err(|_| ClientReadError::Protocol(format!("invalid chunk size '{hex}'")))?;
                    if size == 0 {
                        if let BodyMode::Chunked { draining_trailers, .. } = &mut self.mode {
                            *draining_trailers = true;
                        }
                        return self.drain_chunked_trailers();
                    }
                    if let BodyMode::Chunked { remaining_in_chunk, .. } = &mut self.mode {
                        *remaining_in_chunk = size;
                    }
                }
                Ok(LinePoll::TimedOut) => return Ok(ChunkEvent::TimedOut),
                Ok(LinePoll::Eof) => return Err(ClientReadError::Io("EOF reading chunk size".to_owned())),
                Err(e) => return Err(e),
            }
        }
        let BodyMode::Chunked { remaining_in_chunk, awaiting_crlf, .. } = &mut self.mode else {
            return Ok(ChunkEvent::Eof);
        };
        let want = (*remaining_in_chunk).min(16 * 1024);
        let mut buf = vec![0u8; want];
        match self.reader.read(&mut buf) {
            Ok(0) => Err(ClientReadError::Io("EOF mid-chunk".to_owned())),
            Ok(n) => {
                buf.truncate(n);
                *remaining_in_chunk = remaining_in_chunk.saturating_sub(n);
                if *remaining_in_chunk == 0 {
                    *awaiting_crlf = true;
                }
                Ok(ChunkEvent::Data(buf))
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                Ok(ChunkEvent::TimedOut)
            }
            Err(e) => Err(ClientReadError::Io(e.to_string())),
        }
    }

    /// Consumes this stream and returns the underlying connection ONLY if cleanly reusable for HTTP/1.1 keep-alive.
    #[must_use]
    pub fn into_reusable_stream(self) -> Option<DialStream> {
        if self.server_keep_alive && self.eof_clean && self.reader.buffer().is_empty() {
            Some(self.reader.into_inner())
        } else {
            None
        }
    }

    pub fn shutdown(&self) {
        self.reader.get_ref().shutdown();
    }
}

enum LinePoll {
    Line(String),
    TimedOut,
    Eof,
}

fn read_partial_line(
    reader: &mut BufReader<DialStream>,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<LinePoll, ClientReadError> {
    loop {
        let avail = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => return Ok(LinePoll::TimedOut),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(ClientReadError::Io(e.to_string())),
        };
        if avail.is_empty() {
            return Ok(LinePoll::Eof);
        }
        let (take, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos.saturating_add(1), true),
            None => (avail.len(), false),
        };
        if buf.len().saturating_add(take) > max_bytes {
            return Err(ClientReadError::Protocol("HTTP line exceeds limit".to_owned()));
        }
        if let Some(slice) = avail.get(..take) {
            buf.extend_from_slice(slice);
        }
        reader.consume(take);
        if done {
            if buf.ends_with(b"\n") {
                let _ = buf.pop();
            }
            if buf.ends_with(b"\r") {
                let _ = buf.pop();
            }
            let s = latin1_to_string(buf);
            buf.clear();
            return Ok(LinePoll::Line(s));
        }
    }
}

fn read_client_line_deadline(
    reader: &mut BufReader<DialStream>,
    deadline: Instant,
    max_bytes: usize,
    disconnect: &dyn DisconnectMonitor,
) -> Result<Option<String>, ClientReadError> {
    let mut line = Vec::new();
    loop {
        if disconnect.is_disconnected() {
            return Err(ClientReadError::Abandoned);
        }
        let now = Instant::now();
        let Some(remaining) = deadline.checked_duration_since(now) else {
            return Err(ClientReadError::Timeout);
        };
        if remaining.is_zero() {
            return Err(ClientReadError::Timeout);
        }
        let slice_timeout = remaining.min(DISCONNECT_POLL_SLICE);
        let _ = reader.get_ref().set_read_timeout(Some(slice_timeout));
        let avail = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if Instant::now() >= deadline {
                    return Err(ClientReadError::Timeout);
                }
                continue;
            }
            Err(e) => return Err(ClientReadError::Io(e.to_string())),
        };
        if avail.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let (take, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos.saturating_add(1), true),
            None => (avail.len(), false),
        };
        if line.len().saturating_add(take) > max_bytes {
            return Err(ClientReadError::Protocol("HTTP response header line exceeds limit".to_owned()));
        }
        if let Some(slice) = avail.get(..take) {
            line.extend_from_slice(slice);
        }
        reader.consume(take);
        if done {
            break;
        }
    }
    if line.ends_with(b"\n") {
        let _ = line.pop();
    }
    if line.ends_with(b"\r") {
        let _ = line.pop();
    }
    Ok(Some(latin1_to_string(&line)))
}
