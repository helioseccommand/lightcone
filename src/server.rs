//! Dual-port HTTP/1.1 servers: `:8810` for agent runs and `:8811` for platform admin.

use std::collections::BTreeMap;
use std::io::{BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use crate::config::{LogLevel, log_line};
use crate::gateway::{Gateway, ct_eq_str};
use crate::http::{DeadlineReader, HttpHead, HttpReadError, TcpDisconnectMonitor, read_http_head, write_http_response};

const ADMIN_IO_TIMEOUT: Duration = Duration::from_secs(5);
const AGENT_READ_DEADLINE: Duration = Duration::from_secs(30);
const AGENT_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_ADMIN_CONNS: usize = 32;
const WORKER_STACK_BYTES: usize = 1024 * 1024;

const BUSY_RESPONSE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\ncontent-length: 24\r\nconnection: close\r\n\r\n{\"detail\":\"server busy\"}";

struct ConnSlot {
    counter: Arc<AtomicUsize>,
}

impl ConnSlot {
    fn try_acquire(counter: Arc<AtomicUsize>, max: usize) -> Option<Self> {
        loop {
            let cur = counter.load(Ordering::Relaxed);
            if cur >= max {
                return None;
            }
            if counter.compare_exchange_weak(cur, cur.saturating_add(1), Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                return Some(Self { counter });
            }
        }
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Spawns the `:8811` platform admin HTTP server (`GET /healthz`, bearer-authenticated `GET /stats`).
pub fn spawn_admin_server(
    addr: SocketAddr,
    gateway: Arc<Gateway>,
) -> std::io::Result<(SocketAddr, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind(addr)?;
    let local = listener.local_addr()?;
    let active = Arc::new(AtomicUsize::new(0));
    let handle = thread::Builder::new().name("admin-listener".to_owned()).spawn(move || {
        for stream in listener.incoming().flatten() {
            let Some(slot) = ConnSlot::try_acquire(Arc::clone(&active), MAX_ADMIN_CONNS) else {
                let mut s = stream;
                let _ = s.write_all(BUSY_RESPONSE);
                continue;
            };
            let gw = Arc::clone(&gateway);
            let _ = thread::Builder::new().name("admin-conn".to_owned()).stack_size(256 * 1024).spawn(move || {
                let _slot = slot;
                handle_admin_conn(stream, &gw);
            });
        }
    })?;
    Ok((local, handle))
}

fn handle_admin_conn(mut stream: TcpStream, gateway: &Gateway) {
    let _ = stream.set_write_timeout(Some(ADMIN_IO_TIMEOUT));
    let Ok(read_clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(DeadlineReader::new(read_clone, ADMIN_IO_TIMEOUT));
    let head = match read_http_head(&mut reader) {
        Ok(Some(h)) => h,
        Ok(None) => return,
        Err(HttpReadError::TooLarge(_)) => {
            let _ = write_json(&mut stream, 431, br#"{"detail":"headers too large"}"#);
            return;
        }
        Err(HttpReadError::Timeout) => {
            let _ = write_json(&mut stream, 408, br#"{"detail":"request timeout"}"#);
            return;
        }
        Err(_) => {
            let _ = write_json(&mut stream, 400, br#"{"detail":"bad request"}"#);
            return;
        }
    };

    if head.method == "GET" && head.path == "/healthz" {
        let _ = write_json(&mut stream, 200, br#"{"status":"ok"}"#);
        return;
    }

    if head.method == "GET" && head.path == "/stats" {
        if !admin_authorized(&head, &gateway.config.platform_token) {
            let _ = write_json(&mut stream, 401, br#"{"detail":"unauthorized"}"#);
            return;
        }
        let body = serde_json::to_vec(&gateway.stats_json()).unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_json(&mut stream, 200, &body);
        return;
    }

    let _ = write_json(&mut stream, 404, br#"{"detail":"not found"}"#);
}

fn admin_authorized(head: &HttpHead, expected_token: &str) -> bool {
    if expected_token.is_empty() {
        return false;
    }
    let Some(auth) = head.header("authorization") else {
        return false;
    };
    let Some(prefix) = auth.get(..7) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("bearer ") {
        return false;
    }
    let provided = auth.get(7..).unwrap_or("").trim();
    if provided.is_empty() {
        return false;
    }
    ct_eq_str(provided, expected_token)
}

/// Spawns the `:8810` agent HTTP server in a background thread and returns its bound address.
pub fn spawn_agent_server(
    addr: SocketAddr,
    gateway: Arc<Gateway>,
) -> std::io::Result<(SocketAddr, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind(addr)?;
    let local = listener.local_addr()?;
    let handle = thread::Builder::new().name("agent-listener".to_owned()).spawn(move || {
        serve_agent_listener(&listener, &gateway);
    })?;
    Ok((local, handle))
}

/// Runs the `:8810` agent HTTP server on the calling thread.
pub fn run_agent_server(addr: SocketAddr, gateway: &Arc<Gateway>) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    serve_agent_listener(&listener, gateway);
    Ok(())
}

fn serve_agent_listener(listener: &TcpListener, gateway: &Arc<Gateway>) {
    let max_sockets = gateway.config.max_inflight.saturating_mul(2).max(128);
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        let Some(slot) = ConnSlot::try_acquire(Arc::clone(&active), max_sockets) else {
            let mut s = stream;
            let _ = s.write_all(BUSY_RESPONSE);
            continue;
        };
        let gw = Arc::clone(gateway);
        if let Err(err) =
            thread::Builder::new().name("agent-conn".to_owned()).stack_size(WORKER_STACK_BYTES).spawn(move || {
                let _slot = slot;
                handle_agent_conn(stream, &gw);
            })
        {
            log_line(LogLevel::Warn, &format!("failed to spawn agent worker thread: {err}"));
        }
    }
}

fn handle_agent_conn(mut stream: TcpStream, gateway: &Arc<Gateway>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(AGENT_WRITE_TIMEOUT));
    let Ok(read_clone) = stream.try_clone() else {
        return;
    };
    let Ok(monitor_clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(DeadlineReader::new(read_clone, AGENT_READ_DEADLINE));
    let head = match read_http_head(&mut reader) {
        Ok(Some(h)) => h,
        Ok(None) => return,
        Err(HttpReadError::TooLarge(_)) => {
            let _ = write_json(&mut stream, 431, br#"{"detail":"headers too large"}"#);
            return;
        }
        Err(HttpReadError::Timeout) => {
            let _ = write_json(&mut stream, 408, br#"{"detail":"request timeout"}"#);
            return;
        }
        Err(_) => {
            let _ = write_json(&mut stream, 400, br#"{"detail":"bad request"}"#);
            return;
        }
    };
    let disconnect = TcpDisconnectMonitor::new(monitor_clone);
    gateway.handle_agent_request_with_monitor(&head, &mut reader, &mut stream, &disconnect);
}

fn write_json(stream: &mut TcpStream, status: u16, body: &[u8]) -> std::io::Result<()> {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_owned(), "application/json".to_owned());
    headers.insert("cache-control".to_owned(), "no-store".to_owned());
    write_http_response(stream, status, &headers, body)
}
