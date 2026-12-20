//! Dual-port HTTP/1.1 servers: `:8810` for agent runs and `:8811` for platform admin.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufReader, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::config::{LogLevel, log_line};
use crate::gateway::{Gateway, ct_eq_str};
use crate::http::{DeadlineReader, HttpHead, HttpReadError, TcpDisconnectMonitor, read_http_head, write_http_response};

const ADMIN_IO_TIMEOUT: Duration = Duration::from_secs(5);
const AGENT_READ_DEADLINE: Duration = Duration::from_secs(30);
const AGENT_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const HEALTHZ_RESERVE_DEADLINE: Duration = Duration::from_secs(2);
const HEALTHZ_RESERVE_SLOTS: usize = 8;
const MAX_PRE_HEAD_PER_IP: usize = 16;
const MAX_ADMIN_CONNS: usize = 32;
const MAX_ADMIN_PER_IP: usize = 8;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreHeadReject {
    PerIp,
    Global,
}

#[derive(Default)]
struct PreHeadState {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

struct PreHeadLimiter {
    state: Mutex<PreHeadState>,
    max_total: usize,
    max_per_ip: usize,
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    canonical_ip(ip).is_loopback()
}

impl PreHeadLimiter {
    fn new(max_total: usize, max_per_ip: usize) -> Self {
        Self { state: Mutex::new(PreHeadState::default()), max_total, max_per_ip }
    }

    fn try_acquire(self: &Arc<Self>, peer_ip: Option<IpAddr>) -> Result<PreHeadSlot, PreHeadReject> {
        let peer_ip = peer_ip.map(canonical_ip);
        let Ok(mut st) = self.state.lock() else {
            return Err(PreHeadReject::Global);
        };
        if let Some(ip) = peer_ip {
            let ip_count = st.per_ip.get(&ip).copied().unwrap_or(0);
            if ip_count >= self.max_per_ip {
                return Err(PreHeadReject::PerIp);
            }
        }
        if st.total >= self.max_total {
            return Err(PreHeadReject::Global);
        }
        st.total = st.total.saturating_add(1);
        if let Some(ip) = peer_ip {
            let entry = st.per_ip.entry(ip).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        Ok(PreHeadSlot { limiter: Arc::clone(self), peer_ip })
    }
}

struct PreHeadSlot {
    limiter: Arc<PreHeadLimiter>,
    peer_ip: Option<IpAddr>,
}

impl Drop for PreHeadSlot {
    fn drop(&mut self) {
        if let Ok(mut st) = self.limiter.state.lock() {
            st.total = st.total.saturating_sub(1);
            if let Some(ip) = self.peer_ip
                && let Some(count) = st.per_ip.get_mut(&ip)
            {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    st.per_ip.remove(&ip);
                }
            }
        }
    }
}

fn send_busy_nonblocking(mut stream: TcpStream) {
    let _ = stream.set_nonblocking(true);
    let _ = stream.write(BUSY_RESPONSE);
}

/// Spawns the `:8811` platform admin HTTP server (`GET /healthz`, bearer-authenticated `GET /stats`).
pub fn spawn_admin_server(
    addr: SocketAddr,
    gateway: Arc<Gateway>,
) -> std::io::Result<(SocketAddr, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind(addr)?;
    let local = listener.local_addr()?;
    let pre_head = Arc::new(PreHeadLimiter::new(MAX_ADMIN_CONNS, MAX_ADMIN_PER_IP));
    let healthz_reserve = Arc::new(AtomicUsize::new(0));
    let handle = thread::Builder::new().name("admin-listener".to_owned()).spawn(move || {
        for stream in listener.incoming().flatten() {
            let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
            match pre_head.try_acquire(peer_ip) {
                Ok(pre_slot) => {
                    let gw = Arc::clone(&gateway);
                    let _ =
                        thread::Builder::new().name("admin-conn".to_owned()).stack_size(256 * 1024).spawn(move || {
                            handle_admin_conn(stream, &gw, pre_slot);
                        });
                }
                Err(PreHeadReject::Global) if peer_ip.is_some_and(is_loopback_ip) => {
                    let Some(hslot) = ConnSlot::try_acquire(Arc::clone(&healthz_reserve), HEALTHZ_RESERVE_SLOTS) else {
                        send_busy_nonblocking(stream);
                        continue;
                    };
                    let _ = thread::Builder::new().name("admin-healthz".to_owned()).stack_size(256 * 1024).spawn(
                        move || {
                            let _slot = hslot;
                            handle_healthz_only_conn(stream);
                        },
                    );
                }
                Err(_) => {
                    send_busy_nonblocking(stream);
                }
            }
        }
    })?;
    Ok((local, handle))
}

fn handle_admin_conn(mut stream: TcpStream, gateway: &Gateway, pre_slot: PreHeadSlot) {
    let _ = stream.set_write_timeout(Some(ADMIN_IO_TIMEOUT));
    let Ok(read_clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(DeadlineReader::new(read_clone, gateway.config.admin_head_deadline));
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
    drop(pre_slot);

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
    let max_pre_head = max_sockets.saturating_div(2).max(32);
    let pre_head = Arc::new(PreHeadLimiter::new(max_pre_head, MAX_PRE_HEAD_PER_IP.min(max_pre_head)));
    let active = Arc::new(AtomicUsize::new(0));
    let healthz_reserve = Arc::new(AtomicUsize::new(0));

    for stream in listener.incoming().flatten() {
        let peer_ip = stream.peer_addr().ok().map(|addr| addr.ip());
        match pre_head.try_acquire(peer_ip) {
            Ok(pre_slot) => {
                let gw = Arc::clone(gateway);
                let active_ref = Arc::clone(&active);
                if let Err(err) = thread::Builder::new()
                    .name("agent-conn".to_owned())
                    .stack_size(WORKER_STACK_BYTES)
                    .spawn(move || {
                        handle_agent_conn(stream, &gw, pre_slot, &active_ref, max_sockets);
                    })
                {
                    log_line(LogLevel::Warn, &format!("failed to spawn agent worker thread: {err}"));
                }
            }
            Err(PreHeadReject::Global) if peer_ip.is_some_and(is_loopback_ip) => {
                let Some(hslot) = ConnSlot::try_acquire(Arc::clone(&healthz_reserve), HEALTHZ_RESERVE_SLOTS) else {
                    send_busy_nonblocking(stream);
                    continue;
                };
                if let Err(err) =
                    thread::Builder::new().name("agent-healthz".to_owned()).stack_size(256 * 1024).spawn(move || {
                        let _slot = hslot;
                        handle_healthz_only_conn(stream);
                    })
                {
                    log_line(LogLevel::Warn, &format!("failed to spawn healthz worker thread: {err}"));
                }
            }
            Err(_) => {
                send_busy_nonblocking(stream);
            }
        }
    }
}

fn handle_healthz_only_conn(mut stream: TcpStream) {
    let _ = stream.set_write_timeout(Some(HEALTHZ_RESERVE_DEADLINE));
    let Ok(read_clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(DeadlineReader::new(read_clone, HEALTHZ_RESERVE_DEADLINE));
    let Ok(Some(head)) = read_http_head(&mut reader) else {
        return;
    };
    if head.method == "GET" && head.path == "/healthz" {
        let _ = write_json(&mut stream, 200, br#"{"status":"ok"}"#);
    } else {
        let _ = stream.write_all(BUSY_RESPONSE);
    }
}

fn handle_agent_conn(
    mut stream: TcpStream,
    gateway: &Arc<Gateway>,
    pre_slot: PreHeadSlot,
    active: &Arc<AtomicUsize>,
    max_sockets: usize,
) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(AGENT_WRITE_TIMEOUT));
    let Ok(read_clone) = stream.try_clone() else {
        return;
    };
    let Ok(monitor_clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(DeadlineReader::new(read_clone, gateway.config.agent_head_deadline));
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
    drop(pre_slot);

    if head.method == "GET" && head.path == "/healthz" {
        let _ = write_json(&mut stream, 200, br#"{"status":"ok"}"#);
        return;
    }

    let Some(_active_slot) = ConnSlot::try_acquire(Arc::clone(active), max_sockets) else {
        let _ = stream.write_all(BUSY_RESPONSE);
        return;
    };
    reader.get_mut().extend_deadline(AGENT_READ_DEADLINE);
    let disconnect = TcpDisconnectMonitor::new(monitor_clone);
    gateway.handle_agent_request_with_monitor(&head, &mut reader, &mut stream, &disconnect);
}

fn write_json(stream: &mut TcpStream, status: u16, body: &[u8]) -> std::io::Result<()> {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_owned(), "application/json".to_owned());
    headers.insert("cache-control".to_owned(), "no-store".to_owned());
    write_http_response(stream, status, &headers, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn pre_head_limiter_isolates_peers_and_cleans_up() {
        let limiter = Arc::new(PreHeadLimiter::new(32, 8));
        let attacker = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let victim = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // Single peer hits per-IP cap (8) without exhausting global cap (32).
        let mut held = Vec::new();
        for _ in 0..8 {
            let slot = limiter.try_acquire(Some(attacker));
            assert!(slot.is_ok());
            if let Ok(s) = slot {
                held.push(s);
            }
        }
        assert!(matches!(limiter.try_acquire(Some(attacker)), Err(PreHeadReject::PerIp)));

        // Another peer is completely unaffected!
        let victim_slot = limiter.try_acquire(Some(victim));
        assert!(victim_slot.is_ok());
        drop(victim_slot);

        // Four distinct peers saturate global cap (32) -> returns Global rejection.
        for octet in 2u8..=4 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet));
            for _ in 0..8 {
                let slot = limiter.try_acquire(Some(ip));
                assert!(slot.is_ok());
                if let Ok(s) = slot {
                    held.push(s);
                }
            }
        }
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(matches!(limiter.try_acquire(Some(loopback)), Err(PreHeadReject::Global)));

        // IPv4-mapped IPv6 loopback is recognized as loopback and canonicalized.
        let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        assert!(is_loopback_ip(mapped));
        assert!(is_loopback_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        drop(held);
        if let Ok(st) = limiter.state.lock() {
            assert_eq!(st.total, 0);
            assert!(st.per_ip.is_empty());
        }
    }
}
