//! `lightcone`: DNS-pinned, Fernet-custodied, Redis-metered dual-port model gateway.

pub mod config;
pub mod custody;
pub mod dial;
pub mod gateway;
pub mod http;
pub mod model_stream;
pub mod redis;
pub mod server;
pub mod tls;

use std::io::{BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::http::{MAX_HEADER_LINE_BYTES, read_line_bounded};

/// Built-in container healthcheck (`lightcone healthcheck`): verifies loopback TCP `:8810`
/// accepts a connection and responds HTTP 200 to `GET /healthz`.
pub fn run_healthcheck(port: u16) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let timeout = Duration::from_secs(2);
    let mut stream =
        TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("lightcone port {port} unreachable: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .map_err(|e| format!("lightcone healthcheck write failed: {e}"))?;
    stream.flush().map_err(|e| format!("lightcone healthcheck flush failed: {e}"))?;

    let mut reader = BufReader::new(stream);
    let status_line = read_line_bounded(&mut reader, MAX_HEADER_LINE_BYTES)
        .map_err(|e| format!("lightcone healthcheck read failed: {e:?}"))?
        .ok_or_else(|| format!("lightcone port {port} returned empty healthz response"))?;
    let status = status_line.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok());
    if status != Some(200) {
        return Err(format!("lightcone port {port} healthz returned unexpected status '{status_line}'"));
    }
    Ok(())
}
