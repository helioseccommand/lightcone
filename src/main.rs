use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use lightcone::config::{Config, LogLevel, log_line};
use lightcone::custody::{CUSTODY_KEY_ENV, CustodyProvider, EnvCustody};
use lightcone::gateway::{Gateway, HttpPlatformClient, PinnedUpstreamTransport};
use lightcone::redis::RespClient;
use lightcone::run_healthcheck;
use lightcone::server::{run_agent_server, spawn_admin_server};
use lightcone::tls::TlsConfigCache;

fn main() -> ExitCode {
    let cmd = std::env::args().nth(1);
    match cmd.as_deref() {
        Some("healthcheck") => {
            let port: u16 = std::env::var("MODEL_AGENT_PORT")
                .ok()
                .and_then(|v| v.trim().parse().ok())
                .filter(|&p| p > 0)
                .unwrap_or(8810);
            match run_healthcheck(port) {
                Ok(()) => ExitCode::SUCCESS,
                Err(msg) => {
                    eprintln!("lightcone healthcheck failed: {msg}");
                    ExitCode::FAILURE
                }
            }
        }
        None => run_daemon(),
        Some(other) => {
            eprintln!("unknown subcommand '{other}'; expected: healthcheck");
            ExitCode::from(2)
        }
    }
}

fn run_daemon() -> ExitCode {
    let config = Config::from_env();
    if config.platform_token.is_empty() {
        log_line(LogLevel::Error, "MODEL_GATEWAY_ADMIN_TOKEN is required; refusing to start");
        return ExitCode::FAILURE;
    }

    let custody = Arc::new(EnvCustody::new());
    if !custody.custody_available() {
        log_line(
            LogLevel::Error,
            &format!("{CUSTODY_KEY_ENV} is not set or not usable: every provider that needs a key will be refused"),
        );
    }

    let redis = match RespClient::new(&config.redis_url) {
        Ok(client) => Arc::new(client),
        Err(msg) => {
            log_line(LogLevel::Error, &format!("configuration error: {msg}"));
            return ExitCode::FAILURE;
        }
    };

    let tls = Arc::new(TlsConfigCache::new());
    let platform = Arc::new(HttpPlatformClient::new(
        &config.platform_url,
        config.platform_token.clone(),
        config.platform_timeout,
        Arc::clone(&tls),
    ));
    let upstream = Arc::new(PinnedUpstreamTransport::new(config.upstream_proxy.clone(), Arc::clone(&tls)));

    let agent_port = config.agent_port;
    let admin_port = config.admin_port;
    let gateway = Arc::new(Gateway::new(config, redis, platform, upstream, custody));

    let admin_addr = SocketAddr::from(([0, 0, 0, 0], admin_port));
    match spawn_admin_server(admin_addr, Arc::clone(&gateway)) {
        Ok((bound, _handle)) => log_line(LogLevel::Info, &format!("admin surface on :{port}", port = bound.port())),
        Err(err) => {
            log_line(LogLevel::Error, &format!("failed to bind admin listener on {admin_addr}: {err}"));
            return ExitCode::FAILURE;
        }
    }

    let agent_addr = SocketAddr::from(([0, 0, 0, 0], agent_port));
    log_line(LogLevel::Info, &format!("model gateway: runs on :{agent_port}, platform on :{admin_port}"));
    match run_agent_server(agent_addr, &gateway) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            log_line(LogLevel::Error, &format!("failed to bind agent listener on {agent_addr}: {err}"));
            ExitCode::FAILURE
        }
    }
}
