use crate::dpi::{
    extract_http_host, looks_like_http_request, obfuscate_http_host_header, parse_tls_client_hello,
    peek_tls_record_total_len, write_client_hello_async, BypassMode, TunnelConfig,
    MAX_TLS_RECORD_TOTAL, TLS_RECORD_HEADER_SIZE,
};
use crate::tun_device::TunDevice;
use ipstack::{IpStack, IpStackConfig, IpStackStream, IpStackTcpStream};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, UdpSocket};
use tokio::runtime::Builder as RuntimeBuilder;
use tokio::sync::{watch, Semaphore};
use tokio::time::timeout;

const MAX_CONCURRENT_TCP: usize = 128;
const MAX_CONCURRENT_UDP: usize = 64;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_PACKET_TIMEOUT: Duration = Duration::from_secs(60);
const TLS_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);
const READ_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_BUF_SIZE: usize = 8192;
const UDP_BUF_SIZE: usize = 4096;

pub const LOG_INFO: i32 = 0;
pub const LOG_SUCCESS: i32 = 1;
pub const LOG_ERROR: i32 = 3;

pub trait TunnelCallbacks: Send + Sync + 'static {
    fn protect_socket(&self, fd: RawFd) -> bool;
    fn resolve_dns(&self, query: &[u8]) -> Option<Vec<u8>>;
    fn on_log(
        &self,
        severity: i32,
        protocol: &str,
        target: &str,
        action: &str,
        latency_ms: i64,
        detail: &str,
    );
}

pub struct TunnelState {
    shutdown_tx: watch::Sender<bool>,
    running: Arc<AtomicBool>,
    _worker: Option<JoinHandle<()>>,
}

static ACTIVE_TUNNEL: Mutex<Option<TunnelState>> = Mutex::new(None);
static LIVE_CONFIG: RwLock<TunnelConfig> = RwLock::new(TunnelConfig::default_const());

static ACTIVE_CONNECTIONS: AtomicI64 = AtomicI64::new(0);
static TOTAL_CONNECTIONS: AtomicU64 = AtomicU64::new(0);
static BYTES_SENT: AtomicU64 = AtomicU64::new(0);
static BYTES_RECEIVED: AtomicU64 = AtomicU64::new(0);
static TLS_SPLIT_COUNT: AtomicU64 = AtomicU64::new(0);
static HTTP_BYPASS_COUNT: AtomicU64 = AtomicU64::new(0);
static FAILED_CONNECTIONS: AtomicU64 = AtomicU64::new(0);
static QUIC_BLOCKED_COUNT: AtomicU64 = AtomicU64::new(0);

struct ActiveConnGuard;

impl ActiveConnGuard {
    fn new() -> Self {
        ACTIVE_CONNECTIONS.fetch_add(1, Ordering::Relaxed);
        TOTAL_CONNECTIONS.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        let prev = ACTIVE_CONNECTIONS.fetch_sub(1, Ordering::Relaxed);
        if prev <= 0 {
            ACTIVE_CONNECTIONS.store(0, Ordering::Relaxed);
        }
    }
}

pub fn update_config(config: TunnelConfig) {
    if let Ok(mut guard) = LIVE_CONFIG.write() {
        *guard = config;
    }
}

fn snapshot_config() -> TunnelConfig {
    LIVE_CONFIG
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| TunnelConfig::default_const())
}

/// Returns `[active, total, bytesSent, bytesReceived, tlsSplits, httpBypasses, failedConns, quicBlocked]`.
pub fn get_stats() -> [i64; 8] {
    [
        ACTIVE_CONNECTIONS.load(Ordering::Relaxed).max(0),
        TOTAL_CONNECTIONS.load(Ordering::Relaxed) as i64,
        BYTES_SENT.load(Ordering::Relaxed) as i64,
        BYTES_RECEIVED.load(Ordering::Relaxed) as i64,
        TLS_SPLIT_COUNT.load(Ordering::Relaxed) as i64,
        HTTP_BYPASS_COUNT.load(Ordering::Relaxed) as i64,
        FAILED_CONNECTIONS.load(Ordering::Relaxed) as i64,
        QUIC_BLOCKED_COUNT.load(Ordering::Relaxed) as i64,
    ]
}

pub fn reset_counters() {
    TOTAL_CONNECTIONS.store(0, Ordering::Relaxed);
    BYTES_SENT.store(0, Ordering::Relaxed);
    BYTES_RECEIVED.store(0, Ordering::Relaxed);
    TLS_SPLIT_COUNT.store(0, Ordering::Relaxed);
    HTTP_BYPASS_COUNT.store(0, Ordering::Relaxed);
    FAILED_CONNECTIONS.store(0, Ordering::Relaxed);
    QUIC_BLOCKED_COUNT.store(0, Ordering::Relaxed);
}

pub fn start_tunnel(
    tun_fd: RawFd,
    mtu: u16,
    initial_config: TunnelConfig,
    callbacks: Arc<dyn TunnelCallbacks>,
) -> io::Result<()> {
    // Stop any previous session non-blockingly before replacing.
    stop_tunnel();
    update_config(initial_config);

    let owned_tun_fd = TunDevice::dup_nonblocking_fd(tun_fd)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);
    let running = Arc::new(AtomicBool::new(true));
    let running_flag = running.clone();
    let safe_mtu = mtu.max(1280);

    let worker = std::thread::Builder::new()
        .name("omnishield-ipstack".to_string())
        .spawn(move || {
            let rt = match RuntimeBuilder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .thread_name("omnishield-tokio")
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    running_flag.store(false, Ordering::Release);
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };

            rt.block_on(async move {
                // AsyncFd::register must execute inside an active Tokio reactor.
                let tun_device = match TunDevice::from_owned(owned_tun_fd) {
                    Ok(dev) => dev,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(()));

                run_loop(tun_device, safe_mtu, callbacks, shutdown_rx).await;
            });

            running_flag.store(false, Ordering::Release);
        })?;

    match ready_rx.recv() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "Tunnel worker exited before initializing Tokio runtime",
            ));
        }
    }

    if let Ok(mut guard) = ACTIVE_TUNNEL.lock() {
        *guard = Some(TunnelState {
            shutdown_tx,
            running,
            _worker: Some(worker),
        });
    }
    Ok(())
}

/// Non-blocking shutdown signal so Android's main thread never stalls on Stop.
pub fn stop_tunnel() {
    if let Ok(mut guard) = ACTIVE_TUNNEL.lock() {
        if let Some(state) = guard.take() {
            state.running.store(false, Ordering::Release);
            let _ = state.shutdown_tx.send(true);
            // Intentionally detach worker JoinHandle so caller returns immediately.
            drop(state);
        }
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

async fn run_loop(
    tun_device: TunDevice,
    mtu: u16,
    callbacks: Arc<dyn TunnelCallbacks>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut cfg = IpStackConfig::default();
    if cfg.mtu(mtu).is_err() {
        let _ = cfg.mtu(1280);
    }
    cfg.packet_information(false);
    cfg.udp_timeout(UDP_IDLE_TIMEOUT);

    let mut stack = IpStack::new(cfg, tun_device);
    let tcp_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP));
    let udp_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_UDP));

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let stream = tokio::select! {
            _ = wait_shutdown(&mut shutdown_rx) => break,
            res = stack.accept() => match res {
                Ok(s) => s,
                Err(_) => break,
            }
        };

        match stream {
            IpStackStream::Tcp(tcp) => {
                let Ok(permit) = tcp_slots.clone().try_acquire_owned() else {
                    drop(tcp);
                    continue;
                };
                let cb = callbacks.clone();
                let rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_tcp(tcp, cb, rx).await;
                });
            }
            IpStackStream::Udp(mut udp) => {
                let dst = udp.peer_addr();
                if dst.port() == 53 {
                    let cb = callbacks.clone();
                    let mut rx = shutdown_rx.clone();
                    tokio::spawn(async move {
                        handle_dns_udp(&mut udp, cb, &mut rx).await;
                    });
                } else if dst.port() == 443 && snapshot_config().block_quic {
                    QUIC_BLOCKED_COUNT.fetch_add(1, Ordering::Relaxed);
                    drop(udp);
                } else {
                    let Ok(permit) = udp_slots.clone().try_acquire_owned() else {
                        drop(udp);
                        continue;
                    };
                    let cb = callbacks.clone();
                    let mut rx = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_relay_udp(&mut udp, dst, cb, &mut rx).await;
                    });
                }
            }
            IpStackStream::UnknownTransport(_) | IpStackStream::UnknownNetwork(_) => {
                // Non-TCP/UDP packets (e.g., ICMP) are ignored safely.
            }
        }
    }
}

async fn handle_tcp(
    mut tcp: IpStackTcpStream,
    callbacks: Arc<dyn TunnelCallbacks>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let _conn_guard = ActiveConnGuard::new();
    let started = Instant::now();
    let dst = tcp.peer_addr();
    let dst_label = dst.to_string();

    let sock = match if dst.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    } {
        Ok(s) => s,
        Err(e) => {
            FAILED_CONNECTIONS.fetch_add(1, Ordering::Relaxed);
            log_if_enabled(
                &callbacks,
                LOG_ERROR,
                "TCP",
                &dst_label,
                "Socket Error",
                started.elapsed().as_millis() as i64,
                &e.to_string(),
            );
            let _ = tcp.shutdown().await;
            return;
        }
    };

    if !callbacks.protect_socket(sock.as_raw_fd()) {
        FAILED_CONNECTIONS.fetch_add(1, Ordering::Relaxed);
        log_if_enabled(
            &callbacks,
            LOG_ERROR,
            "TCP",
            &dst_label,
            "Protect Failed",
            started.elapsed().as_millis() as i64,
            "VpnService.protect() returned false",
        );
        let _ = tcp.shutdown().await;
        return;
    }

    let connect_res = tokio::select! {
        _ = wait_shutdown(&mut shutdown_rx) => return,
        r = timeout(CONNECT_TIMEOUT, sock.connect(dst)) => r,
    };

    let mut remote = match connect_res {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            FAILED_CONNECTIONS.fetch_add(1, Ordering::Relaxed);
            log_if_enabled(
                &callbacks,
                LOG_ERROR,
                "TCP",
                &dst_label,
                "Connect Failed",
                started.elapsed().as_millis() as i64,
                &e.to_string(),
            );
            let _ = tcp.shutdown().await;
            return;
        }
        Err(_) => {
            FAILED_CONNECTIONS.fetch_add(1, Ordering::Relaxed);
            log_if_enabled(
                &callbacks,
                LOG_ERROR,
                "TCP",
                &dst_label,
                "Timeout",
                started.elapsed().as_millis() as i64,
                "TCP connect timed out",
            );
            let _ = tcp.shutdown().await;
            return;
        }
    };
    let _ = remote.set_nodelay(true);

    // Race client-first vs server-first so protocols like SSH/SMTP/FTP never stall.
    let mut cli_buf = vec![0u8; 4096];
    let mut srv_buf = vec![0u8; RELAY_BUF_SIZE];
    let first_event = tokio::select! {
        _ = wait_shutdown(&mut shutdown_rx) => return,
        r = timeout(FIRST_PACKET_TIMEOUT, tcp.read(&mut cli_buf)) => FirstEvent::Client(r),
        r = timeout(FIRST_PACKET_TIMEOUT, remote.read(&mut srv_buf)) => FirstEvent::Server(r),
    };

    match first_event {
        FirstEvent::Client(Ok(Ok(n))) if n > 0 => {
            let mut client_data = cli_buf[..n].to_vec();
            let cfg = snapshot_config();
            let connect_ms = started.elapsed().as_millis() as i64;

            if client_data[0] == 0x16 {
                // Reassemble fragmented TLS ClientHello records (e.g., PQ hybrid > 1500 bytes).
                reassemble_tls_record(&mut tcp, &mut client_data, &mut shutdown_rx).await;
                let info = parse_tls_client_hello(&client_data);
                let sni = info.as_ref().map(|i| i.sni_host_name.clone());
                let target = sni.as_deref().unwrap_or(&dst_label);
                let apply_bypass = cfg.should_bypass(sni.as_deref());

                let (did_split, write_res) = if apply_bypass && cfg.bypass_mode != BypassMode::None
                {
                    match write_client_hello_async(
                        &mut remote,
                        &client_data,
                        cfg.bypass_mode,
                        cfg.tcp_chunk_size,
                        cfg.chunk_delay_ms,
                    )
                    .await
                    {
                        Ok(split) => (split, Ok(())),
                        Err(e) => (false, Err(e)),
                    }
                } else {
                    (false, remote.write_all(&client_data).await)
                };

                if write_res.is_err() {
                    FAILED_CONNECTIONS.fetch_add(1, Ordering::Relaxed);
                    let _ = tcp.shutdown().await;
                    return;
                }
                BYTES_SENT.fetch_add(client_data.len() as u64, Ordering::Relaxed);

                if did_split {
                    TLS_SPLIT_COUNT.fetch_add(1, Ordering::Relaxed);
                }
                if cfg.enable_logs {
                    let (sev, action, detail) = if did_split {
                        (
                            LOG_SUCCESS,
                            cfg.bypass_mode.short_label(),
                            format!("Direct Rust · {dst_label}"),
                        )
                    } else if !apply_bypass {
                        (LOG_INFO, "Rule Bypass", format!("Skipped by domain rule · {dst_label}"))
                    } else {
                        (LOG_INFO, "Direct", format!("TLS passthrough · {dst_label}"))
                    };
                    callbacks.on_log(sev, "TLS", target, action, connect_ms, &detail);
                }
            } else if looks_like_http_request(&client_data) {
                let host = extract_http_host(&client_data);
                let target = host.as_deref().unwrap_or(&dst_label);
                let apply_bypass = cfg.should_bypass(host.as_deref());

                let (payload, modified) = if apply_bypass && cfg.http_header_bypass {
                    obfuscate_http_host_header(&client_data)
                } else {
                    (client_data, false)
                };
                if remote.write_all(&payload).await.is_err() {
                    FAILED_CONNECTIONS.fetch_add(1, Ordering::Relaxed);
                    let _ = tcp.shutdown().await;
                    return;
                }
                BYTES_SENT.fetch_add(payload.len() as u64, Ordering::Relaxed);

                if modified {
                    HTTP_BYPASS_COUNT.fetch_add(1, Ordering::Relaxed);
                }
                if cfg.enable_logs {
                    let (sev, action, detail) = if modified {
                        (
                            LOG_SUCCESS,
                            "Host: → hOsT:",
                            format!("Direct Rust · {dst_label}"),
                        )
                    } else if !apply_bypass {
                        (LOG_INFO, "Rule Bypass", format!("Skipped by domain rule · {dst_label}"))
                    } else {
                        (LOG_INFO, "Direct", format!("HTTP passthrough · {dst_label}"))
                    };
                    callbacks.on_log(sev, "HTTP", target, action, connect_ms, &detail);
                }
            } else {
                if remote.write_all(&client_data).await.is_err() {
                    FAILED_CONNECTIONS.fetch_add(1, Ordering::Relaxed);
                    let _ = tcp.shutdown().await;
                    return;
                }
                BYTES_SENT.fetch_add(client_data.len() as u64, Ordering::Relaxed);
                if cfg.enable_logs {
                    callbacks.on_log(
                        LOG_INFO,
                        "TCP",
                        &dst_label,
                        "Direct",
                        connect_ms,
                        "Direct Rust stream",
                    );
                }
            }
        }
        FirstEvent::Server(Ok(Ok(n))) if n > 0 => {
            if tcp.write_all(&srv_buf[..n]).await.is_err() {
                let _ = remote.shutdown().await;
                return;
            }
            BYTES_RECEIVED.fetch_add(n as u64, Ordering::Relaxed);
            log_if_enabled(
                &callbacks,
                LOG_INFO,
                "TCP",
                &dst_label,
                "Direct",
                started.elapsed().as_millis() as i64,
                "Server-first direct stream",
            );
        }
        _ => {
            let _ = remote.shutdown().await;
            let _ = tcp.shutdown().await;
            return;
        }
    }

    relay_with_stats(tcp, remote, shutdown_rx).await;
}

enum FirstEvent {
    Client(Result<io::Result<usize>, tokio::time::error::Elapsed>),
    Server(Result<io::Result<usize>, tokio::time::error::Elapsed>),
}

async fn reassemble_tls_record(
    tcp: &mut IpStackTcpStream,
    buf: &mut Vec<u8>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let deadline = tokio::time::Instant::now() + TLS_REASSEMBLY_TIMEOUT;
    let mut tmp = [0u8; 2048];

    while buf.len() < TLS_RECORD_HEADER_SIZE {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        tokio::select! {
            _ = wait_shutdown(shutdown_rx) => return,
            res = timeout(remaining, tcp.read(&mut tmp)) => match res {
                Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&tmp[..n]),
                _ => return,
            }
        }
    }

    let Some(expected_total) = peek_tls_record_total_len(buf) else {
        return;
    };
    if expected_total > MAX_TLS_RECORD_TOTAL {
        return;
    }

    while buf.len() < expected_total {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        tokio::select! {
            _ = wait_shutdown(shutdown_rx) => return,
            res = timeout(remaining, tcp.read(&mut tmp)) => match res {
                Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&tmp[..n]),
                _ => return,
            }
        }
    }
}

async fn relay_with_stats(
    tcp: IpStackTcpStream,
    remote: tokio::net::TcpStream,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (mut cli_r, mut cli_w) = tokio::io::split(tcp);
    let (mut srv_r, mut srv_w) = tokio::io::split(remote);
    let mut cli_buf = vec![0u8; RELAY_BUF_SIZE];
    let mut srv_buf = vec![0u8; RELAY_BUF_SIZE];
    let mut cli_eof = false;
    let mut srv_eof = false;

    loop {
        if cli_eof && srv_eof {
            break;
        }
        let idle = if cli_eof || srv_eof {
            HALF_CLOSE_DRAIN_TIMEOUT
        } else {
            READ_IDLE_TIMEOUT
        };

        tokio::select! {
            _ = wait_shutdown(&mut shutdown_rx) => break,
            res = timeout(idle, cli_r.read(&mut cli_buf)), if !cli_eof => {
                match res {
                    Ok(Ok(n)) if n > 0 => {
                        if srv_w.write_all(&cli_buf[..n]).await.is_err() {
                            break;
                        }
                        BYTES_SENT.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    _ => {
                        cli_eof = true;
                        let _ = srv_w.shutdown().await;
                    }
                }
            }
            res = timeout(idle, srv_r.read(&mut srv_buf)), if !srv_eof => {
                match res {
                    Ok(Ok(n)) if n > 0 => {
                        if cli_w.write_all(&srv_buf[..n]).await.is_err() {
                            break;
                        }
                        BYTES_RECEIVED.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    _ => {
                        srv_eof = true;
                        let _ = cli_w.shutdown().await;
                    }
                }
            }
        }
    }

    let _ = srv_w.shutdown().await;
    let _ = cli_w.shutdown().await;
}

fn log_if_enabled(
    callbacks: &Arc<dyn TunnelCallbacks>,
    severity: i32,
    protocol: &str,
    target: &str,
    action: &str,
    latency_ms: i64,
    detail: &str,
) {
    if snapshot_config().enable_logs {
        callbacks.on_log(severity, protocol, target, action, latency_ms, detail);
    }
}

async fn handle_dns_udp(
    udp: &mut ipstack::IpStackUdpStream,
    callbacks: Arc<dyn TunnelCallbacks>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; UDP_BUF_SIZE];
    loop {
        let n = tokio::select! {
            _ = wait_shutdown(shutdown_rx) => break,
            res = timeout(Duration::from_secs(10), udp.read(&mut buf)) => match res {
                Ok(Ok(n)) if n > 0 => n,
                _ => break,
            }
        };
        let query = buf[..n].to_vec();
        let cb = callbacks.clone();
        let response = tokio::task::spawn_blocking(move || cb.resolve_dns(&query)).await;
        if let Ok(Some(resp_bytes)) = response {
            if !resp_bytes.is_empty() {
                let _ = udp.write_all(&resp_bytes).await;
            }
        }
    }
}

async fn handle_relay_udp(
    udp: &mut ipstack::IpStackUdpStream,
    dst: SocketAddr,
    callbacks: Arc<dyn TunnelCallbacks>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let bind_addr: SocketAddr = if dst.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };

    let Ok(std_sock) = StdUdpSocket::bind(bind_addr) else {
        return;
    };
    if !callbacks.protect_socket(std_sock.as_raw_fd()) {
        return;
    }
    if std_sock.set_nonblocking(true).is_err() {
        return;
    }
    if std_sock.connect(dst).is_err() {
        return;
    }
    let Ok(remote) = UdpSocket::from_std(std_sock) else {
        return;
    };

    let mut tun_buf = vec![0u8; UDP_BUF_SIZE];
    let mut net_buf = vec![0u8; UDP_BUF_SIZE];
    loop {
        tokio::select! {
            _ = wait_shutdown(shutdown_rx) => break,
            res = timeout(UDP_IDLE_TIMEOUT, udp.read(&mut tun_buf)) => match res {
                Ok(Ok(n)) if n > 0 => {
                    if remote.send(&tun_buf[..n]).await.is_err() {
                        break;
                    }
                }
                _ => break,
            },
            res = timeout(UDP_IDLE_TIMEOUT, remote.recv(&mut net_buf)) => match res {
                Ok(Ok(n)) if n > 0 => {
                    if udp.write_all(&net_buf[..n]).await.is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoopCallbacks;

    impl TunnelCallbacks for NoopCallbacks {
        fn protect_socket(&self, _fd: RawFd) -> bool {
            true
        }

        fn resolve_dns(&self, _query: &[u8]) -> Option<Vec<u8>> {
            None
        }

        fn on_log(
            &self,
            _severity: i32,
            _protocol: &str,
            _target: &str,
            _action: &str,
            _latency_ms: i64,
            _detail: &str,
        ) {
        }
    }

    #[test]
    fn start_and_stop_from_non_tokio_thread() {
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) },
            0
        );
        let cfg = TunnelConfig::default_const();
        let res = start_tunnel(fds[0], 1500, cfg, Arc::new(NoopCallbacks));
        stop_tunnel();
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        assert!(res.is_ok(), "start_tunnel failed: {res:?}");
    }
}
