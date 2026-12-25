use crate::socks5::connect_socks5;
use crate::tun_device::TunDevice;
use ipstack::{IpStack, IpStackConfig, IpStackStream};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::runtime::Builder as RuntimeBuilder;
use tokio::sync::{watch, Semaphore};
use tokio::time::timeout;

const MAX_CONCURRENT_TCP: usize = 128;
const MAX_CONCURRENT_UDP: usize = 64;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_BUF_SIZE: usize = 4096;

pub trait TunnelCallbacks: Send + Sync + 'static {
    fn protect_socket(&self, fd: RawFd) -> bool;
    fn resolve_dns(&self, query: &[u8]) -> Option<Vec<u8>>;
}

pub struct TunnelState {
    shutdown_tx: watch::Sender<bool>,
    running: Arc<AtomicBool>,
    _worker: Option<JoinHandle<()>>,
}

static ACTIVE_TUNNEL: Mutex<Option<TunnelState>> = Mutex::new(None);
static QUIC_BLOCKED_COUNT: AtomicI64 = AtomicI64::new(0);

pub fn quic_blocked_count() -> i64 {
    QUIC_BLOCKED_COUNT.load(Ordering::Relaxed)
}

pub fn reset_quic_blocked_count() {
    QUIC_BLOCKED_COUNT.store(0, Ordering::Relaxed);
}

pub fn start_tunnel(
    tun_fd: RawFd,
    socks_port: u16,
    block_quic: bool,
    mtu: u16,
    callbacks: Arc<dyn TunnelCallbacks>,
) -> io::Result<()> {
    // Stop any previous session non-blockingly before replacing.
    stop_tunnel();

    let owned_tun_fd = TunDevice::dup_nonblocking_fd(tun_fd)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);
    let running = Arc::new(AtomicBool::new(true));
    let running_flag = running.clone();
    let proxy_addr: SocketAddr = SocketAddr::from(([127, 0, 0, 1], socks_port));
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

                run_loop(
                    tun_device,
                    proxy_addr,
                    block_quic,
                    safe_mtu,
                    callbacks,
                    shutdown_rx,
                )
                .await;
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

async fn run_loop(
    tun_device: TunDevice,
    proxy_addr: SocketAddr,
    block_quic: bool,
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
            changed = shutdown_rx.changed() => {
                if changed.is_ok() && *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = stack.accept() => match res {
                Ok(s) => s,
                Err(_) => break,
            }
        };

        match stream {
            IpStackStream::Tcp(mut tcp) => {
                let Ok(permit) = tcp_slots.clone().try_acquire_owned() else {
                    drop(tcp);
                    continue;
                };
                let mut rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let dst = tcp.peer_addr();
                    let connect_res = tokio::select! {
                        _ = rx.changed() => return,
                        r = connect_socks5(proxy_addr, dst) => r,
                    };
                    let Ok(mut remote) = connect_res else {
                        let _ = tcp.shutdown().await;
                        return;
                    };
                    tokio::select! {
                        _ = rx.changed() => {}
                        _ = tokio::io::copy_bidirectional(&mut tcp, &mut remote) => {}
                    }
                    let _ = remote.shutdown().await;
                    let _ = tcp.shutdown().await;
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
                } else if dst.port() == 443 && block_quic {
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

async fn handle_dns_udp(
    udp: &mut ipstack::IpStackUdpStream,
    callbacks: Arc<dyn TunnelCallbacks>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; UDP_BUF_SIZE];
    loop {
        let n = tokio::select! {
            _ = shutdown_rx.changed() => break,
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
        // Each DNS UDP flow typically completes in 1 query/response; loop handles pipelining cleanly.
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
    let _ = callbacks.protect_socket(std_sock.as_raw_fd());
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
            _ = shutdown_rx.changed() => break,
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
    }

    #[test]
    fn start_and_stop_from_non_tokio_thread() {
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) },
            0
        );
        let res = start_tunnel(fds[0], 10808, true, 1500, Arc::new(NoopCallbacks));
        stop_tunnel();
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        assert!(res.is_ok(), "start_tunnel failed: {res:?}");
    }
}
