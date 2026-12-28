use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

use eyre::{eyre, Result};
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::{udp::ReadHalf as UdpReadHalf, StackBuilder, TcpStream as TunTcpStream};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    runtime::Handle,
    sync::{mpsc, watch, Semaphore},
    task::JoinHandle,
};

use crate::{
    connect,
    dispatcher::LoadBalancer,
    net, process,
    stats::{ActivityTracker, InterfaceStats, MeteredStream, SourceGuard, SourceStats},
};

use super::{should_capture_ip_packet, sni, windows::WintunDevice};

const RX_CHANNEL_CAPACITY: usize = 2048;
const STACK_CHANNEL_SIZE: usize = 2048;
const UDP_CHANNEL_SIZE: usize = 1024;
const TCP_SEND_WINDOW_BYTES: u32 = 256 * 1024;
const TCP_RECV_WINDOW_BYTES: u32 = 128 * 1024;
const COPY_BUF_SIZE: usize = 64 * 1024;
const SNI_PEEK_TIMEOUT: Duration = Duration::from_millis(80);
const SNI_PEEK_BUF_SIZE: usize = 2048;
const MAX_TUN_UDP_SESSIONS: usize = 1024;
const UDP_RECV_BUF_SIZE: usize = 16 * 1024;
const UDP_DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const UDP_DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_SWEEP_INTERVAL: Duration = Duration::from_secs(10);

pub struct TunRunningSession {
    shutdown_tx: watch::Sender<bool>,
    device: Option<WintunDevice>,
    rx_thread: Option<thread::JoinHandle<()>>,
    tasks: Vec<JoinHandle<()>>,
}

impl TunRunningSession {
    pub fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(ref device) = self.device {
            let _ = device.session.shutdown();
        }
        for task in self.tasks.drain(..) {
            task.abort();
        }
        if let Some(handle) = self.rx_thread.take() {
            let _ = handle.join();
        }
        drop(self.device.take());
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

fn is_normal_disconnect(err: &eyre::Report) -> bool {
    use std::io::ErrorKind;
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    ErrorKind::BrokenPipe
                        | ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::UnexpectedEof
                )
            })
    })
}

struct ActiveCountGuard(Arc<AtomicUsize>);

impl ActiveCountGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct UdpNatEntry {
    socket: Arc<UdpSocket>,
    if_stats: Option<Arc<InterfaceStats>>,
    src_stats: Arc<SourceStats>,
    last_active: Instant,
    is_dns_only: bool,
    _src_guard: Option<SourceGuard>,
    task: JoinHandle<()>,
}

impl Drop for UdpNatEntry {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[allow(clippy::too_many_arguments)]
pub fn start_tun_stack(
    handle: &Handle,
    device: WintunDevice,
    mtu: u16,
    lb: LoadBalancer,
    connect_timeout: Duration,
    idle_timeout: Duration,
    semaphore: Option<Arc<Semaphore>>,
    active_tcp: Arc<AtomicUsize>,
    active_udp: Arc<AtomicUsize>,
) -> Result<TunRunningSession> {
    let _guard = handle.enter();

    let (stack, runner, udp_socket, tcp_listener) = StackBuilder::default()
        .mtu(mtu as usize)
        .stack_buffer_size(STACK_CHANNEL_SIZE)
        .tcp_buffer_size(STACK_CHANNEL_SIZE)
        .udp_buffer_size(UDP_CHANNEL_SIZE)
        .tcp_recv_buffer_size(TCP_RECV_WINDOW_BYTES)
        .tcp_send_buffer_size(TCP_SEND_WINDOW_BYTES)
        .enable_tcp(true)
        .enable_udp(true)
        .build()
        .map_err(|err| eyre!("Failed to initialize userspace TCP/IP stack: {err}"))?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let mut tasks = Vec::new();
    if let Some(runner) = runner {
        tasks.push(handle.spawn(async move {
            if let Err(err) = runner.await {
                tracing::debug!("TUN TCP runner exited: {}", err);
            }
        }));
    }

    let (mut stack_sink, mut stack_stream) = stack.split();
    let (rx_tx, mut rx_rx) = mpsc::channel::<Vec<u8>>(RX_CHANNEL_CAPACITY);

    let session_rx = Arc::clone(&device.session);
    let rx_thread = thread::Builder::new()
        .name("dispatch-tun-rx".into())
        .spawn(move || {
            while let Ok(pkt) = session_rx.receive_blocking() {
                let bytes = pkt.bytes();
                if !should_capture_ip_packet(bytes) {
                    continue;
                }
                // Non-blocking try_send prevents RX thread from stalling during shutdown or bursts.
                let _ = rx_tx.try_send(bytes.to_vec());
            }
        })
        .map_err(|err| eyre!("Failed to spawn TUN RX thread: {err}"))?;

    tasks.push(handle.spawn(async move {
        while let Some(pkt) = rx_rx.recv().await {
            if stack_sink.send(pkt).await.is_err() {
                break;
            }
        }
    }));

    let session_tx = Arc::clone(&device.session);
    tasks.push(handle.spawn(async move {
        while let Some(pkt_res) = stack_stream.next().await {
            let Ok(pkt) = pkt_res else {
                continue;
            };
            if pkt.len() > u16::MAX as usize {
                continue;
            }
            if let Ok(mut send_pkt) = session_tx.allocate_send_packet(pkt.len() as u16) {
                send_pkt.bytes_mut().copy_from_slice(&pkt);
                session_tx.send_packet(send_pkt);
            }
        }
    }));

    if let Some(mut listener) = tcp_listener {
        let rt_handle = handle.clone();
        let lb_tcp = lb.clone();
        let shutdown_base = shutdown_rx.clone();
        tasks.push(handle.spawn(async move {
            let self_pid = std::process::id();
            while let Some((tun_stream, _local_addr, _remote_addr)) = listener.next().await {
                if *shutdown_base.borrow() {
                    break;
                }
                let permit = match &semaphore {
                    Some(sem) => match sem.clone().try_acquire_owned() {
                        Ok(p) => Some(p),
                        Err(_) => {
                            tracing::debug!("TUN TCP connection dropped: max_connections reached");
                            drop(tun_stream);
                            continue;
                        }
                    },
                    None => None,
                };
                let lb = lb_tcp.clone();
                let active_tcp = Arc::clone(&active_tcp);
                let mut conn_shutdown = shutdown_base.clone();
                rt_handle.spawn(async move {
                    let _permit = permit;
                    let _count = ActiveCountGuard::new(active_tcp);
                    if let Err(err) = handle_tun_tcp(
                        tun_stream,
                        lb,
                        connect_timeout,
                        idle_timeout,
                        self_pid,
                        &mut conn_shutdown,
                    )
                    .await
                    {
                        if is_normal_disconnect(&err) {
                            tracing::trace!("TUN TCP session closed: {}", err);
                        } else {
                            tracing::debug!("TUN TCP session ended: {}", err);
                        }
                    }
                });
            }
        }));
    }

    if let Some(tun_udp) = udp_socket {
        let (udp_read, mut udp_write) = tun_udp.split();
        let (udp_tx_chan, mut udp_rx_chan) =
            mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(UDP_CHANNEL_SIZE);

        tasks.push(handle.spawn(async move {
            while let Some(msg) = udp_rx_chan.recv().await {
                if udp_write.send(msg).await.is_err() {
                    break;
                }
            }
        }));

        let rt_handle = handle.clone();
        tasks.push(handle.spawn(run_udp_relay(
            rt_handle,
            udp_read,
            udp_tx_chan,
            lb,
            idle_timeout,
            active_udp,
        )));
    }

    Ok(TunRunningSession {
        shutdown_tx,
        device: Some(device),
        rx_thread: Some(rx_thread),
        tasks,
    })
}

async fn handle_tun_tcp(
    mut tun_stream: TunTcpStream,
    lb: LoadBalancer,
    connect_timeout: Duration,
    idle_timeout: Duration,
    self_pid: u32,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let local_addr = *tun_stream.local_addr();
    let remote_addr = *tun_stream.remote_addr();

    let (pid, source_name) = process::identify_tun_tcp_process(local_addr, remote_addr);
    if pid == Some(self_pid) {
        return Ok(());
    }

    let mut prefetched = Vec::new();
    let mut sni_domain = None;
    if remote_addr.port() == 443 {
        let mut buf = vec![0u8; SNI_PEEK_BUF_SIZE];
        if let Ok(Ok(n)) = tokio::time::timeout(SNI_PEEK_TIMEOUT, tun_stream.read(&mut buf)).await {
            if n == 0 {
                return Ok(());
            }
            buf.truncate(n);
            sni_domain = sni::extract_tls_sni(&buf);
            prefetched = buf;
        }
    }

    let targets = [remote_addr];
    let (remote_stream, endpoint, _) = tokio::select! {
        _ = wait_shutdown(shutdown_rx) => return Ok(()),
        res = connect::connect_with_failover(
            &targets,
            sni_domain.as_deref(),
            Some(&source_name),
            &lb,
            connect_timeout,
        ) => match res {
            Ok(res) => res,
            Err(failure) => return Err(failure.report),
        },
    };
    let _ = remote_stream.set_nodelay(true);

    let host_label = sni_domain
        .clone()
        .unwrap_or_else(|| remote_addr.ip().to_string());
    let source_stats = lb.stats().get_or_create_source(&source_name);
    source_stats.set_last_host(&host_label);
    let if_stats = lb.stats().get(endpoint.ip);
    let activity = ActivityTracker::new();
    let mut metered = MeteredStream::with_tracking(
        remote_stream,
        if_stats,
        Some(source_stats),
        Some(activity.clone()),
    );

    if !prefetched.is_empty() {
        metered.write_all(&prefetched).await?;
        activity.touch();
    }

    copy_bidirectional_tun(
        &mut tun_stream,
        &mut metered,
        activity,
        idle_timeout,
        shutdown_rx,
    )
    .await?;
    Ok(())
}

async fn copy_bidirectional_tun(
    client: &mut TunTcpStream,
    server: &mut MeteredStream,
    activity: ActivityTracker,
    idle_timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> std::io::Result<()> {
    if idle_timeout.is_zero() {
        tokio::select! {
            _ = wait_shutdown(shutdown_rx) => {}
            res = tokio::io::copy_bidirectional_with_sizes(client, server, COPY_BUF_SIZE, COPY_BUF_SIZE) => {
                res?;
            }
        }
        return Ok(());
    }

    let check_step = (idle_timeout / 4).clamp(Duration::from_millis(50), Duration::from_secs(5));
    let idle_fut = async {
        loop {
            tokio::time::sleep(check_step).await;
            if activity.idle_duration() >= idle_timeout {
                return;
            }
        }
    };

    tokio::select! {
        _ = wait_shutdown(shutdown_rx) => {}
        res = tokio::io::copy_bidirectional_with_sizes(client, server, COPY_BUF_SIZE, COPY_BUF_SIZE) => {
            res?;
        }
        _ = idle_fut => {
            tracing::debug!("Closing idle TUN TCP stream after {:?}", idle_timeout);
            let _ = client.shutdown().await;
        }
    }
    Ok(())
}

async fn run_udp_relay(
    handle: Handle,
    mut udp_read: UdpReadHalf,
    udp_tx: mpsc::Sender<(Vec<u8>, SocketAddr, SocketAddr)>,
    lb: LoadBalancer,
    idle_timeout: Duration,
    active_udp: Arc<AtomicUsize>,
) {
    let self_pid = std::process::id();
    let default_udp_idle = if idle_timeout.is_zero() {
        UDP_DEFAULT_IDLE_TIMEOUT
    } else {
        idle_timeout.min(UDP_DEFAULT_IDLE_TIMEOUT)
    };

    let mut sessions: HashMap<SocketAddr, UdpNatEntry> = HashMap::new();
    let mut sweep_ticker = tokio::time::interval(UDP_SWEEP_INTERVAL);
    sweep_ticker.tick().await;

    loop {
        tokio::select! {
            _ = sweep_ticker.tick() => {
                let now = Instant::now();
                sessions.retain(|_, entry| {
                    let limit = if entry.is_dns_only {
                        UDP_DNS_IDLE_TIMEOUT
                    } else {
                        default_udp_idle
                    };
                    now.duration_since(entry.last_active) < limit
                });
                active_udp.store(sessions.len(), Ordering::Relaxed);
            }
            maybe_msg = udp_read.next() => {
                let Some((payload, src_addr, dst_addr)) = maybe_msg else {
                    break;
                };
                if payload.is_empty() {
                    continue;
                }
                if !sessions.contains_key(&src_addr) {
                    if sessions.len() >= MAX_TUN_UDP_SESSIONS {
                        if let Some(oldest_key) = sessions
                            .iter()
                            .min_by_key(|(_, e)| e.last_active)
                            .map(|(k, _)| *k)
                        {
                            sessions.remove(&oldest_key);
                        }
                    }

                    let (pid, source_name) = process::identify_tun_udp_process(src_addr);
                    if pid == Some(self_pid) {
                        continue;
                    }

                    let Ok(candidates) = lb.dispatch_candidates_for(
                        dst_addr.ip(),
                        None,
                        Some(&source_name),
                    ) else {
                        continue;
                    };

                    let mut bound = None;
                    for ep in candidates {
                        if ep.if_index.is_none_or(|i| i == 0) {
                            continue;
                        }
                        if let Ok(sock) = net::bind_udp_socket(ep.ip, ep.if_index) {
                            bound = Some((Arc::new(sock), ep));
                            break;
                        }
                    }
                    let Some((sock, endpoint)) = bound else {
                        continue;
                    };

                    let if_stats = lb.stats().get(endpoint.ip);
                    let src_stats = lb.stats().get_or_create_source(&source_name);
                    src_stats.set_last_host(&dst_addr.ip().to_string());

                    let recv_sock = Arc::clone(&sock);
                    let recv_if_stats = if_stats.clone();
                    let recv_src_stats = Arc::clone(&src_stats);
                    let reply_tx = udp_tx.clone();

                    let task = handle.spawn(async move {
                        let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];
                        while let Ok((n, peer_addr)) = recv_sock.recv_from(&mut buf).await {
                            if n == 0 {
                                continue;
                            }
                            if let Some(ref s) = recv_if_stats {
                                s.add_rx(n as u64);
                            }
                            recv_src_stats.add_rx(n as u64);
                            if reply_tx
                                .send((buf[..n].to_vec(), peer_addr, src_addr))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    });

                    let is_dns_only = dst_addr.port() == 53;
                    let src_guard = (!is_dns_only).then(|| src_stats.track_connection());
                    sessions.insert(
                        src_addr,
                        UdpNatEntry {
                            socket: sock,
                            if_stats,
                            src_stats,
                            last_active: Instant::now(),
                            is_dns_only,
                            _src_guard: src_guard,
                            task,
                        },
                    );
                    active_udp.store(sessions.len(), Ordering::Relaxed);
                }

                if let Some(entry) = sessions.get_mut(&src_addr) {
                    entry.last_active = Instant::now();
                    if dst_addr.port() != 53 && entry.is_dns_only {
                        entry.is_dns_only = false;
                        if entry._src_guard.is_none() {
                            entry._src_guard = Some(entry.src_stats.track_connection());
                        }
                    }
                    let len = payload.len() as u64;
                    if entry.socket.send_to(&payload, dst_addr).await.is_ok() {
                        if let Some(ref s) = entry.if_stats {
                            s.add_tx(len);
                        }
                        entry.src_stats.add_tx(len);
                    }
                }
            }
        }
    }

    sessions.clear();
    active_udp.store(0, Ordering::Relaxed);
}
