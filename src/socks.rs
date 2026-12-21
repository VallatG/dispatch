use std::{
    collections::HashMap,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use eyre::{eyre, Result};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

use crate::{
    auth::ProxyAuth,
    connect::{self, TargetHost},
    dispatcher::{LoadBalancer, LocalEndpoint},
    net,
    stats::{ActivityTracker, ConnectionGuard, InterfaceStats, SourceStats},
};

const SOCKS_V4: u8 = 0x04;
const SOCKS_V5: u8 = 0x05;

const AUTH_NOAUTH: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REP_SUCCEEDED: u8 = 0x00;
const REP_SERVER_FAILURE: u8 = 0x01;
const REP_NETWORK_UNREACHABLE: u8 = 0x03;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONNECTION_REFUSED: u8 = 0x05;
const REP_TTL_EXPIRED: u8 = 0x06;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

const MAX_CSTRING_LEN: usize = 512;
const MAX_UDP_PACKET_LEN: usize = 65_507;
const MAX_DNS_CACHE_ENTRIES: usize = 256;
const UDP_DNS_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub enum SocksOutcome {
    Tcp {
        server_stream: TcpStream,
        local_endpoint: LocalEndpoint,
        remote_addr: SocketAddr,
        target_display: String,
    },
    UdpCompleted,
}

#[derive(Debug, PartialEq, Eq)]
pub enum UdpTarget {
    SocketAddr(SocketAddr),
    Domain(String, u16),
}

pub async fn handle_socks(
    client: &mut TcpStream,
    lb: &LoadBalancer,
    auth: Option<&ProxyAuth>,
    source: Option<&Arc<SourceStats>>,
    connect_timeout: Duration,
    idle_timeout: Duration,
) -> Result<SocksOutcome> {
    let mut ver = [0u8; 1];
    read_exact_timeout(client, &mut ver, connect_timeout, "SOCKS version").await?;

    match ver[0] {
        SOCKS_V5 => handle_v5(client, lb, auth, source, connect_timeout, idle_timeout).await,
        SOCKS_V4 => handle_v4(client, lb, auth, source, connect_timeout).await,
        other => Err(eyre!("Unsupported SOCKS version 0x{other:02X}")),
    }
}

async fn handle_v5(
    client: &mut TcpStream,
    lb: &LoadBalancer,
    auth: Option<&ProxyAuth>,
    source: Option<&Arc<SourceStats>>,
    connect_timeout: Duration,
    idle_timeout: Duration,
) -> Result<SocksOutcome> {
    let mut nmethods = [0u8; 1];
    read_exact_timeout(
        client,
        &mut nmethods,
        connect_timeout,
        "SOCKSv5 method count",
    )
    .await?;
    let mut methods = vec![0u8; nmethods[0] as usize];
    read_exact_timeout(client, &mut methods, connect_timeout, "SOCKSv5 methods").await?;

    if let Some(expected) = auth {
        if !methods.contains(&AUTH_USERPASS) {
            let _ = client.write_all(&[SOCKS_V5, AUTH_NO_ACCEPTABLE]).await;
            let _ = client.flush().await;
            return Err(eyre!(
                "Client did not offer SOCKSv5 username/password authentication (RFC 1929)"
            ));
        }
        client.write_all(&[SOCKS_V5, AUTH_USERPASS]).await?;
        client.flush().await?;
        handle_v5_userpass(client, expected, connect_timeout).await?;
    } else {
        if !methods.contains(&AUTH_NOAUTH) {
            let _ = client.write_all(&[SOCKS_V5, AUTH_NO_ACCEPTABLE]).await;
            let _ = client.flush().await;
            return Err(eyre!(
                "Only the NOAUTH SOCKSv5 authentication scheme is supported"
            ));
        }
        client.write_all(&[SOCKS_V5, AUTH_NOAUTH]).await?;
        client.flush().await?;
    }

    let mut header = [0u8; 4];
    read_exact_timeout(
        client,
        &mut header,
        connect_timeout,
        "SOCKSv5 request header",
    )
    .await?;
    if header[0] != SOCKS_V5 {
        return Err(eyre!("Invalid SOCKSv5 request version 0x{:02X}", header[0]));
    }
    let cmd = header[1];
    let atyp = header[3];

    let target = match read_v5_target(client, atyp, connect_timeout).await {
        Ok(target) => target,
        Err(err) => {
            let _ = write_v5_reply(
                client,
                REP_ADDRESS_TYPE_NOT_SUPPORTED,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            return Err(err);
        }
    };

    match cmd {
        CMD_CONNECT => handle_v5_connect(client, target, lb, source, connect_timeout).await,
        CMD_UDP_ASSOCIATE => {
            handle_v5_udp_associate(client, lb, source, connect_timeout, idle_timeout).await
        }
        other => {
            let _ = write_v5_reply(
                client,
                REP_COMMAND_NOT_SUPPORTED,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            Err(eyre!("Unsupported SOCKSv5 proxy command 0x{other:02X}"))
        }
    }
}

async fn handle_v5_userpass(
    client: &mut TcpStream,
    expected: &ProxyAuth,
    connect_timeout: Duration,
) -> Result<()> {
    let mut header = [0u8; 2];
    read_exact_timeout(client, &mut header, connect_timeout, "RFC 1929 version").await?;
    if header[0] != 0x01 {
        let _ = client.write_all(&[0x01, 0x01]).await;
        let _ = client.flush().await;
        return Err(eyre!(
            "Unsupported RFC 1929 auth version 0x{:02X}",
            header[0]
        ));
    }

    let ulen = header[1] as usize;
    let mut user_bytes = vec![0u8; ulen];
    read_exact_timeout(
        client,
        &mut user_bytes,
        connect_timeout,
        "RFC 1929 username",
    )
    .await?;

    let mut plen = [0u8; 1];
    read_exact_timeout(
        client,
        &mut plen,
        connect_timeout,
        "RFC 1929 password length",
    )
    .await?;
    let mut pass_bytes = vec![0u8; plen[0] as usize];
    read_exact_timeout(
        client,
        &mut pass_bytes,
        connect_timeout,
        "RFC 1929 password",
    )
    .await?;

    let username = String::from_utf8(user_bytes)?;
    let password = String::from_utf8(pass_bytes)?;

    if !expected.verify(&username, &password) {
        let _ = client.write_all(&[0x01, 0x01]).await;
        let _ = client.flush().await;
        return Err(eyre!(
            "SOCKSv5 authentication failed for user `{}`",
            username
        ));
    }

    client.write_all(&[0x01, 0x00]).await?;
    client.flush().await?;
    Ok(())
}

async fn read_v5_target(
    client: &mut TcpStream,
    atyp: u8,
    connect_timeout: Duration,
) -> Result<TargetHost> {
    match atyp {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            read_exact_timeout(client, &mut buf, connect_timeout, "SOCKSv5 IPv4 target").await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(TargetHost::SocketAddr(SocketAddr::new(
                IpAddr::V4(ip),
                port,
            )))
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            read_exact_timeout(client, &mut buf, connect_timeout, "SOCKSv5 IPv6 target").await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(TargetHost::SocketAddr(SocketAddr::new(
                IpAddr::V6(ip),
                port,
            )))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            read_exact_timeout(client, &mut len, connect_timeout, "SOCKSv5 domain length").await?;
            let mut domain_buf = vec![0u8; len[0] as usize + 2];
            read_exact_timeout(
                client,
                &mut domain_buf,
                connect_timeout,
                "SOCKSv5 domain target",
            )
            .await?;
            let split = len[0] as usize;
            let domain = String::from_utf8(domain_buf[..split].to_vec())?;
            let port = u16::from_be_bytes([domain_buf[split], domain_buf[split + 1]]);
            Ok(TargetHost::Domain(domain, port))
        }
        other => Err(eyre!("Unsupported SOCKSv5 address type 0x{other:02X}")),
    }
}

async fn handle_v5_connect(
    client: &mut TcpStream,
    target: TargetHost,
    lb: &LoadBalancer,
    source: Option<&Arc<SourceStats>>,
    connect_timeout: Duration,
) -> Result<SocksOutcome> {
    let resolved = match connect::resolve_targets(&target, lb, connect_timeout).await {
        Ok(addrs) => addrs,
        Err(err) => {
            let _ = write_v5_reply(
                client,
                REP_HOST_UNREACHABLE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            return Err(err);
        }
    };

    let host_key = connect::target_host_key(&target);
    let proc_name = source.map(|s| s.name());
    let (server_stream, local_endpoint, remote_addr) =
        match connect::connect_with_failover(&resolved, host_key, proc_name, lb, connect_timeout)
            .await
        {
            Ok(connected) => connected,
            Err(failure) => {
                let rep = map_error_kind_to_v5_reply(failure.kind);
                let _ = write_v5_reply(
                    client,
                    rep,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                )
                .await;
                return Err(failure.report);
            }
        };

    let bnd_addr = server_stream
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    write_v5_reply(client, REP_SUCCEEDED, bnd_addr).await?;

    Ok(SocksOutcome::Tcp {
        server_stream,
        local_endpoint,
        remote_addr,
        target_display: target.to_string(),
    })
}

struct OutboundUdp {
    socket: UdpSocket,
    endpoint: LocalEndpoint,
    stats: Option<Arc<InterfaceStats>>,
    _guard: Option<ConnectionGuard>,
}

fn bind_outbound_udp(
    lb: &LoadBalancer,
    probe_ip: IpAddr,
    process: Option<&str>,
) -> Option<OutboundUdp> {
    let candidates = lb.dispatch_candidates_for(probe_ip, None, process).ok()?;
    for endpoint in candidates {
        match net::bind_udp_socket(endpoint.ip, endpoint.if_index) {
            Ok(socket) => {
                let stats = lb.stats().get(endpoint.ip);
                let guard = stats.as_ref().map(|s| s.track_connection());
                return Some(OutboundUdp {
                    socket,
                    endpoint,
                    stats,
                    _guard: guard,
                });
            }
            Err(err) => {
                let immediate = matches!(err.kind(), ErrorKind::AddrNotAvailable);
                lb.report_failure(endpoint.ip, immediate);
                tracing::debug!(
                    "Failed to bind UDP socket on {} ({}): {}",
                    endpoint.label,
                    endpoint.ip,
                    err
                );
            }
        }
    }
    None
}

async fn handle_v5_udp_associate(
    client: &mut TcpStream,
    lb: &LoadBalancer,
    source: Option<&Arc<SourceStats>>,
    connect_timeout: Duration,
    idle_timeout: Duration,
) -> Result<SocksOutcome> {
    let local_ip = client.local_addr()?.ip();
    let expected_client_ip = client.peer_addr().ok().map(|addr| addr.ip());

    let client_udp = UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?;
    let relay_addr = client_udp.local_addr()?;

    let proc_name = source.map(|s| s.name());
    let out_v4 = if lb.ipv4_count() > 0 {
        bind_outbound_udp(lb, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), proc_name)
    } else {
        None
    };
    let out_v6 = if lb.ipv6_count() > 0 {
        bind_outbound_udp(
            lb,
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            proc_name,
        )
    } else {
        None
    };

    if out_v4.is_none() && out_v6.is_none() {
        let _ = write_v5_reply(
            client,
            REP_SERVER_FAILURE,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        )
        .await;
        return Err(eyre!(
            "Failed to bind any outbound UDP socket for SOCKSv5 UDP ASSOCIATE"
        ));
    }

    write_v5_reply(client, REP_SUCCEEDED, relay_addr).await?;
    tracing::info!(
        "SOCKSv5 UDP ASSOCIATE started on {} (v4={:?}, v6={:?})",
        relay_addr,
        out_v4.as_ref().map(|u| u.endpoint.ip),
        out_v6.as_ref().map(|u| u.endpoint.ip)
    );

    run_udp_relay(
        client,
        client_udp,
        out_v4.as_ref(),
        out_v6.as_ref(),
        expected_client_ip,
        lb,
        source,
        connect_timeout,
        idle_timeout,
    )
    .await;

    tracing::info!("SOCKSv5 UDP ASSOCIATE ended on {}", relay_addr);
    Ok(SocksOutcome::UdpCompleted)
}

async fn recv_udp(
    sock: Option<&UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn wait_for_idle(tracker: Option<&ActivityTracker>, idle_timeout: Duration) {
    let (Some(tracker), false) = (tracker, idle_timeout.is_zero()) else {
        std::future::pending::<()>().await;
        return;
    };
    let step = (idle_timeout / 4).clamp(Duration::from_millis(50), Duration::from_secs(5));
    loop {
        tokio::time::sleep(step).await;
        if tracker.idle_duration() >= idle_timeout {
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_relay(
    control_tcp: &mut TcpStream,
    client_udp: UdpSocket,
    out_v4: Option<&OutboundUdp>,
    out_v6: Option<&OutboundUdp>,
    expected_client_ip: Option<IpAddr>,
    lb: &LoadBalancer,
    source: Option<&Arc<SourceStats>>,
    connect_timeout: Duration,
    idle_timeout: Duration,
) {
    let mut ctrl_buf = [0u8; 64];
    let mut client_buf = vec![0u8; MAX_UDP_PACKET_LEN];
    let mut v4_buf = vec![0u8; MAX_UDP_PACKET_LEN];
    let mut v6_buf = vec![0u8; MAX_UDP_PACKET_LEN];
    let mut client_udp_addr: Option<SocketAddr> = None;
    let mut dns_cache: HashMap<(String, u16), (SocketAddr, std::time::Instant)> = HashMap::new();
    let activity = (!idle_timeout.is_zero()).then(ActivityTracker::new);
    let _source_guard = source.map(|s| s.track_connection());

    let sock_v4 = out_v4.map(|u| &u.socket);
    let sock_v6 = out_v6.map(|u| &u.socket);

    loop {
        tokio::select! {
            _ = wait_for_idle(activity.as_ref(), idle_timeout) => {
                tracing::debug!("SOCKSv5 UDP ASSOCIATE closed after idle timeout {:?}", idle_timeout);
                break;
            }
            res = control_tcp.read(&mut ctrl_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            res = client_udp.recv_from(&mut client_buf) => {
                let Ok((n, src)) = res else {
                    break;
                };
                if let Some(expected_ip) = expected_client_ip {
                    if src.ip() != expected_ip {
                        continue;
                    }
                }
                client_udp_addr = Some(src);

                let Ok((target, payload)) = parse_udp_packet(&client_buf[..n]) else {
                    continue;
                };

                let (dest, dest_label) = match target {
                    UdpTarget::SocketAddr(addr) => (addr, addr.to_string()),
                    UdpTarget::Domain(domain, port) => {
                        let label = format!("{domain}:{port}");
                        let key = (domain.clone(), port);
                        if let Some(&(cached, cached_at)) = dns_cache.get(&key) {
                            if cached_at.elapsed() < UDP_DNS_CACHE_TTL {
                                (cached, label)
                            } else {
                                dns_cache.remove(&key);
                                let host = TargetHost::Domain(domain, port);
                                match connect::resolve_targets(&host, lb, connect_timeout).await {
                                    Ok(addrs) if !addrs.is_empty() => {
                                        let chosen = addrs[0];
                                        if dns_cache.len() >= MAX_DNS_CACHE_ENTRIES {
                                            dns_cache.retain(|_, (_, ts)| {
                                                ts.elapsed() < UDP_DNS_CACHE_TTL
                                            });
                                            if dns_cache.len() >= MAX_DNS_CACHE_ENTRIES {
                                                dns_cache.clear();
                                            }
                                        }
                                        dns_cache.insert(key, (chosen, std::time::Instant::now()));
                                        (chosen, label)
                                    }
                                    _ => continue,
                                }
                            }
                        } else {
                            let host = TargetHost::Domain(domain, port);
                            match connect::resolve_targets(&host, lb, connect_timeout).await {
                                Ok(addrs) if !addrs.is_empty() => {
                                    let chosen = addrs[0];
                                    if dns_cache.len() >= MAX_DNS_CACHE_ENTRIES {
                                        dns_cache.retain(|_, (_, ts)| {
                                            ts.elapsed() < UDP_DNS_CACHE_TTL
                                        });
                                        if dns_cache.len() >= MAX_DNS_CACHE_ENTRIES {
                                            dns_cache.clear();
                                        }
                                    }
                                    dns_cache.insert(key, (chosen, std::time::Instant::now()));
                                    (chosen, label)
                                }
                                _ => continue,
                            }
                        }
                    }
                };

                let target_out = match dest.ip() {
                    IpAddr::V4(_) => out_v4,
                    IpAddr::V6(_) => out_v6,
                };
                if let Some(out) = target_out {
                    if let Ok(sent) = out.socket.send_to(payload, dest).await {
                        if let Some(stats) = &out.stats {
                            stats.add_tx(sent as u64);
                        }
                        if let Some(src_stats) = source {
                            src_stats.add_tx(sent as u64);
                            src_stats.set_last_host(&dest_label);
                        }
                        if let Some(tracker) = &activity {
                            tracker.touch();
                        }
                    }
                }
            }
            res = recv_udp(sock_v4, &mut v4_buf) => {
                if let Ok((n, src)) = res {
                    if let Some(dst_client) = client_udp_addr {
                        let packet = encode_udp_packet(src, &v4_buf[..n]);
                        if client_udp.send_to(&packet, dst_client).await.is_ok() {
                            if let Some(stats) = out_v4.and_then(|u| u.stats.as_ref()) {
                                stats.add_rx(n as u64);
                            }
                            if let Some(src_stats) = source {
                                src_stats.add_rx(n as u64);
                            }
                            if let Some(tracker) = &activity {
                                tracker.touch();
                            }
                        }
                    }
                }
            }
            res = recv_udp(sock_v6, &mut v6_buf) => {
                if let Ok((n, src)) = res {
                    if let Some(dst_client) = client_udp_addr {
                        let packet = encode_udp_packet(src, &v6_buf[..n]);
                        if client_udp.send_to(&packet, dst_client).await.is_ok() {
                            if let Some(stats) = out_v6.and_then(|u| u.stats.as_ref()) {
                                stats.add_rx(n as u64);
                            }
                            if let Some(src_stats) = source {
                                src_stats.add_rx(n as u64);
                            }
                            if let Some(tracker) = &activity {
                                tracker.touch();
                            }
                        }
                    }
                }
            }
        }
    }
}

pub fn parse_udp_packet(packet: &[u8]) -> Result<(UdpTarget, &[u8])> {
    if packet.len() < 4 {
        return Err(eyre!("SOCKSv5 UDP packet too short"));
    }
    if packet[2] != 0x00 {
        return Err(eyre!("Fragmented SOCKSv5 UDP packets are not supported"));
    }
    let atyp = packet[3];
    let rest = &packet[4..];

    match atyp {
        ATYP_IPV4 => {
            if rest.len() < 6 {
                return Err(eyre!("Truncated SOCKSv5 UDP IPv4 header"));
            }
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok((
                UdpTarget::SocketAddr(SocketAddr::new(IpAddr::V4(ip), port)),
                &rest[6..],
            ))
        }
        ATYP_IPV6 => {
            if rest.len() < 18 {
                return Err(eyre!("Truncated SOCKSv5 UDP IPv6 header"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok((
                UdpTarget::SocketAddr(SocketAddr::new(IpAddr::V6(ip), port)),
                &rest[18..],
            ))
        }
        ATYP_DOMAIN => {
            if rest.is_empty() {
                return Err(eyre!("Truncated SOCKSv5 UDP domain length"));
            }
            let len = rest[0] as usize;
            if rest.len() < 1 + len + 2 {
                return Err(eyre!("Truncated SOCKSv5 UDP domain header"));
            }
            let domain = std::str::from_utf8(&rest[1..1 + len])
                .map_err(|_| eyre!("Invalid UTF-8 domain in SOCKSv5 UDP header"))?
                .to_string();
            let port = u16::from_be_bytes([rest[1 + len], rest[1 + len + 1]]);
            Ok((UdpTarget::Domain(domain, port), &rest[1 + len + 2..]))
        }
        other => Err(eyre!("Unsupported SOCKSv5 UDP address type 0x{other:02X}")),
    }
}

pub fn encode_udp_packet(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV, RSV, FRAG=0
    match src {
        SocketAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

async fn write_v5_reply(client: &mut TcpStream, status: u8, bnd_addr: SocketAddr) -> Result<()> {
    let mut buf = Vec::with_capacity(22);
    buf.push(SOCKS_V5);
    buf.push(status);
    buf.push(0x00); // RSV
    match bnd_addr {
        SocketAddr::V4(v4) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    client.write_all(&buf).await?;
    client.flush().await?;
    Ok(())
}

async fn handle_v4(
    client: &mut TcpStream,
    lb: &LoadBalancer,
    auth: Option<&ProxyAuth>,
    source: Option<&Arc<SourceStats>>,
    connect_timeout: Duration,
) -> Result<SocksOutcome> {
    let mut header = [0u8; 7];
    read_exact_timeout(client, &mut header, connect_timeout, "SOCKSv4 request").await?;
    let cmd = header[0];
    let port = u16::from_be_bytes([header[1], header[2]]);
    let ip_bytes = [header[3], header[4], header[5], header[6]];

    // Read null-terminated USERID
    let _userid = read_cstring(client, MAX_CSTRING_LEN, connect_timeout, "SOCKSv4 userid").await?;

    if auth.is_some() {
        let _ = write_v4_reply(client, 0x5B).await;
        return Err(eyre!(
            "SOCKSv4 does not support password authentication; use SOCKSv5 or HTTP Basic auth"
        ));
    }

    if cmd != CMD_CONNECT {
        let _ = write_v4_reply(client, 0x5B).await;
        return Err(eyre!("Unsupported SOCKSv4 proxy command 0x{cmd:02X}"));
    }

    // SOCKSv4a: 0.0.0.x (x != 0) means a null-terminated domain follows.
    let target = if ip_bytes[0] == 0 && ip_bytes[1] == 0 && ip_bytes[2] == 0 && ip_bytes[3] != 0 {
        let domain =
            read_cstring(client, MAX_CSTRING_LEN, connect_timeout, "SOCKSv4a domain").await?;
        TargetHost::Domain(domain, port)
    } else {
        let ip = Ipv4Addr::from(ip_bytes);
        TargetHost::SocketAddr(SocketAddr::new(IpAddr::V4(ip), port))
    };

    let resolved = match connect::resolve_targets(&target, lb, connect_timeout).await {
        Ok(addrs) => addrs,
        Err(err) => {
            let _ = write_v4_reply(client, 0x5B).await;
            return Err(err);
        }
    };

    let host_key = connect::target_host_key(&target);
    let proc_name = source.map(|s| s.name());
    let (server_stream, local_endpoint, remote_addr) =
        match connect::connect_with_failover(&resolved, host_key, proc_name, lb, connect_timeout)
            .await
        {
            Ok(connected) => connected,
            Err(failure) => {
                let _ = write_v4_reply(client, 0x5B).await;
                return Err(failure.report);
            }
        };

    write_v4_reply(client, 0x5A).await?;
    Ok(SocksOutcome::Tcp {
        server_stream,
        local_endpoint,
        remote_addr,
        target_display: target.to_string(),
    })
}

async fn write_v4_reply(client: &mut TcpStream, status: u8) -> Result<()> {
    client
        .write_all(&[0x00, status, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        .await?;
    client.flush().await?;
    Ok(())
}

async fn read_exact_timeout(
    client: &mut TcpStream,
    buf: &mut [u8],
    timeout: Duration,
    label: &str,
) -> Result<()> {
    tokio::time::timeout(timeout, client.read_exact(buf))
        .await
        .map_err(|_| eyre!("Timed out after {:?} reading {}", timeout, label))?
        .map_err(|err| eyre!(err).wrap_err(format!("Failed reading {}", label)))?;
    Ok(())
}

async fn read_cstring(
    client: &mut TcpStream,
    max_len: usize,
    timeout: Duration,
    label: &str,
) -> Result<String> {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];

    tokio::time::timeout(timeout, async {
        loop {
            client.read_exact(&mut byte).await?;
            if byte[0] == 0 {
                break;
            }
            if out.len() >= max_len {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    format!("{label} exceeded maximum length"),
                ));
            }
            out.push(byte[0]);
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| eyre!("Timed out after {:?} reading {}", timeout, label))?
    .map_err(|err| eyre!(err).wrap_err(format!("Failed reading {}", label)))?;

    String::from_utf8(out).map_err(|_| eyre!("Invalid UTF-8 in {}", label))
}

fn map_error_kind_to_v5_reply(kind: ErrorKind) -> u8 {
    match kind {
        ErrorKind::ConnectionRefused => REP_CONNECTION_REFUSED,
        ErrorKind::TimedOut => REP_TTL_EXPIRED,
        ErrorKind::NetworkUnreachable => REP_NETWORK_UNREACHABLE,
        ErrorKind::HostUnreachable => REP_HOST_UNREACHABLE,
        _ => REP_SERVER_FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_packet_encode_and_parse_ipv4_ipv6() {
        let addr_v4: SocketAddr = "1.2.3.4:5353".parse().unwrap();
        let pkt_v4 = encode_udp_packet(addr_v4, b"ping");
        assert_eq!(
            parse_udp_packet(&pkt_v4).unwrap(),
            (UdpTarget::SocketAddr(addr_v4), b"ping".as_slice())
        );

        let addr_v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let pkt_v6 = encode_udp_packet(addr_v6, b"quic");
        assert_eq!(
            parse_udp_packet(&pkt_v6).unwrap(),
            (UdpTarget::SocketAddr(addr_v6), b"quic".as_slice())
        );
    }

    #[test]
    fn udp_packet_parse_domain_and_reject_fragmented() {
        let mut pkt = vec![0x00, 0x00, 0x00, ATYP_DOMAIN, 11];
        pkt.extend_from_slice(b"example.com");
        pkt.extend_from_slice(&53u16.to_be_bytes());
        pkt.extend_from_slice(b"dns");

        assert_eq!(
            parse_udp_packet(&pkt).unwrap(),
            (
                UdpTarget::Domain("example.com".into(), 53),
                b"dns".as_slice()
            )
        );

        pkt[2] = 0x01; // FRAG != 0
        assert!(parse_udp_packet(&pkt).is_err());
    }
}
