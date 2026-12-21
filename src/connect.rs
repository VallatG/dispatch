use std::{
    fmt::{Display, Formatter},
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use color_eyre::Help;
use eyre::{eyre, Report, Result};
use tokio::net::{lookup_host, TcpStream};

use crate::{
    dispatcher::{LoadBalancer, LocalEndpoint},
    net::bind_socket,
};

const MAX_RESOLVED_TARGETS: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetHost {
    SocketAddr(SocketAddr),
    Domain(String, u16),
}

impl Display for TargetHost {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            TargetHost::SocketAddr(addr) => write!(f, "{addr}"),
            TargetHost::Domain(host, port) => {
                if host.contains(':') {
                    write!(f, "[{host}]:{port}")
                } else {
                    write!(f, "{host}:{port}")
                }
            }
        }
    }
}

#[derive(Debug)]
pub struct ConnectFailure {
    pub kind: ErrorKind,
    pub report: Report,
}

pub fn filter_and_order_addrs(
    addrs: Vec<SocketAddr>,
    ipv4_count: usize,
    ipv6_count: usize,
) -> Vec<SocketAddr> {
    let mut filtered = Vec::with_capacity(addrs.len());

    for addr in addrs {
        let supported = match addr.ip() {
            IpAddr::V4(_) => ipv4_count > 0,
            IpAddr::V6(_) => ipv6_count > 0,
        };
        if supported && !filtered.contains(&addr) {
            filtered.push(addr);
        }
    }

    if ipv4_count > ipv6_count {
        filtered.sort_by_key(|addr| addr.is_ipv6());
    } else if ipv6_count > ipv4_count {
        filtered.sort_by_key(|addr| addr.is_ipv4());
    }

    filtered.truncate(MAX_RESOLVED_TARGETS);
    filtered
}

fn check_socket_addr_family(
    addr: SocketAddr,
    target: &TargetHost,
    lb: &LoadBalancer,
) -> Result<Vec<SocketAddr>> {
    let compatible = match addr.ip() {
        IpAddr::V4(_) => lb.ipv4_count() > 0,
        IpAddr::V6(_) => lb.ipv6_count() > 0,
    };
    if !compatible {
        return Err(incompatible_family_error(target, lb));
    }
    Ok(vec![addr])
}

pub async fn resolve_targets(
    target: &TargetHost,
    lb: &LoadBalancer,
    timeout: Duration,
) -> Result<Vec<SocketAddr>> {
    match target {
        TargetHost::SocketAddr(addr) => check_socket_addr_family(*addr, target, lb),
        TargetHost::Domain(host, port) => {
            let trimmed = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(host.as_str());

            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return check_socket_addr_family(SocketAddr::new(ip, *port), target, lb);
            }

            let raw_addrs: Vec<SocketAddr> =
                tokio::time::timeout(timeout, lookup_host((trimmed, *port)))
                    .await
                    .map_err(|_| {
                        eyre!("Timed out after {:?} resolving host `{}`", timeout, target)
                    })?
                    .map_err(|err| {
                        eyre!(err).wrap_err(format!("Failed to resolve the host `{}`", target))
                    })?
                    .collect();

            if raw_addrs.is_empty() {
                return Err(eyre!("Failed to resolve the host `{}`", target));
            }

            let filtered = filter_and_order_addrs(raw_addrs, lb.ipv4_count(), lb.ipv6_count());
            if filtered.is_empty() {
                return Err(incompatible_family_error(target, lb));
            }

            Ok(filtered)
        }
    }
}

pub fn target_host_key(target: &TargetHost) -> Option<&str> {
    match target {
        TargetHost::Domain(domain, _) => Some(domain.as_str()),
        TargetHost::SocketAddr(_) => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeResult {
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

pub async fn probe_tcp_latency(
    local_ip: IpAddr,
    if_index: Option<u32>,
    target: SocketAddr,
    timeout: Duration,
) -> ProbeResult {
    if local_ip.is_ipv4() != target.ip().is_ipv4() {
        return ProbeResult {
            reachable: false,
            latency_ms: None,
            error: Some("address family mismatch".into()),
        };
    }

    let socket = match bind_socket(local_ip, if_index) {
        Ok(socket) => socket,
        Err(err) => {
            return ProbeResult {
                reachable: false,
                latency_ms: None,
                error: Some(err.to_string()),
            };
        }
    };

    let started = std::time::Instant::now();
    match tokio::time::timeout(timeout, socket.connect(target)).await {
        Ok(Ok(_stream)) => ProbeResult {
            reachable: true,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            error: None,
        },
        Ok(Err(err)) => ProbeResult {
            reachable: false,
            latency_ms: None,
            error: Some(err.to_string()),
        },
        Err(_) => ProbeResult {
            reachable: false,
            latency_ms: None,
            error: Some("timed out".into()),
        },
    }
}

pub async fn probe_endpoint(
    endpoint: &LocalEndpoint,
    probe_target: Option<SocketAddr>,
    timeout: Duration,
) -> bool {
    let socket = match bind_socket(endpoint.ip, endpoint.if_index) {
        Ok(socket) => socket,
        Err(_) => return false,
    };

    match probe_target {
        Some(target) if target.ip().is_ipv4() == endpoint.ip.is_ipv4() => {
            matches!(
                tokio::time::timeout(timeout, socket.connect(target)).await,
                Ok(Ok(_))
            )
        }
        _ => true,
    }
}

pub async fn connect_with_failover(
    targets: &[SocketAddr],
    host: Option<&str>,
    process: Option<&str>,
    lb: &LoadBalancer,
    connect_timeout: Duration,
) -> std::result::Result<(TcpStream, LocalEndpoint, SocketAddr), ConnectFailure> {
    let mut last_kind = ErrorKind::Other;
    let mut last_report: Option<Report> = None;

    for &target in targets {
        let candidates = match lb.dispatch_candidates_for(target.ip(), host, process) {
            Ok(candidates) => candidates,
            Err(report) => {
                last_kind = ErrorKind::AddrNotAvailable;
                last_report = Some(report);
                continue;
            }
        };

        for endpoint in candidates {
            let socket = match bind_socket(endpoint.ip, endpoint.if_index) {
                Ok(socket) => socket,
                Err(err) => {
                    let kind = err.kind();
                    let immediate = matches!(kind, ErrorKind::AddrNotAvailable);
                    lb.report_failure(endpoint.ip, immediate);
                    if immediate {
                        lb.refresh_if_stale();
                    }
                    tracing::debug!(
                        "Failed to bind local interface {} ({}) for {}: {}",
                        endpoint.label,
                        endpoint.ip,
                        target,
                        err
                    );
                    last_kind = kind;
                    last_report = Some(
                        eyre!(err)
                            .wrap_err(format!("Failed to bind local address `{}`", endpoint.ip)),
                    );
                    continue;
                }
            };

            let connect_started = std::time::Instant::now();
            match tokio::time::timeout(connect_timeout, socket.connect(target)).await {
                Ok(Ok(stream)) => {
                    lb.report_success(endpoint.ip);
                    lb.report_connect_latency(endpoint.ip, connect_started.elapsed());
                    return Ok((stream, endpoint, target));
                }
                Ok(Err(err)) => {
                    let kind = err.kind();
                    last_kind = kind;
                    last_report = Some(eyre!(err).wrap_err(format!(
                        "Failed to connect to `{}` via `{}`",
                        target, endpoint.label
                    )));

                    if kind == ErrorKind::ConnectionRefused {
                        // Remote host actively refused the port; do not penalize the local interface.
                        tracing::debug!(
                            "Connection refused by {} via {} ({})",
                            target,
                            endpoint.label,
                            endpoint.ip
                        );
                        break;
                    }

                    let immediate = matches!(
                        kind,
                        ErrorKind::AddrNotAvailable | ErrorKind::NetworkUnreachable
                    );
                    lb.report_failure(endpoint.ip, immediate);
                    tracing::debug!(
                        "Connect to {} via {} ({}) failed ({}); trying next interface",
                        target,
                        endpoint.label,
                        endpoint.ip,
                        kind
                    );
                }
                Err(_) => {
                    lb.report_failure(endpoint.ip, false);
                    last_kind = ErrorKind::TimedOut;
                    last_report = Some(eyre!(
                        "Timed out after {:?} connecting to `{}` via `{}`",
                        connect_timeout,
                        target,
                        endpoint.label
                    ));
                    tracing::debug!(
                        "Connect to {} via {} ({}) timed out after {:?}; trying next interface",
                        target,
                        endpoint.label,
                        endpoint.ip,
                        connect_timeout
                    );
                }
            }
        }
    }

    Err(ConnectFailure {
        kind: last_kind,
        report: last_report.unwrap_or_else(|| eyre!("No target address available to connect")),
    })
}

fn incompatible_family_error(target: &TargetHost, lb: &LoadBalancer) -> Report {
    eyre!(
        "Address type mismatch: `{}` resolved only to IP families not configured locally \
        (configured IPv4 endpoints: {}, IPv6 endpoints: {})",
        target,
        lb.ipv4_count(),
        lb.ipv6_count()
    )
    .suggestion(
        "Pass local addresses or interface names that match the IP family required by your target hosts.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn filters_out_ipv6_when_only_ipv4_configured() {
        let addrs = vec![
            sa("[2606:4700:4700::1111]:443"),
            sa("1.1.1.1:443"),
            sa("1.0.0.1:443"),
        ];
        let result = filter_and_order_addrs(addrs, 2, 0);
        assert_eq!(result, vec![sa("1.1.1.1:443"), sa("1.0.0.1:443")]);
    }

    #[test]
    fn prefers_majority_family_and_deduplicates() {
        let addrs = vec![
            sa("[2606:4700:4700::1111]:443"),
            sa("1.1.1.1:443"),
            sa("1.1.1.1:443"),
            sa("1.0.0.1:443"),
        ];
        let result = filter_and_order_addrs(addrs, 2, 1);
        assert_eq!(
            result,
            vec![
                sa("1.1.1.1:443"),
                sa("1.0.0.1:443"),
                sa("[2606:4700:4700::1111]:443"),
            ]
        );
    }

    #[test]
    fn returns_empty_when_no_matching_family() {
        let addrs = vec![sa("[2606:4700:4700::1111]:443")];
        assert!(filter_and_order_addrs(addrs, 2, 0).is_empty());
    }

    #[tokio::test]
    async fn probe_tcp_latency_reports_reachable_and_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let local_v4: IpAddr = "127.0.0.1".parse().unwrap();
        let ok = probe_tcp_latency(local_v4, None, open_addr, Duration::from_secs(2)).await;
        assert!(ok.reachable, "expected reachable result, got {ok:?}");
        assert!(ok.latency_ms.is_some());
        assert!(ok.error.is_none());
        let _ = accept_task.await;

        let mismatch =
            probe_tcp_latency(local_v4, None, sa("[::1]:443"), Duration::from_secs(2)).await;
        assert!(!mismatch.reachable);
        assert!(mismatch.latency_ms.is_none());
        assert!(mismatch.error.is_some());

        // Port was just closed after accept_task completed
        let closed = probe_tcp_latency(local_v4, None, open_addr, Duration::from_secs(1)).await;
        assert!(!closed.reachable);
        assert!(closed.latency_ms.is_none());
        assert!(closed.error.is_some());
    }
}
