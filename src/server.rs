use std::{
    collections::HashMap,
    io::{ErrorKind, IsTerminal, Write},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use color_eyre::owo_colors::OwoColorize;
use eyre::{eyre, Result, WrapErr};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};

use crate::{
    auth::ProxyAuth,
    config::FileConfig,
    connect,
    dispatcher::{DispatchStrategy, LoadBalancer, RawWeightedAddress, WeightedAddress},
    http::{self, HttpOutcome},
    process,
    routing::RoutingRules,
    socks::{self, SocksOutcome},
    stats::{
        format_stats_with_sources, ActivityTracker, InterfaceSnapshot, MeteredStream,
        SourceSnapshot, StatsRegistry,
    },
    system_proxy::{format_proxy_addr, SystemProxyController},
    tray,
    tun::{self, TunController, TunRuntimeConfig},
    web_ui,
};

const HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub addr: SocketAddr,
    pub strategy: DispatchStrategy,
    pub connect_timeout: Duration,
    pub stats_interval: Duration,
    pub refresh_interval: Duration,
    pub max_connections: usize,
    pub idle_timeout: Duration,
    pub health_check_target: Option<String>,
    pub routing: RoutingRules,
    pub system_proxy: bool,
    pub winhttp: bool,
    pub proxy_bypass: String,
    pub tun: bool,
    pub tun_address: String,
    pub tun_mtu: u16,
    pub wintun_dll: Option<PathBuf>,
    pub web_ui: Option<SocketAddr>,
    pub tray: bool,
    pub auth: Option<ProxyAuth>,
    pub debug_stdout: bool,
    pub config_path: PathBuf,
    pub initial_file_config: FileConfig,
    pub onboarding: bool,
    pub open_browser: bool,
}

fn is_normal_disconnect(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
            | ErrorKind::UnexpectedEof
    )
}

async fn copy_bidirectional_with_idle_timeout(
    client: &mut TcpStream,
    server: &mut MeteredStream,
    activity: Option<ActivityTracker>,
    idle_timeout: Duration,
) -> std::io::Result<()> {
    let (Some(tracker), false) = (activity, idle_timeout.is_zero()) else {
        tokio::io::copy_bidirectional(client, server).await?;
        return Ok(());
    };

    let check_step = (idle_timeout / 4).clamp(Duration::from_millis(50), Duration::from_secs(5));
    let idle_fut = async {
        loop {
            tokio::time::sleep(check_step).await;
            if tracker.idle_duration() >= idle_timeout {
                return;
            }
        }
    };

    let timed_out = tokio::select! {
        res = tokio::io::copy_bidirectional(client, server) => {
            res?;
            false
        }
        _ = idle_fut => {
            tracing::debug!("Closing idle TCP tunnel after {:?}", idle_timeout);
            true
        }
    };
    if timed_out {
        let _ = tokio::io::AsyncWriteExt::shutdown(client).await;
    }
    Ok(())
}

async fn handle_socket(
    mut socket: TcpStream,
    lb: LoadBalancer,
    auth: Option<ProxyAuth>,
    connect_timeout: Duration,
    idle_timeout: Duration,
) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        crate::net::disable_socket_inheritance(socket.as_raw_socket());
    }

    let mut first_byte = [0u8; 1];
    let peeked = match tokio::time::timeout(connect_timeout, socket.peek(&mut first_byte)).await {
        Ok(Ok(n)) => n,
        Ok(Err(err)) if is_normal_disconnect(&err) => return Ok(()),
        Ok(Err(err)) => return Err(err.into()),
        Err(_) => {
            return Err(eyre!(
                "Timed out after {:?} waiting for client protocol header",
                connect_timeout
            ));
        }
    };

    if peeked == 0 {
        return Ok(());
    }

    let client_addr = match socket.peer_addr() {
        Ok(addr) => addr,
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::InvalidInput | ErrorKind::NotConnected
            ) =>
        {
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };
    let proxy_addr = socket.local_addr().unwrap_or(client_addr);
    let source_name = process::identify_client_source_async(client_addr, proxy_addr).await;
    let source = lb.stats().get_or_create_source(&source_name);

    let (server_stream, local_endpoint, remote_addr, protocol, target_display) =
        if first_byte[0] == 0x04 || first_byte[0] == 0x05 {
            match socks::handle_socks(
                &mut socket,
                &lb,
                auth.as_ref(),
                Some(&source),
                connect_timeout,
                idle_timeout,
            )
            .await
            .wrap_err("An error occurred during the SOCKS proxy handshake procedure")?
            {
                SocksOutcome::Tcp {
                    server_stream,
                    local_endpoint,
                    remote_addr,
                    target_display,
                } => (
                    server_stream,
                    local_endpoint,
                    remote_addr,
                    "SOCKS",
                    target_display,
                ),
                SocksOutcome::UdpCompleted => return Ok(()),
            }
        } else {
            match http::handle_http(
                &mut socket,
                &lb,
                auth.as_ref(),
                Some(&source),
                connect_timeout,
                idle_timeout,
            )
            .await
            .wrap_err("An error occurred during the HTTP proxy handshake procedure")?
            {
                HttpOutcome::Tunnel {
                    server_stream,
                    local_endpoint,
                    remote_addr,
                    target_display,
                } => (
                    server_stream,
                    local_endpoint,
                    remote_addr,
                    "HTTP CONNECT",
                    target_display,
                ),
                HttpOutcome::Completed => return Ok(()),
            }
        };

    source.set_last_host(&target_display);

    tracing::info!(
        "{} [{}] {} -> {} ({}) via {} ({})",
        protocol,
        source_name,
        client_addr,
        target_display,
        remote_addr,
        local_endpoint.label,
        local_endpoint.ip
    );

    let stats = lb.stats().get(local_endpoint.ip);
    let activity = (!idle_timeout.is_zero()).then(ActivityTracker::new);
    let mut metered_server =
        MeteredStream::with_tracking(server_stream, stats, Some(source), activity.clone());

    if let Err(err) = copy_bidirectional_with_idle_timeout(
        &mut socket,
        &mut metered_server,
        activity,
        idle_timeout,
    )
    .await
    {
        if !is_normal_disconnect(&err) {
            return Err(err.into());
        }
    }

    tracing::info!(
        "{} connection terminated: {} -> {} via {} ({})",
        protocol,
        client_addr,
        remote_addr,
        local_endpoint.label,
        local_endpoint.ip
    );

    Ok(())
}

#[cfg(windows)]
fn enable_ansi_stdout() -> bool {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        STD_OUTPUT_HANDLE,
    };

    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle.is_null() {
            return false;
        }
        let mut mode: u32 = 0;
        if GetConsoleMode(handle, &mut mode) == 0 {
            return false;
        }
        if mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
            return true;
        }
        SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

#[cfg(not(windows))]
fn enable_ansi_stdout() -> bool {
    true
}

#[cfg(windows)]
fn is_console_visible() -> bool {
    use windows_sys::Win32::{
        System::Console::GetConsoleWindow, UI::WindowsAndMessaging::IsWindowVisible,
    };

    unsafe {
        let hwnd = GetConsoleWindow();
        if hwnd.is_null() {
            // Headless/redirected stdout without a console window: keep reporting.
            return true;
        }
        IsWindowVisible(hwnd) != 0
    }
}

#[cfg(not(windows))]
fn is_console_visible() -> bool {
    true
}

async fn run_stats_reporter(stats: StatsRegistry, interval: Duration, debug_stdout: bool) {
    let in_place = !debug_stdout && std::io::stdout().is_terminal() && enable_ansi_stdout();
    let mut ticker = tokio::time::interval(interval);
    // Skip the immediate initial tick.
    ticker.tick().await;
    let mut prev: HashMap<IpAddr, InterfaceSnapshot> =
        stats.snapshot().into_iter().map(|s| (s.ip, s)).collect();
    let mut prev_sources: HashMap<String, SourceSnapshot> = stats
        .source_snapshots()
        .into_iter()
        .map(|s| (s.name.clone(), s))
        .collect();
    let mut last_tick = Instant::now();
    let mut prev_line_count: usize = 0;
    let mut was_hidden = false;

    loop {
        ticker.tick().await;
        if !is_console_visible() {
            prev_line_count = 0;
            was_hidden = true;
            continue;
        }
        if was_hidden {
            prev = stats.snapshot().into_iter().map(|s| (s.ip, s)).collect();
            prev_sources = stats
                .source_snapshots()
                .into_iter()
                .map(|s| (s.name.clone(), s))
                .collect();
            last_tick = Instant::now();
            was_hidden = false;
            continue;
        }

        let now = Instant::now();
        let elapsed = now.duration_since(last_tick).as_secs_f64().max(0.001);
        last_tick = now;

        let curr = stats.snapshot();
        let curr_sources = stats.source_snapshots();
        let maybe_block =
            format_stats_with_sources(&curr, &prev, &curr_sources, &prev_sources, elapsed);
        prev = curr.into_iter().map(|s| (s.ip, s)).collect();
        prev_sources = curr_sources
            .into_iter()
            .map(|s| (s.name.clone(), s))
            .collect();

        if let Some(block) = maybe_block {
            let line_count = block.lines().count();
            if in_place && prev_line_count > 0 {
                print!("\x1b[{prev_line_count}A\x1b[J");
            }
            println!("{block}");
            let _ = std::io::stdout().flush();
            prev_line_count = line_count;
        }
    }
}

async fn refresh_interfaces_once(lb: &LoadBalancer) {
    let lb_clone = lb.clone();
    match tokio::task::spawn_blocking(move || lb_clone.refresh_interfaces()).await {
        Ok(Ok(changes)) => {
            for change in changes {
                tracing::info!("Interface refresh: {}", change);
            }
        }
        Ok(Err(err)) => {
            tracing::debug!("Interface refresh failed: {}", err);
        }
        Err(err) => {
            tracing::debug!("Interface refresh task panicked: {}", err);
        }
    }
}

async fn run_interface_refresher(lb: LoadBalancer, interval: Duration) {
    #[cfg(windows)]
    {
        match crate::net::NetworkChangeWatcher::start() {
            Ok((_watcher, notify)) => {
                tracing::info!("Event-driven Windows network interface monitoring active");
                loop {
                    notify.notified().await;
                    // Debounce rapid bursts of IP/interface events (e.g. USB tether plug-in).
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    refresh_interfaces_once(&lb).await;
                }
            }
            Err(err) => {
                tracing::debug!(
                    "Windows network change watcher unavailable ({}); falling back to adaptive polling",
                    err
                );
            }
        }
    }

    let idle_interval = interval.saturating_mul(4).max(Duration::from_secs(60));
    loop {
        let wait = if lb.has_missing_interfaces() {
            interval
        } else {
            idle_interval
        };
        tokio::time::sleep(wait).await;
        refresh_interfaces_once(&lb).await;
    }
}

async fn run_health_checker(
    lb: LoadBalancer,
    probe_target: Option<String>,
    probe_timeout: Duration,
) {
    let mut ticker = tokio::time::interval(HEALTH_CHECK_INTERVAL);
    ticker.tick().await;

    let probe_timeout = probe_timeout.min(Duration::from_secs(3));

    loop {
        ticker.tick().await;
        let quarantined = lb.quarantined_endpoints();
        if quarantined.is_empty() {
            continue;
        }

        let (resolved_v4, resolved_v6) = match probe_target.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                match trimmed.parse::<SocketAddr>() {
                    Ok(SocketAddr::V4(v4)) => {
                        let fallback_v6 = matches!(v4.ip().octets(), [1, 1, 1, 1] | [1, 0, 0, 1])
                            .then(|| "[2606:4700:4700::1111]:443".parse::<SocketAddr>().ok())
                            .flatten();
                        (Some(SocketAddr::V4(v4)), fallback_v6)
                    }
                    Ok(SocketAddr::V6(v6)) => (None, Some(SocketAddr::V6(v6))),
                    Err(_) => {
                        let mut v4 = None;
                        let mut v6 = None;
                        if let Ok(Ok(addrs)) =
                            tokio::time::timeout(probe_timeout, tokio::net::lookup_host(trimmed))
                                .await
                        {
                            for addr in addrs {
                                match addr {
                                    SocketAddr::V4(_) if v4.is_none() => v4 = Some(addr),
                                    SocketAddr::V6(_) if v6.is_none() => v6 = Some(addr),
                                    _ => {}
                                }
                                if v4.is_some() && v6.is_some() {
                                    break;
                                }
                            }
                        }
                        (v4, v6)
                    }
                }
            }
            _ => (None, None),
        };

        for ep in quarantined {
            let probe = if ep.ip.is_ipv4() {
                resolved_v4
            } else {
                resolved_v6
            };
            if connect::probe_endpoint(&ep, probe, probe_timeout).await {
                tracing::info!(
                    "Health check passed for {} ({}); returning to active pool",
                    ep.label,
                    ep.ip
                );
                lb.report_success(ep.ip);
            } else {
                lb.extend_quarantine(ep.ip);
                tracing::debug!(
                    "Health check still failing for {} ({}); keeping quarantined",
                    ep.label,
                    ep.ip
                );
            }
        }
    }
}

#[cfg(windows)]
async fn shutdown_signal() {
    use tokio::signal::windows;

    let mut ctrl_c = match windows::ctrl_c() {
        Ok(s) => s,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    let mut ctrl_break = windows::ctrl_break().ok();
    let mut ctrl_close = windows::ctrl_close().ok();
    let mut ctrl_shutdown = windows::ctrl_shutdown().ok();

    tokio::select! {
        _ = ctrl_c.recv() => {}
        _ = async {
            match ctrl_break.as_mut() {
                Some(s) => { s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => {}
        _ = async {
            match ctrl_close.as_mut() {
                Some(s) => { s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => {}
        _ = async {
            match ctrl_shutdown.as_mut() {
                Some(s) => { s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => {}
    }
}

#[cfg(not(windows))]
async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

async fn start_server(
    config: ServerConfig,
    raw_specs: Vec<RawWeightedAddress>,
    addresses: Vec<WeightedAddress>,
    ipv4_only: bool,
) -> Result<()> {
    let listener = TcpListener::bind(config.addr).await?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        crate::net::disable_socket_inheritance(listener.as_raw_socket());
    }

    let proxy_ctrl =
        SystemProxyController::new(config.addr, config.proxy_bypass.clone(), config.winhttp);
    if config.system_proxy {
        proxy_ctrl.set_enabled(true)?;
    }

    println!(
        "SOCKS4/5 (TCP+UDP) & HTTP/HTTPS proxy started on {}",
        config.addr.bold()
    );
    if proxy_ctrl.is_enabled() {
        println!(
            "System proxy enabled: {} (will be restored on exit)",
            format_proxy_addr(config.addr).bold()
        );
    }
    if let Some(web_addr) = config.web_ui {
        println!("Web UI listening on http://{}", web_addr.bold());
    }
    println!(
        "Auth: {} | Strategy: {} | Timeout: {:?} | Idle: {} | MaxConns: {}",
        if config.auth.is_some() {
            "enabled"
        } else {
            "none"
        }
        .bold(),
        config.strategy.bold(),
        config.connect_timeout,
        if config.idle_timeout.is_zero() {
            "off".to_string()
        } else {
            format!("{}s", config.idle_timeout.as_secs())
        },
        if config.max_connections == 0 {
            "unlimited".to_string()
        } else {
            config.max_connections.to_string()
        }
    );
    if !config.routing.is_empty() {
        println!(
            "Routing: sticky_all={} | sticky_domains={} | pin_rules={}",
            config.routing.sticky_all,
            config.routing.sticky_domains.len(),
            config.routing.pin_rules.len()
        );
    }
    if config.onboarding {
        println!(
            "{}",
            "First run detected: no network interfaces configured yet.".bold()
        );
        if let Some(web_addr) = config.web_ui {
            println!("Opening setup wizard at http://{} ...", web_addr.bold());
        }
        println!("Config path: {}", config.config_path.display());
    } else {
        println!(
            "Dispatching to {} {}",
            if addresses.len() > 1 {
                "addresses"
            } else {
                "address"
            },
            addresses
                .iter()
                .map(|addr| format!("{}", addr.bold()))
                .collect::<Vec<_>>()
                .join(", ")
        );
        if addresses.len() == 1 {
            if raw_specs.len() > 1 {
                println!(
                    "{}",
                    format!(
                        "Note: only 1 of {} configured interfaces is currently active — traffic is not being aggregated yet (will resume automatically when another interface comes online).",
                        raw_specs.len()
                    )
                    .yellow()
                );
            } else {
                println!(
                    "{}",
                    "Note: only 1 network interface is configured — traffic is not being aggregated across multiple connections."
                        .yellow()
                );
            }
        }
    }

    let lb = if config.onboarding {
        LoadBalancer::new_empty(config.strategy, ipv4_only, config.routing)
    } else {
        LoadBalancer::new_with_config(
            raw_specs,
            addresses,
            config.strategy,
            ipv4_only,
            config.routing,
        )
    };

    let semaphore =
        (config.max_connections > 0).then(|| Arc::new(Semaphore::new(config.max_connections)));

    let tun_ctrl = TunController::new(
        lb.clone(),
        proxy_ctrl.clone(),
        TunRuntimeConfig {
            address: config.tun_address.clone(),
            mtu: config.tun_mtu,
            wintun_dll: config.wintun_dll.clone(),
        },
        config.connect_timeout,
        config.idle_timeout,
        semaphore.clone(),
    );

    if config.tun && !config.onboarding {
        match tun_ctrl.set_enabled(true) {
            Ok(_) => {
                println!(
                    "TUN mode enabled on {} ({}) — capturing all TCP/UDP traffic",
                    tun::TUN_ADAPTER_NAME.bold(),
                    config.tun_address.bold()
                );
            }
            Err(err) => {
                eprintln!(
                    "{}",
                    format!("Warning: TUN mode not started: {err}").yellow()
                );
                tracing::warn!("TUN mode failed to start at launch: {}", err);
            }
        }
    }

    let stats_task = (!config.stats_interval.is_zero()).then(|| {
        tokio::spawn(run_stats_reporter(
            lb.stats().clone(),
            config.stats_interval,
            config.debug_stdout,
        ))
    });

    let refresh_task = (!config.refresh_interval.is_zero())
        .then(|| tokio::spawn(run_interface_refresher(lb.clone(), config.refresh_interval)));

    let health_task = tokio::spawn(run_health_checker(
        lb.clone(),
        config.health_check_target,
        config.connect_timeout,
    ));

    let (web_shutdown_tx, web_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let (web_task, sampler_task) = if let Some(web_addr) = config.web_ui {
        let state = web_ui::WebUiState::new(
            lb.clone(),
            proxy_ctrl.clone(),
            tun_ctrl.clone(),
            config.addr,
            config.config_path,
            config.initial_file_config,
            Some(web_shutdown_tx),
        );
        let sampler = tokio::spawn(web_ui::run_sampler(state.clone()));
        let server = tokio::spawn(async move {
            if let Err(err) = web_ui::serve(web_addr, state).await {
                tracing::error!("Web UI server stopped with error: {:?}", err);
                eprintln!("Web UI error: {}", err);
            }
        });
        if config.open_browser {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                #[cfg(windows)]
                {
                    let url = format!("http://{web_addr}");
                    let _ = std::process::Command::new("explorer").arg(&url).spawn();
                }
            });
        }
        (Some(server), sampler)
    } else {
        drop(web_shutdown_tx);
        let lb_adaptive = lb.clone();
        let sampler = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            loop {
                ticker.tick().await;
                lb_adaptive.update_adaptive_weights();
            }
        });
        (None, sampler)
    };

    let (tray_shutdown_tx, tray_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let mut tray_handle = if config.tray {
        let handle = tray::spawn_tray(
            config.addr,
            config.web_ui,
            proxy_ctrl.clone(),
            tun_ctrl.clone(),
            tray_shutdown_tx,
        )?;
        println!("System tray icon active.");
        Some(handle)
    } else {
        drop(tray_shutdown_tx);
        None
    };

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let tray_shutdown = async move {
        if config.tray {
            let _ = tray_shutdown_rx.await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(tray_shutdown);

    let web_shutdown = async move {
        if web_shutdown_rx.await.is_ok() {
            return;
        }
        std::future::pending::<()>().await;
    };
    tokio::pin!(web_shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                println!("\nShutting down...");
                break;
            }
            _ = &mut tray_shutdown => {
                println!("\nShutting down (from tray)...");
                break;
            }
            _ = &mut web_shutdown => {
                println!("\nShutting down (from web UI)...");
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((socket, _)) => {
                        let permit = match &semaphore {
                            Some(sem) => match sem.clone().try_acquire_owned() {
                                Ok(permit) => Some(permit),
                                Err(_) => {
                                    tracing::warn!(
                                        "Connection limit ({}) reached; dropping incoming connection",
                                        config.max_connections
                                    );
                                    drop(socket);
                                    continue;
                                }
                            },
                            None => None,
                        };
                        let _ = socket.set_nodelay(true);
                        let lb = lb.clone();
                        let auth = config.auth.clone();
                        let connect_timeout = config.connect_timeout;
                        let idle_timeout = config.idle_timeout;
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(err) = handle_socket(
                                socket,
                                lb,
                                auth,
                                connect_timeout,
                                idle_timeout,
                            )
                            .await
                            {
                                tracing::warn!("{:?}", err);
                            }
                        });
                    }
                    Err(err) => {
                        tracing::warn!("Failed to accept incoming connection: {}", err);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    if let Some(task) = stats_task {
        task.abort();
    }
    if let Some(task) = refresh_task {
        task.abort();
    }
    if let Some(task) = web_task {
        task.abort();
    }
    sampler_task.abort();
    health_task.abort();

    if let Some(mut handle) = tray_handle.take() {
        handle.close();
    }

    if tun_ctrl.status().active {
        tun_ctrl.shutdown();
        println!("TUN mode disabled and virtual adapter removed.");
    }

    if proxy_ctrl.is_enabled() {
        proxy_ctrl.restore_if_enabled();
        println!("System proxy restored to previous state.");
    }

    Ok(())
}

pub fn server(
    config: ServerConfig,
    raw_specs: Vec<RawWeightedAddress>,
    addresses: Vec<WeightedAddress>,
    ipv4_only: bool,
) -> Result<()> {
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(start_server(config, raw_specs, addresses, ipv4_only))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatcher::LocalEndpoint;
    use std::{net::Ipv4Addr, num::NonZeroUsize};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UdpSocket,
    };

    fn loopback_lb() -> LoadBalancer {
        LoadBalancer::from_endpoints(
            vec![(
                LocalEndpoint {
                    ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    if_index: None,
                    label: "loopback".to_string(),
                },
                NonZeroUsize::new(1).unwrap(),
            )],
            DispatchStrategy::SmoothWrr,
        )
    }

    async fn spawn_proxy(lb: LoadBalancer, auth: Option<ProxyAuth>) -> SocketAddr {
        spawn_proxy_with_limits(lb, auth, Duration::from_secs(30), 0).await
    }

    async fn spawn_proxy_with_limits(
        lb: LoadBalancer,
        auth: Option<ProxyAuth>,
        idle_timeout: Duration,
        max_connections: usize,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let semaphore = (max_connections > 0).then(|| Arc::new(Semaphore::new(max_connections)));
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let permit = match &semaphore {
                    Some(sem) => match sem.clone().try_acquire_owned() {
                        Ok(p) => Some(p),
                        Err(_) => {
                            drop(socket);
                            continue;
                        }
                    },
                    None => None,
                };
                let lb = lb.clone();
                let auth = auth.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ =
                        handle_socket(socket, lb, auth, Duration::from_secs(5), idle_timeout).await;
                });
            }
        });
        addr
    }

    async fn spawn_echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if socket.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn http_connect_tunnel_echo_and_stats() {
        let lb = loopback_lb();
        let proxy_addr = spawn_proxy(lb.clone(), None).await;
        let echo_addr = spawn_echo_server().await;

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp = [0u8; 39];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"HTTP/1.1 200 Connection Established\r\n\r\n");

        let payload = b"hello tunnel";
        client.write_all(payload).await.unwrap();
        let mut echoed = [0u8; 12];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, payload);

        drop(client);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let snap = lb.stats().snapshot();
        assert_eq!(snap.len(), 1);
        assert!(snap[0].total >= 1);
        assert!(snap[0].bytes_tx >= payload.len() as u64);
        assert!(snap[0].bytes_rx >= payload.len() as u64);
    }

    #[tokio::test]
    async fn http_plain_get_forwards_to_upstream() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();

        let upstream_task = tokio::spawn(async move {
            let (mut socket, _) = upstream.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = socket.read(&mut buf).await.unwrap();
            let received = String::from_utf8_lossy(&buf[..n]).to_string();
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                )
                .await
                .unwrap();
            received
        });

        let proxy_addr = spawn_proxy(loopback_lb(), None).await;
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://{upstream_addr}/hello HTTP/1.1\r\nHost: {upstream_addr}\r\nProxy-Connection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.ends_with("hello"), "unexpected response: {resp:?}");

        let received = upstream_task.await.unwrap();
        assert!(
            received.starts_with("GET /hello HTTP/1.1\r\n"),
            "unexpected upstream request: {received:?}"
        );
        assert!(!received.to_ascii_lowercase().contains("proxy-connection:"));
    }

    #[tokio::test]
    async fn http_plain_forwards_100_continue_before_200_ok() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();

        let upstream_task = tokio::spawn(async move {
            let (mut socket, _) = upstream.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 256];
            let header_end = loop {
                let n = socket.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                req_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            while req_buf.len() < header_end + 4 {
                let n = socket.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                req_buf.extend_from_slice(&tmp[..n]);
            }
            socket
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .unwrap();
            socket.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            let _ = socket.shutdown().await;
        });

        let proxy_addr = spawn_proxy(loopback_lb(), None).await;
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "POST http://{upstream_addr}/upload HTTP/1.1\r\nHost: {upstream_addr}\r\nExpect: 100-continue\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata"
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(
            resp.contains("100 Continue"),
            "missing 100 Continue: {resp:?}"
        );
        assert!(resp.contains("200 OK"), "missing 200 OK: {resp:?}");
        assert!(resp.ends_with("ok"), "missing body: {resp:?}");
        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn http_plain_keep_alive_multiple_requests() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();

        let upstream_task = tokio::spawn(async move {
            for body in ["first", "second"] {
                let (mut socket, _) = upstream.accept().await.unwrap();
                let mut buf = vec![0u8; 1024];
                let _ = socket.read(&mut buf).await.unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                socket.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let proxy_addr = spawn_proxy(loopback_lb(), None).await;
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();

        for expected_body in ["first", "second"] {
            let req = format!(
                "GET http://{upstream_addr}/{expected_body} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: keep-alive\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();

            let mut buf = Vec::new();
            let mut chunk = [0u8; 256];
            loop {
                let n = client.read(&mut chunk).await.unwrap();
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    if buf.len() >= pos + 4 + expected_body.len() {
                        break;
                    }
                }
            }
            let text = String::from_utf8(buf).unwrap();
            assert!(text.contains("Connection: keep-alive\r\n"));
            assert!(text.ends_with(expected_body));
        }

        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn http_auth_requires_407_and_accepts_basic() {
        let auth = ProxyAuth::new("alice".into(), "secret".into());
        let proxy_addr = spawn_proxy(loopback_lb(), Some(auth)).await;
        let echo_addr = spawn_echo_server().await;

        // Without credentials -> 407
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"));

        // With valid Basic credentials (alice:secret -> YWxpY2U6c2VjcmV0) -> 200
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut ok_resp = [0u8; 39];
        client.read_exact(&mut ok_resp).await.unwrap();
        assert_eq!(&ok_resp, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    }

    #[tokio::test]
    async fn socks5_connect_echo() {
        let proxy_addr = spawn_proxy(loopback_lb(), None).await;
        let echo_addr = spawn_echo_server().await;

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_resp = [0u8; 2];
        client.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [0x05, 0x00]);

        let port_bytes = echo_addr.port().to_be_bytes();
        client
            .write_all(&[
                0x05,
                0x01,
                0x00,
                0x01,
                127,
                0,
                0,
                1,
                port_bytes[0],
                port_bytes[1],
            ])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x00);
        assert_eq!(reply[3], 0x01);

        let payload = b"hello socks5";
        client.write_all(payload).await.unwrap();
        let mut echoed = [0u8; 12];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, payload);
    }

    #[tokio::test]
    async fn socks5_auth_accepts_valid_and_rejects_invalid() {
        let auth = ProxyAuth::new("alice".into(), "secret".into());
        let proxy_addr = spawn_proxy(loopback_lb(), Some(auth)).await;
        let echo_addr = spawn_echo_server().await;

        // Wrong password -> [0x01, 0x01]
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        client.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x02]);
        client.write_all(b"\x01\x05alice\x05wrong").await.unwrap();
        let mut auth_rep = [0u8; 2];
        client.read_exact(&mut auth_rep).await.unwrap();
        assert_eq!(auth_rep, [0x01, 0x01]);

        // Valid password -> [0x01, 0x00] and CONNECT succeeds
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        client.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x02]);
        client.write_all(b"\x01\x05alice\x06secret").await.unwrap();
        client.read_exact(&mut auth_rep).await.unwrap();
        assert_eq!(auth_rep, [0x01, 0x00]);

        let port_bytes = echo_addr.port().to_be_bytes();
        client
            .write_all(&[
                0x05,
                0x01,
                0x00,
                0x01,
                127,
                0,
                0,
                1,
                port_bytes[0],
                port_bytes[1],
            ])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x00);
    }

    #[tokio::test]
    async fn socks5_udp_associate_echo() {
        let lb = loopback_lb();
        let proxy_addr = spawn_proxy(lb.clone(), None).await;

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = udp_echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            if let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], src).await;
            }
        });

        let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
        tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        tcp.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00]);

        // UDP ASSOCIATE with 0.0.0.0:0
        tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        tcp.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x00);
        assert_eq!(reply[3], 0x01);

        let relay_ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
        let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
        let relay_addr = SocketAddr::new(IpAddr::V4(relay_ip), relay_port);

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = b"hello udp";
        let packet = socks::encode_udp_packet(echo_addr, payload);
        client_udp.send_to(&packet, relay_addr).await.unwrap();

        let mut recv_buf = [0u8; 1024];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(3), client_udp.recv_from(&mut recv_buf))
                .await
                .unwrap()
                .unwrap();

        let (src, data) = socks::parse_udp_packet(&recv_buf[..n]).unwrap();
        assert_eq!(src, socks::UdpTarget::SocketAddr(echo_addr));
        assert_eq!(data, payload);

        drop(tcp);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let snap = lb.stats().snapshot();
        assert!(snap[0].bytes_tx >= payload.len() as u64);
        assert!(snap[0].bytes_rx >= payload.len() as u64);
    }

    #[tokio::test]
    async fn idle_timeout_closes_stalled_tunnel() {
        let proxy_addr =
            spawn_proxy_with_limits(loopback_lb(), None, Duration::from_millis(150), 0).await;
        let echo_addr = spawn_echo_server().await;

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 39];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"HTTP/1.1 200 Connection Established\r\n\r\n");

        // Send nothing and wait for proxy idle timeout to close the tunnel.
        let mut buf = [0u8; 16];
        match tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("proxy should close idle tunnel within timeout")
        {
            Ok(0) => {}
            Err(err) if err.kind() == ErrorKind::ConnectionReset => {}
            other => panic!("expected idle tunnel to close with EOF or reset, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn max_connections_rejects_excess_connections() {
        let proxy_addr =
            spawn_proxy_with_limits(loopback_lb(), None, Duration::from_secs(30), 1).await;
        let echo_addr = spawn_echo_server().await;

        // First connection occupies the single permit.
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
        c1.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 39];
        c1.read_exact(&mut resp).await.unwrap();

        // Second connection should be immediately dropped (EOF or reset).
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        let _ = c2.write_all(req.as_bytes()).await;
        let mut buf = [0u8; 64];
        match tokio::time::timeout(Duration::from_secs(1), c2.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            other => panic!("expected second connection to be rejected, got {other:?}"),
        }

        // Closing the first connection frees the permit for a third.
        let _ = c1.shutdown().await;
        drop(c1);

        let mut connected_c3 = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let Ok(mut c3) = TcpStream::connect(proxy_addr).await else {
                continue;
            };
            if c3.write_all(req.as_bytes()).await.is_ok()
                && c3.read_exact(&mut resp).await.is_ok()
                && &resp == b"HTTP/1.1 200 Connection Established\r\n\r\n"
            {
                connected_c3 = true;
                break;
            }
        }
        assert!(
            connected_c3,
            "closing first connection should free permit for a third connection"
        );
    }
}
