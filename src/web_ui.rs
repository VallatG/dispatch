use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    num::NonZeroUsize,
    path::PathBuf,
    str::FromStr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use eyre::Result;
use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

use crate::{
    config::{self, FileConfig},
    connect::{self, ProbeResult},
    dispatcher::{DispatchStrategy, LoadBalancer, RawWeightedAddress, WeightedAddress},
    net,
    routing::{DomainPattern, PinRule, ProcessRule, RoutingRules},
    shortcut,
    system_proxy::{self, SystemProxyController},
    tun::{self, TunController, TunRuntimeConfig, TunStatus},
};

const DASHBOARD_HTML: &str = include_str!("web_ui.html");
const FAVICON_ICO: &[u8] = include_bytes!("../assets/dispatch.ico");
const MAX_HISTORY_SAMPLES: usize = 60;
const MAX_HTTP_REQ_BYTES: usize = 64 * 1024;
const MAX_ZIP_UPLOAD_BYTES: usize = 2 * 1024 * 1024;
const MAX_TOTAL_WEIGHT: usize = 100;
const VIEWER_ACTIVE_WINDOW_SECS: u64 = 65;
const NEVER_POLLED: u64 = u64::MAX;
const IPV4_PROBE_TARGET: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443));
const IPV6_PROBE_TARGET: SocketAddr = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    443,
    0,
    0,
));
const IPV6_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PROBE_INTERFACES: usize = 16;
const IPV6_SLOW_MIN_DIFF_MS: u64 = 40;

#[derive(Clone, Debug)]
struct RateSample {
    total_dl: f64,
    total_ul: f64,
    if_dl: HashMap<IpAddr, f64>,
    if_ul: HashMap<IpAddr, f64>,
}

#[derive(Debug)]
pub struct HistoryTracker {
    samples: VecDeque<RateSample>,
    last_if_bytes: HashMap<IpAddr, (u64, u64)>,
    last_src_bytes: HashMap<String, (u64, u64)>,
    last_if_rates: HashMap<IpAddr, (f64, f64)>,
    last_src_rates: HashMap<String, (f64, f64)>,
    last_tick: Instant,
}

impl HistoryTracker {
    pub fn new() -> Self {
        Self {
            samples: VecDeque::with_capacity(MAX_HISTORY_SAMPLES),
            last_if_bytes: HashMap::new(),
            last_src_bytes: HashMap::new(),
            last_if_rates: HashMap::new(),
            last_src_rates: HashMap::new(),
            last_tick: Instant::now(),
        }
    }

    pub fn record(&mut self, lb: &LoadBalancer) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_tick).as_secs_f64().max(0.05);
        self.last_tick = now;

        // If recording resumes after an idle/unviewed gap, reset baselines instead of showing a spike.
        if elapsed > 5.0 {
            self.samples.clear();
            self.last_if_rates.clear();
            self.last_src_rates.clear();
            let endpoints = lb.endpoint_snapshots();
            self.last_if_bytes.clear();
            for ep in &endpoints {
                self.last_if_bytes.insert(ep.ip, (ep.bytes_rx, ep.bytes_tx));
                self.last_if_rates.insert(ep.ip, (0.0, 0.0));
            }
            let sources = lb.stats().source_snapshots();
            self.last_src_bytes.clear();
            for src in &sources {
                self.last_src_bytes
                    .insert(src.name.clone(), (src.bytes_rx, src.bytes_tx));
                self.last_src_rates.insert(src.name.clone(), (0.0, 0.0));
            }
            return;
        }

        let endpoints = lb.endpoint_snapshots();
        let mut total_dl = 0.0;
        let mut total_ul = 0.0;
        let mut if_dl = HashMap::with_capacity(endpoints.len());
        let mut if_ul = HashMap::with_capacity(endpoints.len());

        for ep in &endpoints {
            let (prev_rx, prev_tx) = self
                .last_if_bytes
                .get(&ep.ip)
                .copied()
                .unwrap_or((ep.bytes_rx, ep.bytes_tx));
            let dl_bps = ep.bytes_rx.saturating_sub(prev_rx) as f64 / elapsed;
            let ul_bps = ep.bytes_tx.saturating_sub(prev_tx) as f64 / elapsed;
            self.last_if_bytes.insert(ep.ip, (ep.bytes_rx, ep.bytes_tx));
            self.last_if_rates.insert(ep.ip, (dl_bps, ul_bps));
            total_dl += dl_bps;
            total_ul += ul_bps;
            if_dl.insert(ep.ip, dl_bps);
            if_ul.insert(ep.ip, ul_bps);
        }

        let sources = lb.stats().source_snapshots();
        if self.last_src_bytes.len() > 512 {
            let active_names: std::collections::HashSet<&str> =
                sources.iter().map(|s| s.name.as_str()).collect();
            self.last_src_bytes
                .retain(|k, _| active_names.contains(k.as_str()));
            self.last_src_rates
                .retain(|k, _| active_names.contains(k.as_str()));
        }
        for src in &sources {
            let (prev_rx, prev_tx) = self
                .last_src_bytes
                .get(&src.name)
                .copied()
                .unwrap_or((src.bytes_rx, src.bytes_tx));
            let dl_bps = src.bytes_rx.saturating_sub(prev_rx) as f64 / elapsed;
            let ul_bps = src.bytes_tx.saturating_sub(prev_tx) as f64 / elapsed;
            self.last_src_bytes
                .insert(src.name.clone(), (src.bytes_rx, src.bytes_tx));
            self.last_src_rates
                .insert(src.name.clone(), (dl_bps, ul_bps));
        }

        if self.samples.len() >= MAX_HISTORY_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(RateSample {
            total_dl,
            total_ul,
            if_dl,
            if_ul,
        });
    }

    pub fn reset(&mut self) {
        self.samples.clear();
        self.last_if_bytes.clear();
        self.last_src_bytes.clear();
        self.last_if_rates.clear();
        self.last_src_rates.clear();
        self.last_tick = Instant::now();
    }
}

#[derive(Clone)]
pub struct WebUiState {
    pub lb: LoadBalancer,
    pub proxy_ctrl: SystemProxyController,
    pub tun_ctrl: TunController,
    pub listen_addr: SocketAddr,
    pub started_at: Instant,
    pub config_path: PathBuf,
    pub active_config: Arc<Mutex<FileConfig>>,
    pub history: Arc<Mutex<HistoryTracker>>,
    pub shutdown_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    last_status_poll_secs: Arc<AtomicU64>,
}

impl WebUiState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        lb: LoadBalancer,
        proxy_ctrl: SystemProxyController,
        tun_ctrl: TunController,
        listen_addr: SocketAddr,
        config_path: PathBuf,
        initial_config: FileConfig,
        shutdown_tx: Option<oneshot::Sender<()>>,
    ) -> Self {
        Self {
            lb,
            proxy_ctrl,
            tun_ctrl,
            listen_addr,
            started_at: Instant::now(),
            config_path,
            active_config: Arc::new(Mutex::new(initial_config)),
            history: Arc::new(Mutex::new(HistoryTracker::new())),
            shutdown_tx: Arc::new(Mutex::new(shutdown_tx)),
            last_status_poll_secs: Arc::new(AtomicU64::new(NEVER_POLLED)),
        }
    }

    pub fn mark_status_polled(&self) {
        let now = self.started_at.elapsed().as_secs();
        self.last_status_poll_secs.store(now, Ordering::Relaxed);
    }

    pub fn has_recent_viewer(&self) -> bool {
        let last = self.last_status_poll_secs.load(Ordering::Relaxed);
        if last == NEVER_POLLED {
            return false;
        }
        let now = self.started_at.elapsed().as_secs();
        now.saturating_sub(last) <= VIEWER_ACTIVE_WINDOW_SECS
    }

    pub fn trigger_shutdown(&self) {
        if let Some(tx) = self
            .shutdown_tx
            .lock()
            .expect("shutdown_tx poisoned")
            .take()
        {
            let _ = tx.send(());
        }
    }
}

pub async fn run_sampler(state: WebUiState) {
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    loop {
        ticker.tick().await;
        state.lb.update_adaptive_weights();
        if state.has_recent_viewer() {
            state
                .history
                .lock()
                .expect("history poisoned")
                .record(&state.lb);
        }
    }
}

pub async fn serve(addr: SocketAddr, state: WebUiState) -> Result<()> {
    if !addr.ip().is_loopback() {
        return Err(eyre::eyre!(
            "Web UI must bind to a loopback address, got `{addr}`"
        ));
    }
    let listener = TcpListener::bind(addr).await?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        net::disable_socket_inheritance(listener.as_raw_socket());
    }
    loop {
        match listener.accept().await {
            Ok((socket, _)) => {
                let state = state.clone();
                tokio::spawn(async move {
                    let _ = handle_request(socket, state).await;
                });
            }
            Err(err) => {
                tracing::warn!("Web UI accept error: {}", err);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_request(mut socket: TcpStream, state: WebUiState) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        net::disable_socket_inheritance(socket.as_raw_socket());
    }
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end;

    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut chunk)).await??;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > MAX_HTTP_REQ_BYTES {
            write_response(
                &mut socket,
                "413 Payload Too Large",
                "text/plain",
                b"too large",
            )
            .await?;
            return Ok(());
        }
    }

    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_text.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_length = 0usize;
    let mut origin: Option<String> = None;
    let mut host_header: Option<String> = None;
    for line in lines.take_while(|l| !l.is_empty()) {
        if let Some((name, val)) = line.split_once(':') {
            let trimmed_name = name.trim();
            if trimmed_name.eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse().unwrap_or(0);
            } else if trimmed_name.eq_ignore_ascii_case("origin") {
                origin = Some(val.trim().to_string());
            } else if trimmed_name.eq_ignore_ascii_case("host") {
                host_header = Some(val.trim().to_string());
            }
        }
    }

    // Mitigate DNS rebinding against loopback Web UI.
    if socket
        .local_addr()
        .ok()
        .is_some_and(|a| a.ip().is_loopback())
    {
        if let Some(ref host_val) = host_header {
            if !is_localhost_host(host_val) {
                write_response(
                    &mut socket,
                    "403 Forbidden",
                    "application/json",
                    br#"{"error":"forbidden host"}"#,
                )
                .await?;
                return Ok(());
            }
        }
    }

    let max_body_bytes = if method == "POST" && path == "/api/tun/import-zip" {
        MAX_ZIP_UPLOAD_BYTES
    } else {
        MAX_HTTP_REQ_BYTES
    };
    if content_length > max_body_bytes {
        write_response(
            &mut socket,
            "413 Payload Too Large",
            "text/plain",
            b"too large",
        )
        .await?;
        return Ok(());
    }

    while buf.len() < header_end + content_length {
        let n = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut chunk)).await??;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body_end = buf.len().min(header_end + content_length);
    let raw_body = &buf[header_end..body_end];
    let body = if method == "POST" && path == "/api/tun/import-zip" {
        String::new()
    } else {
        String::from_utf8_lossy(raw_body).to_string()
    };

    if method == "GET" && (path == "/" || path == "/index.html") {
        write_response(
            &mut socket,
            "200 OK",
            "text/html; charset=utf-8",
            DASHBOARD_HTML.as_bytes(),
        )
        .await?;
        return Ok(());
    }

    if method == "GET" && path == "/favicon.ico" {
        write_response(&mut socket, "200 OK", "image/x-icon", FAVICON_ICO).await?;
        return Ok(());
    }

    if method == "GET" && path == "/api/status" {
        let json = build_status_json(&state);
        write_response(
            &mut socket,
            "200 OK",
            "application/json; charset=utf-8",
            json.as_bytes(),
        )
        .await?;
        return Ok(());
    }

    if method == "GET" && path == "/api/interfaces" {
        let json = build_interfaces_json();
        write_response(
            &mut socket,
            "200 OK",
            "application/json; charset=utf-8",
            json.as_bytes(),
        )
        .await?;
        return Ok(());
    }

    if method == "GET" && path == "/api/config" {
        let json = build_config_json(&state);
        write_response(
            &mut socket,
            "200 OK",
            "application/json; charset=utf-8",
            json.as_bytes(),
        )
        .await?;
        return Ok(());
    }

    if method == "POST" {
        if let Some(ref orig) = origin {
            if !is_localhost_origin(orig) {
                write_response(
                    &mut socket,
                    "403 Forbidden",
                    "application/json",
                    br#"{"error":"forbidden origin"}"#,
                )
                .await?;
                return Ok(());
            }
        }

        if path == "/api/tun/import-zip" {
            let zip_vec = raw_body.to_vec();
            let tun_ctrl = state.tun_ctrl.clone();
            let res =
                tokio::task::spawn_blocking(move || tun_ctrl.import_wintun_zip_bytes(&zip_vec))
                    .await;
            let (status, payload) = match res {
                Ok(Ok(dll_path)) => (
                    "200 OK",
                    format!(
                        r#"{{"ok":true,"dll_path":"{}","tun":{}}}"#,
                        escape_json(&dll_path.to_string_lossy()),
                        tun_status_json(&state.tun_ctrl.status())
                    ),
                ),
                Ok(Err(err)) => (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
                ),
            };
            write_response(
                &mut socket,
                status,
                "application/json; charset=utf-8",
                payload.as_bytes(),
            )
            .await?;
            return Ok(());
        }

        if path == "/api/relaunch-admin" {
            let enable_tun = json_get_bool(&body, "enable_tun").unwrap_or(true);
            if enable_tun {
                let mut cfg = state.active_config.lock().expect("config poisoned");
                cfg.tun = Some(true);
                cfg.system_proxy = Some(false);
                let has_addresses = cfg.addresses.as_ref().is_some_and(|a| !a.is_empty());
                if state.config_path.exists() || has_addresses {
                    let _ = config::save_config(&state.config_path, &cfg);
                }
            }
            match tun::relaunch_elevated(enable_tun) {
                Ok(()) => {
                    write_response(
                        &mut socket,
                        "200 OK",
                        "application/json; charset=utf-8",
                        br#"{"ok":true,"relaunching":true}"#,
                    )
                    .await?;
                    let _ = socket.shutdown().await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    state.trigger_shutdown();
                }
                Err(err) => {
                    let payload = format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string()));
                    write_response(
                        &mut socket,
                        "400 Bad Request",
                        "application/json; charset=utf-8",
                        payload.as_bytes(),
                    )
                    .await?;
                }
            }
            return Ok(());
        }

        if path == "/api/shutdown" {
            write_response(
                &mut socket,
                "200 OK",
                "application/json; charset=utf-8",
                br#"{"ok":true,"stopping":true}"#,
            )
            .await?;
            let _ = socket.shutdown().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            state.trigger_shutdown();
            return Ok(());
        }

        if path == "/api/shortcut" {
            let Some(installed) = json_get_bool(&body, "installed") else {
                write_response(
                    &mut socket,
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    br#"{"error":"missing installed bool"}"#,
                )
                .await?;
                return Ok(());
            };
            let res = tokio::task::spawn_blocking(move || shortcut::set_installed(installed)).await;
            let (status, payload) = match res {
                Ok(Ok(st)) => (
                    "200 OK",
                    format!(r#"{{"ok":true,"shortcut":{}}}"#, shortcut_json(&st)),
                ),
                Ok(Err(err)) => (
                    "500 Internal Server Error",
                    format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
                ),
            };
            write_response(
                &mut socket,
                status,
                "application/json; charset=utf-8",
                payload.as_bytes(),
            )
            .await?;
            return Ok(());
        }

        if path == "/api/config" {
            let state_clone = state.clone();
            let res =
                tokio::task::spawn_blocking(move || handle_save_config(&body, &state_clone)).await;
            let (status, payload) = match res {
                Ok(pair) => pair,
                Err(err) => (
                    "500 Internal Server Error",
                    format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
                ),
            };
            write_response(
                &mut socket,
                status,
                "application/json; charset=utf-8",
                payload.as_bytes(),
            )
            .await?;
            return Ok(());
        }

        if path == "/api/probe-ipv6" {
            let (status, payload) = handle_probe_ipv6(&body).await;
            write_response(
                &mut socket,
                status,
                "application/json; charset=utf-8",
                payload.as_bytes(),
            )
            .await?;
            return Ok(());
        }

        if path == "/api/process-routing" {
            let state_clone = state.clone();
            let res =
                tokio::task::spawn_blocking(move || handle_process_routing(&body, &state_clone))
                    .await;
            let (status, payload) = match res {
                Ok(pair) => pair,
                Err(err) => (
                    "500 Internal Server Error",
                    format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
                ),
            };
            write_response(
                &mut socket,
                status,
                "application/json; charset=utf-8",
                payload.as_bytes(),
            )
            .await?;
            return Ok(());
        }

        let (status, payload) = handle_post_api(path, &body, &state);
        write_response(
            &mut socket,
            status,
            "application/json; charset=utf-8",
            payload.as_bytes(),
        )
        .await?;
        return Ok(());
    }

    write_response(
        &mut socket,
        "404 Not Found",
        "application/json",
        br#"{"error":"not found"}"#,
    )
    .await?;
    Ok(())
}

fn handle_post_api(path: &str, body: &str, state: &WebUiState) -> (&'static str, String) {
    match path {
        "/api/strategy" => {
            let Some(val) = json_get_string(body, "strategy") else {
                return ("400 Bad Request", r#"{"error":"missing strategy"}"#.into());
            };
            let strategy = match parse_strategy_str(&val) {
                Some(s) => s,
                None => {
                    return ("400 Bad Request", r#"{"error":"invalid strategy"}"#.into());
                }
            };
            state.lb.set_strategy(strategy);
            {
                let mut cfg = state.active_config.lock().expect("config poisoned");
                cfg.strategy = Some(strategy);
                if state.config_path.exists() {
                    let _ = config::save_config(&state.config_path, &cfg);
                }
            }
            (
                "200 OK",
                format!(r#"{{"ok":true,"strategy":"{}"}}"#, strategy),
            )
        }
        "/api/interface/pause" => {
            let Some(ip_str) = json_get_string(body, "ip") else {
                return ("400 Bad Request", r#"{"error":"missing ip"}"#.into());
            };
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                return ("400 Bad Request", r#"{"error":"invalid ip"}"#.into());
            };
            let Some(paused) = json_get_bool(body, "paused") else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing paused bool"}"#.into(),
                );
            };
            if state.lb.set_paused(ip, paused) {
                ("200 OK", format!(r#"{{"ok":true,"paused":{paused}}}"#))
            } else {
                ("404 Not Found", r#"{"error":"interface not found"}"#.into())
            }
        }
        "/api/interface/weight" => {
            let Some(ip_str) = json_get_string(body, "ip") else {
                return ("400 Bad Request", r#"{"error":"missing ip"}"#.into());
            };
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                return ("400 Bad Request", r#"{"error":"invalid ip"}"#.into());
            };
            let Some(w) = json_get_u64(body, "weight").and_then(|v| NonZeroUsize::new(v as usize))
            else {
                return ("400 Bad Request", r#"{"error":"invalid weight"}"#.into());
            };
            if w.get() > MAX_TOTAL_WEIGHT {
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"Weight cannot exceed {MAX_TOTAL_WEIGHT}"}}"#),
                );
            }

            let peer_ip_opt = json_get_string(body, "peer_ip");
            let peer_weight_opt = json_get_u64(body, "peer_weight");
            if peer_ip_opt.is_some() || peer_weight_opt.is_some() {
                let (Some(peer_ip_str), Some(peer_w_raw)) = (peer_ip_opt, peer_weight_opt) else {
                    return (
                        "400 Bad Request",
                        r#"{"error":"provide both peer_ip and peer_weight"}"#.into(),
                    );
                };
                let Ok(peer_ip) = peer_ip_str.parse::<IpAddr>() else {
                    return ("400 Bad Request", r#"{"error":"invalid peer_ip"}"#.into());
                };
                let Some(peer_w) = NonZeroUsize::new(peer_w_raw as usize) else {
                    return (
                        "400 Bad Request",
                        r#"{"error":"invalid peer_weight"}"#.into(),
                    );
                };
                if ip == peer_ip || ip.is_ipv4() != peer_ip.is_ipv4() {
                    return (
                        "400 Bad Request",
                        r#"{"error":"peer_ip must be a different interface in the same IP family"}"#
                            .into(),
                    );
                }
                let snapshots = state.lb.endpoint_snapshots();
                let new_total: usize = snapshots
                    .iter()
                    .filter(|e| e.ip.is_ipv4() == ip.is_ipv4())
                    .map(|e| {
                        if e.ip == ip {
                            w.get()
                        } else if e.ip == peer_ip {
                            peer_w.get()
                        } else {
                            e.weight
                        }
                    })
                    .sum();
                if new_total > MAX_TOTAL_WEIGHT {
                    return (
                        "400 Bad Request",
                        format!(
                            r#"{{"error":"Total weight across interfaces cannot exceed {MAX_TOTAL_WEIGHT}"}}"#
                        ),
                    );
                }
                if state.lb.set_weight_pair(ip, w, peer_ip, peer_w) {
                    return (
                        "200 OK",
                        format!(
                            r#"{{"ok":true,"weight":{},"peer_weight":{}}}"#,
                            w.get(),
                            peer_w.get()
                        ),
                    );
                } else {
                    return ("404 Not Found", r#"{"error":"interface not found"}"#.into());
                }
            }

            let snapshots = state.lb.endpoint_snapshots();
            if !snapshots.iter().any(|e| e.ip == ip) {
                return ("404 Not Found", r#"{"error":"interface not found"}"#.into());
            }
            let new_total: usize = snapshots
                .iter()
                .filter(|e| e.ip.is_ipv4() == ip.is_ipv4())
                .map(|e| if e.ip == ip { w.get() } else { e.weight })
                .sum();
            if new_total > MAX_TOTAL_WEIGHT {
                return (
                    "400 Bad Request",
                    format!(
                        r#"{{"error":"Total weight across interfaces cannot exceed {MAX_TOTAL_WEIGHT}"}}"#
                    ),
                );
            }

            if state.lb.set_weight(ip, w) {
                ("200 OK", format!(r#"{{"ok":true,"weight":{}}}"#, w.get()))
            } else {
                ("404 Not Found", r#"{"error":"interface not found"}"#.into())
            }
        }
        "/api/system-proxy" => {
            let Some(enabled) = json_get_bool(body, "enabled") else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing enabled bool"}"#.into(),
                );
            };
            if enabled && state.tun_ctrl.status().active {
                return (
                    "409 Conflict",
                    r#"{"error":"Disable TUN mode before enabling Windows system proxy"}"#.into(),
                );
            }
            match state.proxy_ctrl.set_enabled(enabled) {
                Ok(now_enabled) => (
                    "200 OK",
                    format!(r#"{{"ok":true,"enabled":{now_enabled}}}"#),
                ),
                Err(err) => (
                    "500 Internal Server Error",
                    format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
                ),
            }
        }
        "/api/tun" => {
            let Some(enabled) = json_get_bool(body, "enabled") else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing enabled bool"}"#.into(),
                );
            };
            match state.tun_ctrl.set_enabled(enabled) {
                Ok(now_enabled) => {
                    {
                        let mut cfg = state.active_config.lock().expect("config poisoned");
                        cfg.tun = Some(now_enabled);
                        if now_enabled {
                            cfg.system_proxy = Some(false);
                        }
                        if state.config_path.exists() {
                            let _ = config::save_config(&state.config_path, &cfg);
                        }
                    }
                    (
                        "200 OK",
                        format!(
                            r#"{{"ok":true,"enabled":{now_enabled},"system_proxy_enabled":{},"tun":{}}}"#,
                            state.proxy_ctrl.is_enabled(),
                            tun_status_json(&state.tun_ctrl.status())
                        ),
                    )
                }
                Err(err) => (
                    "400 Bad Request",
                    format!(
                        r#"{{"error":"{}","tun":{}}}"#,
                        escape_json(&err.to_string()),
                        tun_status_json(&state.tun_ctrl.status())
                    ),
                ),
            }
        }
        "/api/stats/reset" => {
            state.lb.reset_stats();
            state.history.lock().expect("history poisoned").reset();
            ("200 OK", r#"{"ok":true}"#.into())
        }
        _ => ("404 Not Found", r#"{"error":"unknown endpoint"}"#.into()),
    }
}

fn handle_save_config(body: &str, state: &WebUiState) -> (&'static str, String) {
    let prev = state.active_config.lock().expect("config poisoned").clone();
    let mut next = prev.clone();

    if let Some(ip_str) = json_get_string(body, "ip") {
        let trimmed = ip_str.trim();
        if !trimmed.is_empty() {
            match trimmed.parse::<IpAddr>() {
                Ok(ip) => next.ip = Some(ip),
                Err(_) => {
                    return (
                        "400 Bad Request",
                        format!(
                            r#"{{"error":"Invalid IP address: {}"}}"#,
                            escape_json(trimmed)
                        ),
                    );
                }
            }
        }
    }

    if let Some(port) = json_get_u64(body, "port") {
        if port == 0 || port > u16::MAX as u64 {
            return (
                "400 Bad Request",
                r#"{"error":"Port must be between 1 and 65535"}"#.into(),
            );
        }
        next.port = Some(port as u16);
    }

    if let Some(s) = json_get_string(body, "strategy") {
        match parse_strategy_str(&s) {
            Some(strat) => next.strategy = Some(strat),
            None => {
                return ("400 Bad Request", r#"{"error":"Invalid strategy"}"#.into());
            }
        }
    }

    if let Some(v) = json_get_u64(body, "connect_timeout") {
        next.connect_timeout = Some(v.max(1));
    }
    if let Some(v) = json_get_bool(body, "ipv4_only") {
        next.ipv4_only = Some(v);
    }
    if let Some(v) = json_get_u64(body, "stats_interval") {
        next.stats_interval = Some(v);
    }
    if let Some(v) = json_get_u64(body, "refresh_interval") {
        next.refresh_interval = Some(v);
    }
    if let Some(v) = json_get_u64(body, "max_connections") {
        next.max_connections = Some(v as usize);
    }
    if let Some(v) = json_get_u64(body, "idle_timeout") {
        next.idle_timeout = Some(v);
    }
    if let Some(v) = json_get_string(body, "health_check_target") {
        next.health_check_target = Some(v.trim().to_string());
    }
    if let Some(v) = json_get_bool(body, "system_proxy") {
        next.system_proxy = Some(v);
    }
    if let Some(v) = json_get_bool(body, "winhttp") {
        next.winhttp = Some(v);
    }
    if let Some(v) = json_get_bool(body, "tun") {
        next.tun = Some(v);
        if v {
            next.system_proxy = Some(false);
        }
    }
    if next.tun.unwrap_or(false) || (state.tun_ctrl.status().active && next.tun != Some(false)) {
        next.system_proxy = Some(false);
    }
    if let Some(v) = json_get_string(body, "tun_address") {
        let trimmed = v.trim();
        let effective = if trimmed.is_empty() {
            tun::DEFAULT_TUN_ADDRESS
        } else {
            trimmed
        };
        if let Err(err) = tun::parse_ipv4_cidr(effective) {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
            );
        }
        next.tun_address = Some(effective.to_string());
    }
    if let Some(v) = json_get_u64(body, "tun_mtu") {
        if !(576..=9000).contains(&v) {
            return (
                "400 Bad Request",
                r#"{"error":"TUN MTU must be between 576 and 9000"}"#.into(),
            );
        }
        next.tun_mtu = Some(v as u16);
    }
    if let Some(v) = json_get_string(body, "wintun_dll") {
        let trimmed = v.trim();
        next.wintun_dll = (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
    if let Some(v) = json_get_string(body, "proxy_bypass") {
        let trimmed = v.trim();
        next.proxy_bypass = Some(if trimmed.is_empty() {
            system_proxy::DEFAULT_PROXY_BYPASS.to_string()
        } else {
            trimmed.to_string()
        });
    }
    if let Some(port) = json_get_u64(body, "web_ui_port") {
        if port == 0 || port > u16::MAX as u64 {
            return (
                "400 Bad Request",
                r#"{"error":"Web UI port must be between 1 and 65535"}"#.into(),
            );
        }
        let host_ip = prev
            .web_ui
            .map(|a| a.ip())
            .filter(|ip| ip.is_loopback())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        next.web_ui = Some(SocketAddr::new(host_ip, port as u16));
    }
    if let Some(v) = json_get_string(body, "web_ui") {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            next.web_ui = None;
        } else {
            match trimmed.parse::<SocketAddr>() {
                Ok(addr) => {
                    if !addr.ip().is_loopback() {
                        return (
                            "400 Bad Request",
                            r#"{"error":"Web UI address must be a loopback address (e.g. 127.0.0.1:9090 or [::1]:9090)"}"#.into(),
                        );
                    }
                    next.web_ui = Some(addr);
                }
                Err(_) => {
                    return (
                        "400 Bad Request",
                        format!(
                            r#"{{"error":"Invalid Web UI address: {}"}}"#,
                            escape_json(trimmed)
                        ),
                    );
                }
            }
        }
    }
    if let Some(v) = json_get_bool(body, "tray") {
        next.tray = Some(v);
    }
    if let Some(v) = json_get_bool(body, "no_log_file") {
        next.no_log_file = Some(v);
    }
    if let Some(v) = json_get_string(body, "username") {
        next.username = (!v.trim().is_empty()).then(|| v.trim().to_string());
    }
    if next.username.is_none() {
        next.password = None;
    } else if let Some(v) = json_get_string(body, "password") {
        if !v.is_empty() {
            next.password = Some(v);
        } else {
            next.password = prev.password.clone();
        }
    } else {
        next.password = prev.password.clone();
    }
    if next.username.is_some() ^ next.password.is_some() {
        return (
            "400 Bad Request",
            r#"{"error":"Provide both username and password (or leave both empty)"}"#.into(),
        );
    }
    if let Some(v) = json_get_bool(body, "sticky_hosts") {
        next.sticky_hosts = Some(v);
    }
    if let Some(arr) = json_get_string_array(body, "sticky_domains") {
        next.sticky_domains = Some(clean_lines(arr));
    }
    if let Some(arr) = json_get_string_array(body, "routes") {
        next.routes = Some(clean_lines(arr));
    }
    if let Some(arr) = json_get_string_array(body, "process_routes") {
        next.process_routes = Some(clean_lines(arr));
    }
    if let Some(arr) = json_get_string_array(body, "sticky_processes") {
        next.sticky_processes = Some(clean_lines(arr));
    }
    if let Some(arr) = json_get_string_array(body, "addresses") {
        next.addresses = Some(clean_lines(arr));
    }

    let addr_strings = next.addresses.clone().unwrap_or_default();
    if addr_strings.is_empty() {
        return (
            "400 Bad Request",
            r#"{"error":"Select at least one network interface or IP address"}"#.into(),
        );
    }

    let raw_specs: Vec<RawWeightedAddress> = match addr_strings
        .iter()
        .map(|s| RawWeightedAddress::from_str(s))
        .collect()
    {
        Ok(specs) => specs,
        Err(err) => {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
            );
        }
    };

    let total_weight: usize = raw_specs.iter().map(|s| s.weight().get()).sum();
    if total_weight > MAX_TOTAL_WEIGHT {
        return (
            "400 Bad Request",
            format!(
                r#"{{"error":"Total weight across interfaces cannot exceed {MAX_TOTAL_WEIGHT} (currently {total_weight})"}}"#
            ),
        );
    }

    let routing = match build_routing_rules(&next) {
        Ok(r) => r,
        Err(err) => {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
            );
        }
    };

    let ipv4_only = next.ipv4_only.unwrap_or(false);
    let outcome = match WeightedAddress::resolve(raw_specs.clone(), ipv4_only) {
        Ok(outcome) => outcome,
        Err(err) => {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
            );
        }
    };

    if let Err(err) = config::save_config(&state.config_path, &next) {
        return (
            "500 Internal Server Error",
            format!(
                r#"{{"error":"Failed to write configuration: {}"}}"#,
                escape_json(&err.to_string())
            ),
        );
    }

    let strategy = next.strategy.unwrap_or_default();
    state
        .lb
        .reconfigure(raw_specs, outcome.resolved, strategy, ipv4_only, routing);

    let mut warnings: Vec<String> = outcome
        .missing
        .into_iter()
        .map(|m| format!("Interface skipped for now: {m}"))
        .collect();

    if next.proxy_bypass != prev.proxy_bypass {
        let bypass = next
            .proxy_bypass
            .clone()
            .unwrap_or_else(|| system_proxy::DEFAULT_PROXY_BYPASS.to_string());
        if let Err(err) = state.proxy_ctrl.set_bypass(bypass) {
            warnings.push(format!("Proxy bypass: {err}"));
        }
    }

    if let Some(enable_proxy) = next.system_proxy {
        if let Err(err) = state.proxy_ctrl.set_enabled(enable_proxy) {
            warnings.push(format!("System proxy: {err}"));
        }
    }

    state.tun_ctrl.update_runtime_config(TunRuntimeConfig {
        address: next
            .tun_address
            .clone()
            .unwrap_or_else(|| tun::DEFAULT_TUN_ADDRESS.to_string()),
        mtu: next.tun_mtu.unwrap_or(tun::DEFAULT_TUN_MTU),
        wintun_dll: next.wintun_dll.as_ref().map(PathBuf::from),
    });

    let tun_runtime_changed = prev.tun_address != next.tun_address
        || prev.tun_mtu != next.tun_mtu
        || prev.wintun_dll != next.wintun_dll;

    if next.tun != prev.tun {
        if let Some(want_tun) = next.tun {
            if let Err(err) = state.tun_ctrl.set_enabled(want_tun) {
                warnings.push(format!("TUN mode: {err}"));
            }
        }
    } else if tun_runtime_changed && state.tun_ctrl.status().active {
        #[cfg(windows)]
        let msg = "TUN mode settings (subnet/MTU/DLL) take effect next time TUN mode is turned off and back on";
        #[cfg(not(windows))]
        let msg = "TUN mode settings (subnet/MTU) take effect next time TUN mode is turned off and back on";
        warnings.push(msg.to_string());
    }

    if let Some(want_shortcut) = json_get_bool(body, "install_shortcut") {
        let current = shortcut::status();
        if current.supported && current.installed != want_shortcut {
            if let Err(err) = shortcut::set_installed(want_shortcut) {
                warnings.push(format!("Shortcut: {err}"));
            }
        }
    }
    let shortcut_state = shortcut::status();

    let restart_required = prev.ip != next.ip
        || prev.port != next.port
        || prev.web_ui != next.web_ui
        || prev.tray != next.tray
        || prev.winhttp != next.winhttp
        || prev.no_log_file != next.no_log_file
        || prev.username != next.username
        || prev.password != next.password
        || prev.max_connections != next.max_connections
        || prev.idle_timeout != next.idle_timeout
        || prev.connect_timeout != next.connect_timeout
        || prev.stats_interval != next.stats_interval
        || prev.refresh_interval != next.refresh_interval
        || prev.health_check_target != next.health_check_target;

    *state.active_config.lock().expect("config poisoned") = next;

    let warn_json = warnings
        .iter()
        .map(|w| format!(r#""{}""#, escape_json(w)))
        .collect::<Vec<_>>()
        .join(",");

    (
        "200 OK",
        format!(
            r#"{{"ok":true,"config_path":"{}","restart_required":{},"warnings":[{}],"shortcut":{}}}"#,
            escape_json(&state.config_path.to_string_lossy()),
            restart_required,
            warn_json,
            shortcut_json(&shortcut_state)
        ),
    )
}

struct EndpointProbeOutcome {
    ip: IpAddr,
    result: ProbeResult,
}

struct InterfaceProbeOutcome {
    name: String,
    ipv4: Option<EndpointProbeOutcome>,
    ipv6: Option<EndpointProbeOutcome>,
}

struct Ipv6ProbeSummary {
    recommendation: &'static str, // "enable_ipv4_only" | "keep_dual_stack" | "optional"
    reason: String,
    v4_ok: usize,
    v6_present: usize,
    v6_ok: usize,
    v6_broken: usize,
}

fn evaluate_ipv6_probe(results: &[InterfaceProbeOutcome]) -> Ipv6ProbeSummary {
    let total = results.len();
    let mut v4_ok = 0usize;
    let mut v6_present = 0usize;
    let mut v6_ok = 0usize;
    let mut v6_broken = 0usize;
    let mut v6_slow = 0usize;

    for iface in results {
        let v4_ms = match iface.ipv4.as_ref().filter(|p| p.result.reachable) {
            Some(p) => {
                v4_ok += 1;
                p.result.latency_ms
            }
            None => None,
        };

        if let Some(v6) = iface.ipv6.as_ref() {
            v6_present += 1;
            if v6.result.reachable {
                v6_ok += 1;
                if let (Some(v4_lat), Some(v6_lat)) = (v4_ms, v6.result.latency_ms) {
                    if v6_lat >= v4_lat.saturating_mul(2)
                        && v6_lat >= v4_lat.saturating_add(IPV6_SLOW_MIN_DIFF_MS)
                    {
                        v6_slow += 1;
                    }
                }
            } else {
                v6_broken += 1;
            }
        }
    }

    let (recommendation, reason) = if v6_present == 0 {
        (
            "enable_ipv4_only",
            "None of the selected interfaces have a global IPv6 address.".to_string(),
        )
    } else if v4_ok == 0 && v6_ok == 0 {
        (
            "optional",
            "Neither IPv4 nor IPv6 probe could reach the internet — check your connection and retry."
                .to_string(),
        )
    } else if v6_ok == 0 && v6_broken > 0 {
        (
            "enable_ipv4_only",
            format!(
                "IPv6 failed on all {v6_broken} interface(s) with an IPv6 address (blackholed or blocked). Enable IPv4 only to avoid timeouts."
            ),
        )
    } else if v6_ok == 1 {
        if v6_broken > 0 {
            (
                "enable_ipv4_only",
                format!(
                    "Only 1 interface has working IPv6 and {v6_broken} failed: IPv6 cannot be aggregated and broken IPv6 may cause delays."
                ),
            )
        } else if v4_ok >= 2 {
            (
                "enable_ipv4_only",
                format!(
                    "Only 1 of {total} interfaces has working IPv6 (vs {v4_ok} with working IPv4), so IPv6 cannot be aggregated."
                ),
            )
        } else if v6_slow > 0 {
            (
                "enable_ipv4_only",
                "IPv6 works on 1 interface but is significantly slower than IPv4.".to_string(),
            )
        } else {
            (
                "optional",
                "1 interface has working IPv6. Dual-stack is fine if you need IPv6-only hosts."
                    .to_string(),
            )
        }
    } else if v6_broken > 0 {
        (
            "keep_dual_stack",
            format!(
                "{v6_ok} interfaces have working IPv6 (aggregation supported), though {v6_broken} interface failed the IPv6 probe."
            ),
        )
    } else if v6_slow == v6_ok && v4_ok >= v6_ok {
        (
            "enable_ipv4_only",
            format!(
                "IPv6 works on {v6_ok} interfaces, but latency is significantly higher than IPv4 on all of them."
            ),
        )
    } else {
        (
            "keep_dual_stack",
            format!(
                "{v6_ok} interfaces have working IPv6 with healthy latency — dual-stack aggregation is ready."
            ),
        )
    };

    Ipv6ProbeSummary {
        recommendation,
        reason,
        v4_ok,
        v6_present,
        v6_ok,
        v6_broken,
    }
}

fn format_endpoint_probe_json(outcome: Option<&EndpointProbeOutcome>) -> String {
    match outcome {
        None => "null".to_string(),
        Some(ep) => {
            let lat = ep
                .result
                .latency_ms
                .map_or_else(|| "null".to_string(), |ms| ms.to_string());
            let err = ep.result.error.as_deref().map_or_else(
                || "null".to_string(),
                |e| format!(r#""{}""#, escape_json(e)),
            );
            format!(
                r#"{{"ip":"{}","reachable":{},"latency_ms":{},"error":{}}}"#,
                escape_json(&ep.ip.to_string()),
                ep.result.reachable,
                lat,
                err,
            )
        }
    }
}

async fn handle_probe_ipv6(body: &str) -> (&'static str, String) {
    let addr_strings = json_get_string_array(body, "addresses")
        .map(clean_lines)
        .unwrap_or_default();
    if addr_strings.is_empty() {
        return (
            "400 Bad Request",
            r#"{"error":"Select at least one interface to test"}"#.into(),
        );
    }
    if addr_strings.len() > MAX_PROBE_INTERFACES {
        return (
            "400 Bad Request",
            format!(
                r#"{{"error":"Cannot probe more than {MAX_PROBE_INTERFACES} interfaces at once"}}"#
            ),
        );
    }

    let raw_specs: Vec<RawWeightedAddress> = match addr_strings
        .iter()
        .map(|s| RawWeightedAddress::from_str(s))
        .collect()
    {
        Ok(specs) => specs,
        Err(err) => {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
            );
        }
    };

    let outcome =
        match tokio::task::spawn_blocking(move || WeightedAddress::resolve(raw_specs, false)).await
        {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(err)) => {
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
                );
            }
            Err(err) => {
                return (
                    "500 Internal Server Error",
                    format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
                );
            }
        };

    let mut handles = Vec::with_capacity(outcome.resolved.len());
    for wa in outcome.resolved {
        let eps = wa.to_endpoints();
        if eps.is_empty() {
            continue;
        }
        let name = eps[0].0.label.clone();
        let v4_ep = eps
            .iter()
            .find(|(ep, _)| ep.ip.is_ipv4())
            .map(|(ep, _)| ep.clone());
        let v6_ep = eps
            .iter()
            .find(|(ep, _)| ep.ip.is_ipv6())
            .map(|(ep, _)| ep.clone());

        handles.push(tokio::spawn(async move {
            let v4_fut = async {
                match v4_ep {
                    Some(ep) => Some(EndpointProbeOutcome {
                        ip: ep.ip,
                        result: connect::probe_tcp_latency(
                            ep.ip,
                            ep.if_index,
                            IPV4_PROBE_TARGET,
                            IPV6_PROBE_TIMEOUT,
                        )
                        .await,
                    }),
                    None => None,
                }
            };
            let v6_fut = async {
                match v6_ep {
                    Some(ep) => Some(EndpointProbeOutcome {
                        ip: ep.ip,
                        result: connect::probe_tcp_latency(
                            ep.ip,
                            ep.if_index,
                            IPV6_PROBE_TARGET,
                            IPV6_PROBE_TIMEOUT,
                        )
                        .await,
                    }),
                    None => None,
                }
            };
            let (ipv4, ipv6) = tokio::join!(v4_fut, v6_fut);
            InterfaceProbeOutcome { name, ipv4, ipv6 }
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(res) = handle.await {
            results.push(res);
        }
    }

    let summary = evaluate_ipv6_probe(&results);
    let missing_json = outcome
        .missing
        .iter()
        .map(|m| format!(r#""{}""#, escape_json(m)))
        .collect::<Vec<_>>()
        .join(",");
    let results_json = results
        .iter()
        .map(|r| {
            format!(
                r#"{{"name":"{}","ipv4":{},"ipv6":{}}}"#,
                escape_json(&r.name),
                format_endpoint_probe_json(r.ipv4.as_ref()),
                format_endpoint_probe_json(r.ipv6.as_ref()),
            )
        })
        .collect::<Vec<_>>()
        .join(",");

    (
        "200 OK",
        format!(
            r#"{{"recommendation":"{}","reason":"{}","v4_ok":{},"v6_present":{},"v6_ok":{},"v6_broken":{},"missing":[{}],"results":[{}]}}"#,
            summary.recommendation,
            escape_json(&summary.reason),
            summary.v4_ok,
            summary.v6_present,
            summary.v6_ok,
            summary.v6_broken,
            missing_json,
            results_json,
        ),
    )
}

fn handle_process_routing(body: &str, state: &WebUiState) -> (&'static str, String) {
    let Some(raw_proc) = json_get_string(body, "process") else {
        return ("400 Bad Request", r#"{"error":"missing process"}"#.into());
    };
    let process = raw_proc.trim().to_string();
    if process.is_empty()
        || process.contains('=')
        || process.contains('\n')
        || process.contains('\r')
    {
        return (
            "400 Bad Request",
            r#"{"error":"invalid process name"}"#.into(),
        );
    }
    let Some(raw_mode) = json_get_string(body, "mode") else {
        return ("400 Bad Request", r#"{"error":"missing mode"}"#.into());
    };
    let mode = raw_mode.trim();

    let mut next = state.active_config.lock().expect("config poisoned").clone();

    let mut process_routes: Vec<String> = next
        .process_routes
        .clone()
        .unwrap_or_default()
        .into_iter()
        .filter(|entry| {
            entry
                .split_once('=')
                .is_none_or(|(p, _)| !crate::routing::process_matches(p, &process))
        })
        .collect();

    let mut sticky_processes: Vec<String> = next
        .sticky_processes
        .clone()
        .unwrap_or_default()
        .into_iter()
        .filter(|entry| !crate::routing::process_matches(entry, &process))
        .collect();

    let applied_target: Option<String> = match mode {
        "balanced" => None,
        "sticky" => {
            sticky_processes.push(process.clone());
            None
        }
        "pin" => {
            let Some(raw_target) = json_get_string(body, "target") else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing target interface for pin mode"}"#.into(),
                );
            };
            let target = raw_target.trim().to_string();
            if target.is_empty() || target.contains('\n') || target.contains('\r') {
                return (
                    "400 Bad Request",
                    r#"{"error":"invalid target interface"}"#.into(),
                );
            }
            process_routes.push(format!("{process}={target}"));
            Some(target)
        }
        _ => {
            return ("400 Bad Request", r#"{"error":"invalid mode"}"#.into());
        }
    };

    next.process_routes = Some(process_routes);
    next.sticky_processes = Some(sticky_processes);

    let routing = match build_routing_rules(&next) {
        Ok(r) => r,
        Err(err) => {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"{}"}}"#, escape_json(&err.to_string())),
            );
        }
    };

    state.lb.set_routing(routing);
    if state.config_path.exists() {
        let _ = config::save_config(&state.config_path, &next);
    }
    *state.active_config.lock().expect("config poisoned") = next;

    let target_json = applied_target.as_deref().map_or_else(
        || "null".to_string(),
        |t| format!(r#""{}""#, escape_json(t)),
    );
    (
        "200 OK",
        format!(
            r#"{{"ok":true,"process":"{}","mode":"{}","target":{}}}"#,
            escape_json(&process),
            escape_json(mode),
            target_json,
        ),
    )
}

fn clean_lines(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn build_routing_rules(cfg: &FileConfig) -> Result<RoutingRules> {
    let mut sticky_domains = Vec::new();
    for pat in cfg.sticky_domains.as_deref().unwrap_or(&[]) {
        sticky_domains.push(DomainPattern::parse(pat)?);
    }
    let mut pin_rules = Vec::new();
    for rule in cfg.routes.as_deref().unwrap_or(&[]) {
        pin_rules.push(PinRule::from_str(rule)?);
    }
    let mut process_routes = Vec::new();
    for rule in cfg.process_routes.as_deref().unwrap_or(&[]) {
        process_routes.push(ProcessRule::from_str(rule)?);
    }
    Ok(RoutingRules {
        sticky_all: cfg.sticky_hosts.unwrap_or(false),
        sticky_domains,
        pin_rules,
        process_routes,
        sticky_processes: cfg.sticky_processes.clone().unwrap_or_default(),
    })
}

fn parse_strategy_str(s: &str) -> Option<DispatchStrategy> {
    match s.trim() {
        "smooth-wrr" => Some(DispatchStrategy::SmoothWrr),
        "wrr" => Some(DispatchStrategy::Wrr),
        "least-conn" => Some(DispatchStrategy::LeastConn),
        "adaptive" => Some(DispatchStrategy::Adaptive),
        _ => None,
    }
}

fn build_interfaces_json() -> String {
    let Ok(interfaces) = NetworkInterface::show() else {
        return "[]".into();
    };
    let mut items = Vec::new();
    for iface in interfaces {
        if net::is_dispatch_tun_interface(&iface) {
            continue;
        }
        let valid = net::get_valid_addresses(&iface.addr);
        if valid.is_empty() {
            continue;
        }
        let mut v4s = Vec::new();
        let mut v6s = Vec::new();
        for addr in valid {
            match addr {
                IpAddr::V4(v4) => v4s.push(format!(r#""{v4}""#)),
                IpAddr::V6(v6) => v6s.push(format!(r#""{v6}""#)),
            }
        }
        items.push(format!(
            r#"{{"name":"{}","index":{},"ipv4s":[{}],"ipv6s":[{}]}}"#,
            escape_json(&iface.name),
            iface.index,
            v4s.join(","),
            v6s.join(","),
        ));
    }
    format!("[{}]", items.join(","))
}

fn tun_status_json(st: &TunStatus) -> String {
    let dll_path = st
        .dll_path
        .as_deref()
        .map_or_else(|| "null".into(), |p| format!(r#""{}""#, escape_json(p)));
    let tun_ip = st
        .tun_ip
        .as_deref()
        .map_or_else(|| "null".into(), |p| format!(r#""{}""#, escape_json(p)));
    let last_error = st
        .last_error
        .as_deref()
        .map_or_else(|| "null".into(), |e| format!(r#""{}""#, escape_json(e)));
    format!(
        r#"{{"supported":{},"backend":"{}","requires_driver":{},"can_relaunch_admin":{},"elevation_hint":"{}","is_admin":{},"dll_present":{},"dll_path":{},"enabled":{},"active":{},"adapter_name":"{}","tun_ip":{},"mtu":{},"active_tcp":{},"active_udp":{},"last_error":{},"wintun_version":"{}","download_url":"{}","expected_sha256":"{}"}}"#,
        st.supported,
        escape_json(st.backend),
        st.requires_driver,
        st.can_relaunch_admin,
        escape_json(st.elevation_hint),
        st.is_admin,
        st.dll_present,
        dll_path,
        st.enabled,
        st.active,
        escape_json(st.adapter_name),
        tun_ip,
        st.mtu,
        st.active_tcp,
        st.active_udp,
        last_error,
        escape_json(st.wintun_version),
        escape_json(st.download_url),
        escape_json(st.expected_sha256),
    )
}

fn shortcut_json(st: &shortcut::ShortcutStatus) -> String {
    let path = st
        .path
        .as_deref()
        .map_or_else(String::new, |p| p.to_string_lossy().into_owned());
    format!(
        r#"{{"supported":{},"installed":{},"label":"{}","path":"{}"}}"#,
        st.supported,
        st.installed,
        escape_json(st.label),
        escape_json(&path),
    )
}

fn build_config_json(state: &WebUiState) -> String {
    let cfg = state.active_config.lock().expect("config poisoned").clone();
    let needs_onboarding = !state.lb.is_configured();

    let json_arr = |opt: &Option<Vec<String>>| -> String {
        let inner = opt
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|s| format!(r#""{}""#, escape_json(s)))
            .collect::<Vec<_>>()
            .join(",");
        format!("[{inner}]")
    };

    let ip = cfg.ip.map_or_else(|| "127.0.0.1".into(), |v| v.to_string());
    let port = cfg.port.unwrap_or(1080);
    let strategy = cfg.strategy.unwrap_or_default();
    let connect_timeout = cfg.connect_timeout.unwrap_or(10);
    let ipv4_only = cfg.ipv4_only.unwrap_or(false);
    let stats_interval = cfg.stats_interval.unwrap_or(5);
    let refresh_interval = cfg.refresh_interval.unwrap_or(15);
    let max_connections = cfg.max_connections.unwrap_or(1024);
    let idle_timeout = cfg.idle_timeout.unwrap_or(300);
    let health_check_target = cfg.health_check_target.as_deref().unwrap_or("1.1.1.1:443");
    let system_proxy = cfg.system_proxy.unwrap_or(false);
    let winhttp = cfg.winhttp.unwrap_or(false);
    let tun_enabled = cfg.tun.unwrap_or(false);
    let tun_address = cfg
        .tun_address
        .as_deref()
        .unwrap_or(tun::DEFAULT_TUN_ADDRESS);
    let tun_mtu = cfg.tun_mtu.unwrap_or(tun::DEFAULT_TUN_MTU);
    let wintun_dll = cfg.wintun_dll.as_deref().unwrap_or("");
    let tun_status = state.tun_ctrl.status();
    let proxy_bypass = cfg
        .proxy_bypass
        .as_deref()
        .unwrap_or(system_proxy::DEFAULT_PROXY_BYPASS);
    let web_ui = cfg.web_ui.map_or_else(String::new, |v| v.to_string());
    let web_ui_port = cfg.web_ui.map_or(9090, |v| v.port());
    let tray = cfg.tray.unwrap_or(false);
    let no_log_file = cfg.no_log_file.unwrap_or(false);
    let username = cfg.username.as_deref().unwrap_or("");
    let has_password = cfg.password.is_some();
    let sticky_hosts = cfg.sticky_hosts.unwrap_or(false);

    let shortcut_state = shortcut::status();

    format!(
        r#"{{"config_path":"{}","needs_onboarding":{},"ip":"{}","port":{},"strategy":"{}","connect_timeout":{},"ipv4_only":{},"stats_interval":{},"refresh_interval":{},"max_connections":{},"idle_timeout":{},"health_check_target":"{}","system_proxy":{},"winhttp":{},"proxy_bypass":"{}","tun":{},"tun_address":"{}","tun_mtu":{},"wintun_dll":"{}","tun_status":{},"web_ui":"{}","web_ui_port":{},"tray":{},"no_log_file":{},"username":"{}","has_password":{},"sticky_hosts":{},"sticky_domains":{},"routes":{},"process_routes":{},"sticky_processes":{},"addresses":{},"shortcut":{}}}"#,
        escape_json(&state.config_path.to_string_lossy()),
        needs_onboarding,
        escape_json(&ip),
        port,
        strategy,
        connect_timeout,
        ipv4_only,
        stats_interval,
        refresh_interval,
        max_connections,
        idle_timeout,
        escape_json(health_check_target),
        system_proxy,
        winhttp,
        escape_json(proxy_bypass),
        tun_enabled,
        escape_json(tun_address),
        tun_mtu,
        escape_json(wintun_dll),
        tun_status_json(&tun_status),
        escape_json(&web_ui),
        web_ui_port,
        tray,
        no_log_file,
        escape_json(username),
        has_password,
        sticky_hosts,
        json_arr(&cfg.sticky_domains),
        json_arr(&cfg.routes),
        json_arr(&cfg.process_routes),
        json_arr(&cfg.sticky_processes),
        json_arr(&cfg.addresses),
        shortcut_json(&shortcut_state),
    )
}

fn is_localhost_host(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_whitespace())
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let host = if let Some(rest) = lower.strip_prefix('[') {
        let Some((h, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() && !after.starts_with(':') {
            return false;
        }
        if let Some(port) = after.strip_prefix(':') {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        h
    } else if let Some((h, port)) = lower.split_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        lower.as_str()
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn is_localhost_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    let lower = trimmed.to_ascii_lowercase();
    let without_scheme = if let Some(rest) = lower.strip_prefix("http://") {
        rest
    } else if let Some(rest) = lower.strip_prefix("https://") {
        rest
    } else {
        return false;
    };
    is_localhost_host(without_scheme)
}

fn build_status_json(state: &WebUiState) -> String {
    state.mark_status_polled();
    let endpoints = state.lb.endpoint_snapshots();
    let mut sources = state.lb.stats().source_snapshots();
    let history_guard = state.history.lock().expect("history poisoned");

    let mut total_dl_bps = 0.0;
    let mut total_ul_bps = 0.0;
    let mut total_rx = 0u64;
    let mut total_tx = 0u64;
    let mut total_active = 0usize;

    let mut iface_json = Vec::with_capacity(endpoints.len());
    for ep in &endpoints {
        let (dl_bps, ul_bps) = history_guard
            .last_if_rates
            .get(&ep.ip)
            .copied()
            .unwrap_or((0.0, 0.0));
        total_dl_bps += dl_bps;
        total_ul_bps += ul_bps;
        total_rx = total_rx.saturating_add(ep.bytes_rx);
        total_tx = total_tx.saturating_add(ep.bytes_tx);
        total_active += ep.active;

        let lat = ep
            .ewma_connect_ms
            .map_or_else(|| "null".into(), |ms| format!("{ms:.1}"));

        iface_json.push(format!(
            r#"{{"ip":"{}","label":"{}","weight":{},"effective_weight":{},"paused":{},"quarantined":{},"ewma_connect_ms":{},"active":{},"total":{},"failed":{},"bytes_rx":{},"bytes_tx":{},"dl_bps":{:.1},"ul_bps":{:.1}}}"#,
            escape_json(&ep.ip.to_string()),
            escape_json(&ep.label),
            ep.weight,
            ep.effective_weight,
            ep.paused,
            ep.quarantined,
            lat,
            ep.active,
            ep.total,
            ep.failed,
            ep.bytes_rx,
            ep.bytes_tx,
            dl_bps,
            ul_bps,
        ));
    }

    sources.retain(|s| s.active > 0 || s.last_seen.elapsed() < Duration::from_secs(60));
    sources.sort_by(|a, b| {
        let ra = history_guard
            .last_src_rates
            .get(&a.name)
            .map_or(0.0, |(d, u)| d + u);
        let rb = history_guard
            .last_src_rates
            .get(&b.name)
            .map_or(0.0, |(d, u)| d + u);
        rb.total_cmp(&ra)
            .then_with(|| b.active.cmp(&a.active))
            .then_with(|| b.bytes_rx.cmp(&a.bytes_rx))
    });
    sources.truncate(20);

    let mut src_json = Vec::with_capacity(sources.len());
    for s in &sources {
        let (dl_bps, ul_bps) = history_guard
            .last_src_rates
            .get(&s.name)
            .copied()
            .unwrap_or((0.0, 0.0));
        let (route_mode, route_target) = state.lb.process_rule_status(&s.name);
        let route_target_json = route_target.as_deref().map_or_else(
            || "null".to_string(),
            |t| format!(r#""{}""#, escape_json(t)),
        );
        src_json.push(format!(
            r#"{{"name":"{}","active":{},"bytes_rx":{},"bytes_tx":{},"dl_bps":{:.1},"ul_bps":{:.1},"last_host":"{}","route_mode":"{}","route_target":{}}}"#,
            escape_json(&s.name),
            s.active,
            s.bytes_rx,
            s.bytes_tx,
            dl_bps,
            ul_bps,
            escape_json(&s.last_host),
            route_mode,
            route_target_json,
        ));
    }

    let mut hist_json = Vec::with_capacity(history_guard.samples.len());
    for sample in &history_guard.samples {
        let if_dl_map = sample
            .if_dl
            .iter()
            .map(|(ip, v)| format!(r#""{}":{:.1}"#, escape_json(&ip.to_string()), v))
            .collect::<Vec<_>>()
            .join(",");
        let if_ul_map = sample
            .if_ul
            .iter()
            .map(|(ip, v)| format!(r#""{}":{:.1}"#, escape_json(&ip.to_string()), v))
            .collect::<Vec<_>>()
            .join(",");
        hist_json.push(format!(
            r#"{{"total_dl":{:.1},"total_ul":{:.1},"if_dl":{{{}}},"if_ul":{{{}}}}}"#,
            sample.total_dl, sample.total_ul, if_dl_map, if_ul_map
        ));
    }
    drop(history_guard);

    format!(
        r#"{{"listen_addr":"{}","uptime_secs":{},"needs_onboarding":{},"configured_interfaces_count":{},"strategy":"{}","system_proxy_enabled":{},"tun":{},"total_dl_bps":{:.1},"total_ul_bps":{:.1},"total_rx":{},"total_tx":{},"total_active":{},"interfaces":[{}],"sources":[{}],"history":[{}]}}"#,
        escape_json(&state.listen_addr.to_string()),
        state.started_at.elapsed().as_secs(),
        !state.lb.is_configured(),
        state.lb.configured_interface_count(),
        state.lb.strategy(),
        state.proxy_ctrl.is_enabled(),
        tun_status_json(&state.tun_ctrl.status()),
        total_dl_bps,
        total_ul_bps,
        total_rx,
        total_tx,
        total_active,
        iface_json.join(","),
        src_json.join(","),
        hist_json.join(","),
    )
}

async fn write_response(
    socket: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(header.as_bytes()).await?;
    socket.write_all(body).await?;
    socket.flush().await
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

const MAX_JSON_DEPTH: usize = 32;

fn find_json_value<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let mut rest = body.trim_start().strip_prefix('{')?.trim_start();
    if rest.starts_with('}') {
        return None;
    }
    loop {
        let (parsed_key, after_key) = parse_json_string_at(rest)?;
        let val_start = after_key.trim_start().strip_prefix(':')?.trim_start();
        if parsed_key == key {
            return Some(val_start);
        }
        let after_val = skip_json_value(val_start, 0)?.trim_start();
        let next = after_val.strip_prefix(',')?;
        rest = next.trim_start();
    }
}

fn skip_json_value(input: &str, depth: usize) -> Option<&str> {
    if depth >= MAX_JSON_DEPTH {
        return None;
    }
    let s = input.trim_start();
    let first = s.as_bytes().first().copied()?;
    match first {
        b'"' => parse_json_string_at(s).map(|(_, rest)| rest),
        b'{' => {
            let mut rest = s[1..].trim_start();
            if let Some(after) = rest.strip_prefix('}') {
                return Some(after);
            }
            loop {
                let (_, after_key) = parse_json_string_at(rest)?;
                let val_start = after_key.trim_start().strip_prefix(':')?.trim_start();
                let after_val = skip_json_value(val_start, depth + 1)?.trim_start();
                if let Some(next) = after_val.strip_prefix(',') {
                    rest = next.trim_start();
                } else {
                    return after_val.strip_prefix('}');
                }
            }
        }
        b'[' => {
            let mut rest = s[1..].trim_start();
            if let Some(after) = rest.strip_prefix(']') {
                return Some(after);
            }
            loop {
                let after_val = skip_json_value(rest, depth + 1)?.trim_start();
                if let Some(next) = after_val.strip_prefix(',') {
                    rest = next.trim_start();
                } else {
                    return after_val.strip_prefix(']');
                }
            }
        }
        _ => {
            let end = s
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']'))
                .unwrap_or(s.len());
            (end > 0).then_some(&s[end..])
        }
    }
}

fn parse_hex4(chars: &mut std::str::CharIndices<'_>) -> Option<u16> {
    let mut val = 0u16;
    for _ in 0..4 {
        let (_, ch) = chars.next()?;
        val = (val << 4) | ch.to_digit(16)? as u16;
    }
    Some(val)
}

fn parse_json_string_at(input: &str) -> Option<(String, &str)> {
    let rest = input.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some((_, '"')) => out.push('"'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, '/')) => out.push('/'),
                Some((_, 'b')) => out.push('\x08'),
                Some((_, 'f')) => out.push('\x0c'),
                Some((_, 'n')) => out.push('\n'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 't')) => out.push('\t'),
                Some((_, 'u')) => {
                    let code = parse_hex4(&mut chars)?;
                    if (0xD800..=0xDBFF).contains(&code) {
                        // Surrogate pair
                        let (_, slash) = chars.next()?;
                        let (_, u) = chars.next()?;
                        if slash != '\\' || u != 'u' {
                            return None;
                        }
                        let low = parse_hex4(&mut chars)?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return None;
                        }
                        let combined =
                            0x10000 + (((code - 0xD800) as u32) << 10) + ((low - 0xDC00) as u32);
                        out.push(char::from_u32(combined)?);
                    } else {
                        out.push(char::from_u32(code as u32)?);
                    }
                }
                Some((_, other)) => out.push(other),
                None => return None,
            },
            '"' => return Some((out, &rest[idx + 1..])),
            c => out.push(c),
        }
    }
    None
}

fn json_get_string(body: &str, key: &str) -> Option<String> {
    let rest = find_json_value(body, key)?;
    parse_json_string_at(rest).map(|(s, _)| s)
}

fn json_get_string_array(body: &str, key: &str) -> Option<Vec<String>> {
    let mut rest = find_json_value(body, key)?.strip_prefix('[')?.trim_start();
    let mut out = Vec::new();
    if let Some(_after) = rest.strip_prefix(']') {
        return Some(out);
    }
    loop {
        let (s, after_str) = parse_json_string_at(rest)?;
        out.push(s);
        rest = after_str.trim_start();
        if let Some(next) = rest.strip_prefix(',') {
            rest = next.trim_start();
        } else if rest.starts_with(']') {
            return Some(out);
        } else {
            return None;
        }
    }
}

fn json_get_bool(body: &str, key: &str) -> Option<bool> {
    let rest = find_json_value(body, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn json_get_u64(body: &str, key: &str) -> Option<u64> {
    let rest = find_json_value(body, key)?;
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']'))
        .unwrap_or(rest.len());
    let token = &rest[..end];
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatcher::LocalEndpoint;

    #[test]
    fn json_helpers_and_origin_check() {
        assert_eq!(
            json_get_string(r#"{"strategy":"adaptive"}"#, "strategy").as_deref(),
            Some("adaptive")
        );
        assert_eq!(
            json_get_string(r#"{"password":"a\"b\\c"}"#, "password").as_deref(),
            Some("a\"b\\c")
        );
        assert_eq!(
            json_get_string_array(r#"{"addresses":["eth0/7","10.0.0.1/3"]}"#, "addresses"),
            Some(vec!["eth0/7".into(), "10.0.0.1/3".into()])
        );
        assert_eq!(
            json_get_string_array(r#"{"routes":[]}"#, "routes"),
            Some(vec![])
        );
        assert_eq!(json_get_bool(r#"{"paused": true}"#, "paused"), Some(true));
        assert_eq!(json_get_u64(r#"{"weight": 7}"#, "weight"), Some(7));
        assert_eq!(escape_json("a\"b\\c"), "a\\\"b\\\\c");

        assert!(is_localhost_host("127.0.0.1:9090"));
        assert!(is_localhost_host("localhost:9090"));
        assert!(is_localhost_host("[::1]:9090"));
        assert!(!is_localhost_host("evil.example:9090"));
        assert!(!is_localhost_host("127.0.0.1@evil.example"));

        assert!(is_localhost_origin("http://127.0.0.1:9090"));
        assert!(is_localhost_origin("http://localhost:9090"));
        assert!(is_localhost_origin("http://[::1]:9090"));
        assert!(!is_localhost_origin("https://evil.example"));
        assert!(!is_localhost_origin("http://127.0.0.1@evil.example"));

        // Structural JSON scanning ignores embedded key substrings inside values
        let tricky = r#"{"password":"\"port\":9999","port":1080,"neg":-5,"uni":"\u003c\u00e9"}"#;
        assert_eq!(json_get_u64(tricky, "port"), Some(1080));
        assert_eq!(json_get_u64(tricky, "neg"), None);
        assert_eq!(json_get_string(tricky, "uni").as_deref(), Some("<é"));

        // Deeply nested JSON is rejected cleanly without stack overflow
        let deep = format!(
            r#"{{"a":{}{},"port":1080}}"#,
            "[".repeat(64),
            "]".repeat(64)
        );
        assert_eq!(json_get_u64(&deep, "port"), None);
    }

    #[test]
    fn viewer_tracking_and_history_gap_reset() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let lb = LoadBalancer::from_endpoints(
            vec![(
                LocalEndpoint {
                    ip,
                    if_index: None,
                    label: "loopback".into(),
                },
                NonZeroUsize::new(1).unwrap(),
            )],
            DispatchStrategy::SmoothWrr,
        );
        let proxy_ctrl = SystemProxyController::new(
            "127.0.0.1:1080".parse().unwrap(),
            "localhost".into(),
            false,
        );
        let tun_ctrl = TunController::new(
            lb.clone(),
            proxy_ctrl.clone(),
            TunRuntimeConfig::default(),
            Duration::from_secs(10),
            Duration::from_secs(300),
            None,
        );
        let state = WebUiState::new(
            lb.clone(),
            proxy_ctrl,
            tun_ctrl,
            "127.0.0.1:1080".parse().unwrap(),
            PathBuf::from("unused.toml"),
            FileConfig::default(),
            None,
        );

        assert!(!state.has_recent_viewer());
        state.mark_status_polled();
        assert!(state.has_recent_viewer());

        let mut tracker = HistoryTracker::new();
        tracker.record(&lb);
        assert_eq!(tracker.samples.len(), 1);
        // Simulate returning after a >5s idle gap
        tracker.last_tick = Instant::now() - Duration::from_secs(10);
        tracker.record(&lb);
        assert!(tracker.samples.is_empty());
    }

    #[tokio::test]
    async fn web_ui_serves_dashboard_status_and_controls() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let lb = LoadBalancer::from_endpoints(
            vec![(
                LocalEndpoint {
                    ip,
                    if_index: None,
                    label: "loopback".into(),
                },
                NonZeroUsize::new(3).unwrap(),
            )],
            DispatchStrategy::SmoothWrr,
        );
        let proxy_ctrl = SystemProxyController::new(
            "127.0.0.1:1080".parse().unwrap(),
            "localhost".into(),
            false,
        );
        let temp_cfg_path =
            std::env::temp_dir().join(format!("dispatch_web_ui_test_{}.toml", std::process::id()));
        let _ = std::fs::remove_file(&temp_cfg_path);

        let tun_ctrl = TunController::new(
            lb.clone(),
            proxy_ctrl.clone(),
            TunRuntimeConfig::default(),
            Duration::from_secs(10),
            Duration::from_secs(300),
            None,
        );
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let state = WebUiState::new(
            lb.clone(),
            proxy_ctrl,
            tun_ctrl,
            "127.0.0.1:1080".parse().unwrap(),
            temp_cfg_path.clone(),
            FileConfig::default(),
            Some(shutdown_tx),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    break;
                };
                let st = state.clone();
                tokio::spawn(async move {
                    let _ = handle_request(s, st).await;
                });
            }
        });

        async fn send(addr: SocketAddr, req: &str) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        }

        let html = send(addr, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(html.starts_with("HTTP/1.1 200 OK"));
        assert!(html.contains("<h1>Dispatch</h1>"));
        assert!(html.contains("stopAppBtn"));
        assert!(html.contains("/api/shutdown"));
        assert!(html.contains("singleIfaceBanner"));
        assert!(html.contains("cfgSingleIfaceWarn"));
        assert!(html.contains("shortcutPromptBanner"));
        assert!(html.contains("cfgShortcut"));
        assert!(html.contains("/api/shortcut"));
        assert!(html.contains("visibilitychange"));
        assert!(html.contains("syncRefreshTimer"));
        assert!(html.contains("ipv6Advisor"));
        assert!(html.contains("testIpv6Btn"));
        assert!(html.contains("/api/probe-ipv6"));
        assert!(html.contains("resetStatsBtn"));
        assert!(html.contains("chartModeUl"));
        assert!(html.contains("chartTooltip"));
        assert!(html.contains("cfgAdvancedTuning"));
        assert!(html.contains("cfgAdvancedRouting"));
        assert!(html.contains("fixed-table"));

        let mut icon_sock = TcpStream::connect(addr).await.unwrap();
        icon_sock
            .write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut icon_bytes = Vec::new();
        icon_sock.read_to_end(&mut icon_bytes).await.unwrap();
        assert!(icon_bytes.starts_with(b"HTTP/1.1 200 OK"));
        assert!(icon_bytes.len() > 100);

        let status = send(addr, "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(status.contains("\"strategy\":\"smooth-wrr\""));
        assert!(status.contains("\"configured_interfaces_count\":1"));
        assert!(status.contains("\"tun\":{\"supported\":"));

        // Invalid wintun zip import is rejected cleanly with 400 (never extracted)
        let bad_zip = b"not a zip";
        let zip_resp = send(
            addr,
            &format!(
                "POST /api/tun/import-zip HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                bad_zip.len(),
                std::str::from_utf8(bad_zip).unwrap()
            ),
        )
        .await;
        assert!(zip_resp.starts_with("HTTP/1.1 400 Bad Request"));

        let cfg_get = send(addr, "GET /api/config HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(cfg_get.starts_with("HTTP/1.1 200 OK"));
        assert!(cfg_get.contains("\"needs_onboarding\":false"));
        assert!(cfg_get.contains("\"web_ui_port\":"));
        assert!(cfg_get.contains("\"shortcut\":{\"supported\":"));
        assert!(cfg_get.contains("\"has_password\":false"));
        assert!(!cfg_get.contains("\"password\":"));

        // Validation errors are returned in English
        let def_err_body = r#"{"port":99999,"addresses":["127.0.0.1/1"]}"#;
        let def_err = send(
            addr,
            &format!(
                "POST /api/config HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                def_err_body.len(),
                def_err_body
            ),
        )
        .await;
        assert!(def_err.starts_with("HTTP/1.1 400 Bad Request"));
        assert!(def_err.contains("Port must be between 1 and 65535"));

        // Non-loopback Web UI addresses are rejected
        let non_loop_body = r#"{"web_ui":"0.0.0.0:9090","addresses":["127.0.0.1/1"]}"#;
        let non_loop = send(
            addr,
            &format!(
                "POST /api/config HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                non_loop_body.len(),
                non_loop_body
            ),
        )
        .await;
        assert!(non_loop.starts_with("HTTP/1.1 400 Bad Request"));
        assert!(non_loop.contains("loopback"));

        let bad_web_port_body = r#"{"web_ui_port":0,"addresses":["127.0.0.1/1"]}"#;
        let bad_web_port = send(
            addr,
            &format!(
                "POST /api/config HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                bad_web_port_body.len(),
                bad_web_port_body
            ),
        )
        .await;
        assert!(bad_web_port.starts_with("HTTP/1.1 400 Bad Request"));

        // DNS rebinding protection: foreign Host rejected even on GET
        let rebind_get = send(
            addr,
            "GET /api/config HTTP/1.1\r\nHost: evil.example:9090\r\n\r\n",
        )
        .await;
        assert!(rebind_get.starts_with("HTTP/1.1 403 Forbidden"));

        // Foreign Origin rejected on /api/shortcut
        let shortcut_forbidden = send(
            addr,
            "POST /api/shortcut HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Length: 18\r\n\r\n{\"installed\":true}",
        )
        .await;
        assert!(shortcut_forbidden.starts_with("HTTP/1.1 403 Forbidden"));

        // Foreign Origin rejected (CSRF protection)
        let bad_body = r#"{"strategy":"adaptive"}"#;
        let forbidden = send(
            addr,
            &format!(
                "POST /api/strategy HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Length: {}\r\n\r\n{}",
                bad_body.len(),
                bad_body
            ),
        )
        .await;
        assert!(forbidden.starts_with("HTTP/1.1 403 Forbidden"));

        // Valid strategy update
        let ok = send(
            addr,
            &format!(
                "POST /api/strategy HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1:{}\r\nContent-Length: {}\r\n\r\n{}",
                addr.port(),
                bad_body.len(),
                bad_body
            ),
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(lb.strategy(), DispatchStrategy::Adaptive);

        // Save config via POST /api/config and verify persistence + live reload
        let save_body = r#"{"strategy":"least-conn","addresses":["127.0.0.1/4"],"sticky_domains":["*.example.com"],"routes":[]}"#;
        let save_resp = send(
            addr,
            &format!(
                "POST /api/config HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                save_body.len(),
                save_body
            ),
        )
        .await;
        assert!(
            save_resp.starts_with("HTTP/1.1 200 OK"),
            "unexpected save_resp: {save_resp}"
        );
        assert_eq!(lb.strategy(), DispatchStrategy::LeastConn);
        assert!(temp_cfg_path.exists());
        let saved = config::load_config(&temp_cfg_path).unwrap();
        assert_eq!(saved.strategy, Some(DispatchStrategy::LeastConn));
        assert_eq!(saved.addresses, Some(vec!["127.0.0.1/4".into()]));
        let _ = std::fs::remove_file(&temp_cfg_path);

        // Valid pause and weight updates
        let pause_body = r#"{"ip":"127.0.0.1","paused":true}"#;
        let pause_resp = send(
            addr,
            &format!(
                "POST /api/interface/pause HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                pause_body.len(),
                pause_body
            ),
        )
        .await;
        assert!(pause_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(lb.endpoint_snapshots()[0].paused);

        let weight_body = r#"{"ip":"127.0.0.1","weight":7}"#;
        let weight_resp = send(
            addr,
            &format!(
                "POST /api/interface/weight HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                weight_body.len(),
                weight_body
            ),
        )
        .await;
        assert!(weight_resp.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(lb.endpoint_snapshots()[0].weight, 7);

        // Total weight > 100 is rejected on both /api/interface/weight and /api/config
        let over_weight_body = r#"{"ip":"127.0.0.1","weight":101}"#;
        let over_weight_resp = send(
            addr,
            &format!(
                "POST /api/interface/weight HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                over_weight_body.len(),
                over_weight_body
            ),
        )
        .await;
        assert!(over_weight_resp.starts_with("HTTP/1.1 400 Bad Request"));

        let over_cfg_body = r#"{"addresses":["127.0.0.1/60","127.0.0.2/50"]}"#;
        let over_cfg_resp = send(
            addr,
            &format!(
                "POST /api/config HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                over_cfg_body.len(),
                over_cfg_body
            ),
        )
        .await;
        assert!(over_cfg_resp.starts_with("HTTP/1.1 400 Bad Request"));
        assert!(over_cfg_resp.contains("cannot exceed 100"));

        // Foreign Origin rejected on /api/probe-ipv6
        let probe_forbidden = send(
            addr,
            "POST /api/probe-ipv6 HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Length: 16\r\n\r\n{\"addresses\":[]}",
        )
        .await;
        assert!(probe_forbidden.starts_with("HTTP/1.1 403 Forbidden"));

        // Empty addresses rejected on /api/probe-ipv6
        let probe_empty = send(
            addr,
            "POST /api/probe-ipv6 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 16\r\n\r\n{\"addresses\":[]}",
        )
        .await;
        assert!(probe_empty.starts_with("HTTP/1.1 400 Bad Request"));

        // Stats reset CSRF and valid reset
        let reset_forbidden = send(
            addr,
            "POST /api/stats/reset HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(reset_forbidden.starts_with("HTTP/1.1 403 Forbidden"));

        let reset_ok = send(
            addr,
            &format!(
                "POST /api/stats/reset HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1:{}\r\nContent-Length: 2\r\n\r\n{{}}",
                addr.port()
            ),
        )
        .await;
        assert!(reset_ok.starts_with("HTTP/1.1 200 OK"));

        // Process routing CSRF, validation, and live transitions
        let pr_forbidden = send(
            addr,
            "POST /api/process-routing HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Length: 38\r\n\r\n{\"process\":\"steam.exe\",\"mode\":\"sticky\"}",
        )
        .await;
        assert!(pr_forbidden.starts_with("HTTP/1.1 403 Forbidden"));

        let pr_empty = r#"{"process":"","mode":"sticky"}"#;
        let pr_bad_proc = send(
            addr,
            &format!(
                "POST /api/process-routing HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                pr_empty.len(),
                pr_empty
            ),
        )
        .await;
        assert!(pr_bad_proc.starts_with("HTTP/1.1 400 Bad Request"));

        let pr_bad_mode_body = r#"{"process":"steam.exe","mode":"bogus"}"#;
        let pr_bad_mode = send(
            addr,
            &format!(
                "POST /api/process-routing HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                pr_bad_mode_body.len(),
                pr_bad_mode_body
            ),
        )
        .await;
        assert!(pr_bad_mode.starts_with("HTTP/1.1 400 Bad Request"));

        let pr_sticky_body = r#"{"process":"steam.exe","mode":"sticky"}"#;
        let pr_sticky = send(
            addr,
            &format!(
                "POST /api/process-routing HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                pr_sticky_body.len(),
                pr_sticky_body
            ),
        )
        .await;
        assert!(pr_sticky.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(lb.process_rule_status("steam.exe"), ("sticky", None));

        let pr_pin_body = r#"{"process":"steam.exe","mode":"pin","target":"Ethernet"}"#;
        let pr_pin = send(
            addr,
            &format!(
                "POST /api/process-routing HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                pr_pin_body.len(),
                pr_pin_body
            ),
        )
        .await;
        assert!(pr_pin.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(
            lb.process_rule_status("steam.exe"),
            ("pin", Some("Ethernet".into()))
        );

        let pr_bal_body = r#"{"process":"steam.exe","mode":"balanced"}"#;
        let pr_bal = send(
            addr,
            &format!(
                "POST /api/process-routing HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                pr_bal_body.len(),
                pr_bal_body
            ),
        )
        .await;
        assert!(pr_bal.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(lb.process_rule_status("steam.exe"), ("balanced", None));

        // Foreign Origin rejected on /api/shutdown
        let shutdown_forbidden = send(
            addr,
            "POST /api/shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(shutdown_forbidden.starts_with("HTTP/1.1 403 Forbidden"));

        // Valid shutdown request triggers channel
        let shutdown_ok = send(
            addr,
            &format!(
                "POST /api/shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1:{}\r\nContent-Length: 2\r\n\r\n{{}}",
                addr.port()
            ),
        )
        .await;
        assert!(shutdown_ok.starts_with("HTTP/1.1 200 OK"));
        assert!(shutdown_ok.contains("\"stopping\":true"));
        let sig = tokio::time::timeout(Duration::from_secs(2), shutdown_rx).await;
        assert!(matches!(sig, Ok(Ok(()))));
    }

    #[test]
    fn ipv6_probe_verdicts() {
        let ep_ok = |ip: &str, ms: u64| {
            Some(EndpointProbeOutcome {
                ip: ip.parse().unwrap(),
                result: ProbeResult {
                    reachable: true,
                    latency_ms: Some(ms),
                    error: None,
                },
            })
        };
        let ep_err = |ip: &str| {
            Some(EndpointProbeOutcome {
                ip: ip.parse().unwrap(),
                result: ProbeResult {
                    reachable: false,
                    latency_ms: None,
                    error: Some("timed out".into()),
                },
            })
        };

        // 1. No IPv6 present
        let s = evaluate_ipv6_probe(&[
            InterfaceProbeOutcome {
                name: "Eth".into(),
                ipv4: ep_ok("192.168.1.2", 15),
                ipv6: None,
            },
            InterfaceProbeOutcome {
                name: "Phone".into(),
                ipv4: ep_ok("10.0.0.2", 30),
                ipv6: None,
            },
        ]);
        assert_eq!(s.recommendation, "enable_ipv4_only");
        assert_eq!(s.v6_present, 0);

        // 2. Both offline
        let s = evaluate_ipv6_probe(&[InterfaceProbeOutcome {
            name: "Eth".into(),
            ipv4: ep_err("192.168.1.2"),
            ipv6: ep_err("2001:db8::1"),
        }]);
        assert_eq!(s.recommendation, "optional");
        assert_eq!(s.v4_ok, 0);
        assert_eq!(s.v6_ok, 0);

        // 3. All IPv6 broken while IPv4 works
        let s = evaluate_ipv6_probe(&[
            InterfaceProbeOutcome {
                name: "Eth".into(),
                ipv4: ep_ok("192.168.1.2", 15),
                ipv6: ep_err("2001:db8::1"),
            },
            InterfaceProbeOutcome {
                name: "Phone".into(),
                ipv4: ep_ok("10.0.0.2", 30),
                ipv6: ep_err("2001:db8::2"),
            },
        ]);
        assert_eq!(s.recommendation, "enable_ipv4_only");
        assert_eq!(s.v6_broken, 2);

        // 4. Asymmetric: 1 working v6 vs 2 working v4
        let s = evaluate_ipv6_probe(&[
            InterfaceProbeOutcome {
                name: "Eth".into(),
                ipv4: ep_ok("192.168.1.2", 15),
                ipv6: None,
            },
            InterfaceProbeOutcome {
                name: "Phone".into(),
                ipv4: ep_ok("10.0.0.2", 30),
                ipv6: ep_ok("2001:db8::2", 35),
            },
        ]);
        assert_eq!(s.recommendation, "enable_ipv4_only");
        assert_eq!(s.v4_ok, 2);
        assert_eq!(s.v6_ok, 1);

        // 5. Single interface with working IPv6
        let s = evaluate_ipv6_probe(&[InterfaceProbeOutcome {
            name: "Phone".into(),
            ipv4: ep_ok("10.0.0.2", 30),
            ipv6: ep_ok("2001:db8::2", 35),
        }]);
        assert_eq!(s.recommendation, "optional");

        // 6. 2 healthy IPv6 interfaces
        let s = evaluate_ipv6_probe(&[
            InterfaceProbeOutcome {
                name: "Eth".into(),
                ipv4: ep_ok("192.168.1.2", 15),
                ipv6: ep_ok("2001:db8::1", 18),
            },
            InterfaceProbeOutcome {
                name: "Phone".into(),
                ipv4: ep_ok("10.0.0.2", 30),
                ipv6: ep_ok("2001:db8::2", 32),
            },
        ]);
        assert_eq!(s.recommendation, "keep_dual_stack");
        assert_eq!(s.v6_ok, 2);

        // 7. 2 working IPv6 interfaces, both significantly slower than IPv4
        let s = evaluate_ipv6_probe(&[
            InterfaceProbeOutcome {
                name: "Eth".into(),
                ipv4: ep_ok("192.168.1.2", 15),
                ipv6: ep_ok("2001:db8::1", 90),
            },
            InterfaceProbeOutcome {
                name: "Phone".into(),
                ipv4: ep_ok("10.0.0.2", 25),
                ipv6: ep_ok("2001:db8::2", 100),
            },
        ]);
        assert_eq!(s.recommendation, "enable_ipv4_only");

        // 8. 2 working + 1 broken IPv6
        let s = evaluate_ipv6_probe(&[
            InterfaceProbeOutcome {
                name: "Eth".into(),
                ipv4: ep_ok("192.168.1.2", 15),
                ipv6: ep_ok("2001:db8::1", 18),
            },
            InterfaceProbeOutcome {
                name: "Phone".into(),
                ipv4: ep_ok("10.0.0.2", 30),
                ipv6: ep_ok("2001:db8::2", 32),
            },
            InterfaceProbeOutcome {
                name: "WiFi".into(),
                ipv4: ep_ok("192.168.2.2", 20),
                ipv6: ep_err("2001:db8::3"),
            },
        ]);
        assert_eq!(s.recommendation, "keep_dual_stack");
        assert_eq!(s.v6_ok, 2);
        assert_eq!(s.v6_broken, 1);
    }

    #[test]
    fn paired_weight_update_and_total_cap() {
        let ip1: IpAddr = "192.168.1.10".parse().unwrap();
        let ip2: IpAddr = "10.0.0.10".parse().unwrap();
        let lb = LoadBalancer::from_endpoints(
            vec![
                (
                    LocalEndpoint {
                        ip: ip1,
                        if_index: Some(1),
                        label: "Ethernet".into(),
                    },
                    NonZeroUsize::new(5).unwrap(),
                ),
                (
                    LocalEndpoint {
                        ip: ip2,
                        if_index: Some(2),
                        label: "Phone".into(),
                    },
                    NonZeroUsize::new(5).unwrap(),
                ),
            ],
            DispatchStrategy::SmoothWrr,
        );
        let proxy_ctrl = SystemProxyController::new(
            "127.0.0.1:1080".parse().unwrap(),
            "localhost".into(),
            false,
        );
        let tun_ctrl = TunController::new(
            lb.clone(),
            proxy_ctrl.clone(),
            TunRuntimeConfig::default(),
            Duration::from_secs(10),
            Duration::from_secs(300),
            None,
        );
        let state = WebUiState::new(
            lb.clone(),
            proxy_ctrl,
            tun_ctrl,
            "127.0.0.1:1080".parse().unwrap(),
            PathBuf::from("unused_pair.toml"),
            FileConfig::default(),
            None,
        );

        let (st, resp) = handle_post_api(
            "/api/interface/weight",
            r#"{"ip":"192.168.1.10","weight":6,"peer_ip":"10.0.0.10","peer_weight":4}"#,
            &state,
        );
        assert_eq!(st, "200 OK");
        assert!(resp.contains("\"weight\":6"));
        assert!(resp.contains("\"peer_weight\":4"));
        let snaps = lb.endpoint_snapshots();
        assert_eq!(snaps.iter().find(|e| e.ip == ip1).unwrap().weight, 6);
        assert_eq!(snaps.iter().find(|e| e.ip == ip2).unwrap().weight, 4);

        let (st_over, _) = handle_post_api(
            "/api/interface/weight",
            r#"{"ip":"192.168.1.10","weight":60,"peer_ip":"10.0.0.10","peer_weight":50}"#,
            &state,
        );
        assert_eq!(st_over, "400 Bad Request");
        // Atomic: unchanged after rejection
        let snaps_after = lb.endpoint_snapshots();
        assert_eq!(snaps_after.iter().find(|e| e.ip == ip1).unwrap().weight, 6);
        assert_eq!(snaps_after.iter().find(|e| e.ip == ip2).unwrap().weight, 4);
    }
}
