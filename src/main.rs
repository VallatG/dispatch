use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    time::Duration,
};

use auth::ProxyAuth;
use clap::Parser;
use config::FileConfig;
use debug::LogStrategy;
use dispatcher::{DispatchStrategy, RawWeightedAddress, WeightedAddress};
use eyre::{eyre, Result};
use routing::{DomainPattern, PinRule, ProcessRule, RoutingRules};
use server::ServerConfig;

mod auth;
mod config;
mod connect;
mod debug;
mod dispatcher;
mod http;
mod list;
mod net;
mod process;
mod routing;
mod server;
mod shortcut;
mod socks;
mod stats;
mod system_proxy;
mod tray;
mod tun;
mod web_ui;

const DEFAULT_WEB_UI_ADDR: &str = "127.0.0.1:9090";

/// A SOCKS4/5 (TCP+UDP) and HTTP/HTTPS proxy that balances traffic between multiple internet connections
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Opt {
    /// Write debug logs to stdout instead of a file
    #[arg(short, long)]
    debug: bool,
    /// Disable writing log files to disk
    #[arg(long)]
    no_log_file: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Parser, Debug)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Lists all available network interfaces
    List,
    /// Prints the default persistent configuration file path (AppData)
    ConfigPath,
    /// Installs, removes, or checks the Start Menu / Applications launcher shortcut
    Shortcut {
        /// Remove the launcher shortcut instead of installing it
        #[arg(long)]
        remove: bool,
        /// Only display whether the launcher shortcut is currently installed
        #[arg(long)]
        status: bool,
    },
    /// Resets the Windows user system proxy (useful after a forced shutdown)
    ProxyReset {
        /// Also reset the system WinHTTP proxy (requires Administrator)
        #[arg(long)]
        winhttp: bool,
    },
    /// Verifies and extracts wintun.dll from an official user-downloaded wintun-0.14.1.zip archive
    TunSetup {
        /// Path to the official wintun-0.14.1.zip downloaded from https://www.wintun.net/
        zip_path: PathBuf,
    },
    /// Starts the hybrid SOCKS4/5 (TCP+UDP) & HTTP/HTTPS proxy server
    Start {
        /// Path to a TOML configuration file (CLI flags override file values; defaults to AppData)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Which IP to accept connections from [default: 127.0.0.1]
        #[arg(long)]
        ip: Option<IpAddr>,
        /// Which port to listen to for connections [default: 1080]
        #[arg(long)]
        port: Option<u16>,
        /// Load balancing strategy [default: smooth-wrr]
        #[arg(long, value_enum)]
        strategy: Option<DispatchStrategy>,
        /// Connection and handshake timeout in seconds [default: 10]
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        connect_timeout: Option<u64>,
        /// Ignore IPv6 addresses when resolving interfaces and hostnames
        #[arg(long)]
        ipv4_only: bool,
        /// Print live traffic statistics every N seconds (0 disables) [default: 5]
        #[arg(long)]
        stats_interval: Option<u64>,
        /// Re-resolve named network interfaces every N seconds (0 disables) [default: 15]
        #[arg(long)]
        refresh_interval: Option<u64>,
        /// Maximum concurrent proxied connections (0 = unlimited) [default: 1024]
        #[arg(long)]
        max_connections: Option<usize>,
        /// Close idle tunnels/UDP relays after N seconds (0 disables) [default: 300]
        #[arg(long)]
        idle_timeout: Option<u64>,
        /// TCP target (host:port) probed to bring quarantined interfaces back online ("" disables TCP probe) [default: 1.1.1.1:443]
        #[arg(long)]
        health_check_target: Option<String>,
        /// Keep the same outgoing interface per domain (sticky sessions)
        #[arg(long)]
        sticky_hosts: bool,
        /// Domain pattern that should stay sticky on one interface (repeatable, e.g. *.bank.com)
        #[arg(long = "sticky-domain")]
        sticky_domains: Vec<String>,
        /// Pin a domain pattern to a specific interface/IP (repeatable, e.g. *.example.com=Ethernet)
        #[arg(long = "route")]
        routes: Vec<String>,
        /// Pin a local process (e.g. Discord.exe or firefox) to a specific interface/IP (repeatable)
        #[arg(long = "process-route")]
        process_routes: Vec<String>,
        /// Keep the same outgoing interface per domain for a local process (repeatable, e.g. msedge.exe or Safari)
        #[arg(long = "sticky-process")]
        sticky_processes: Vec<String>,
        /// Start an optional local Web UI dashboard on this address (e.g. 127.0.0.1:9090)
        #[arg(long)]
        web_ui: Option<SocketAddr>,
        /// Show a Windows system tray icon with quick controls
        #[arg(long)]
        tray: bool,
        /// Automatically enable the Windows user system proxy on start and restore it on exit
        #[arg(long)]
        system_proxy: bool,
        /// Also import/reset the Windows WinHTTP proxy when using --system-proxy (requires Administrator)
        #[arg(long)]
        winhttp: bool,
        /// Semicolon-separated bypass list used with --system-proxy
        #[arg(long)]
        proxy_bypass: Option<String>,
        /// Enable optional TUN mode (Windows Wintun or Linux /dev/net/tun) to capture all apps
        #[arg(long)]
        tun: bool,
        /// Virtual IPv4 CIDR assigned to the Dispatch TUN adapter [default: 198.18.0.1/24]
        #[arg(long)]
        tun_address: Option<String>,
        /// MTU for the Dispatch TUN adapter [default: 1500]
        #[arg(long, value_parser = clap::value_parser!(u16).range(576..=9000))]
        tun_mtu: Option<u16>,
        /// Custom path to wintun.dll (Windows only; defaults to next to dispatch.exe or %LOCALAPPDATA%\Dispatch\wintun.dll)
        #[arg(long)]
        wintun_dll: Option<PathBuf>,
        /// Require proxy authentication (username; requires --password)
        #[arg(long)]
        username: Option<String>,
        /// Require proxy authentication (password; requires --username)
        #[arg(long)]
        password: Option<String>,
        /// The network interface names or IP addresses to dispatch to, in the form of <address>[/priority]
        #[arg(value_parser = RawWeightedAddress::from_str)]
        addresses: Vec<RawWeightedAddress>,
    },
}

struct StartInputs {
    config_path: PathBuf,
    file_cfg: FileConfig,
    ip: Option<IpAddr>,
    port: Option<u16>,
    strategy: Option<DispatchStrategy>,
    connect_timeout: Option<u64>,
    ipv4_only: bool,
    stats_interval: Option<u64>,
    refresh_interval: Option<u64>,
    max_connections: Option<usize>,
    idle_timeout: Option<u64>,
    health_check_target: Option<String>,
    sticky_hosts: bool,
    sticky_domains: Vec<String>,
    routes: Vec<String>,
    process_routes: Vec<String>,
    sticky_processes: Vec<String>,
    web_ui: Option<SocketAddr>,
    tray: bool,
    system_proxy: bool,
    winhttp: bool,
    proxy_bypass: Option<String>,
    tun: bool,
    tun_address: Option<String>,
    tun_mtu: Option<u16>,
    wintun_dll: Option<PathBuf>,
    username: Option<String>,
    password: Option<String>,
    addresses: Vec<RawWeightedAddress>,
    desktop_launch: bool,
}

fn load_effective_config(
    explicit_path: Option<PathBuf>,
    has_cli_addresses: bool,
) -> Result<(PathBuf, FileConfig)> {
    if let Some(path) = explicit_path {
        let cfg = config::load_config(&path)?;
        return Ok((path, cfg));
    }

    let default_path = config::default_config_path()?;
    if !has_cli_addresses && default_path.exists() {
        let cfg = config::load_config(&default_path)?;
        return Ok((default_path, cfg));
    } else if !has_cli_addresses {
        for legacy_path in config::legacy_config_paths() {
            if legacy_path != default_path && legacy_path.exists() {
                let cfg = config::load_config(&legacy_path)?;
                if let Some(parent) = default_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::copy(&legacy_path, &default_path);
                return Ok((default_path, cfg));
            }
        }
    }

    Ok((default_path, FileConfig::default()))
}

fn run_start(debug_stdout: bool, inputs: StartInputs) -> Result<()> {
    let file_cfg = inputs.file_cfg;
    let ip = inputs
        .ip
        .or(file_cfg.ip)
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let port = inputs.port.or(file_cfg.port).unwrap_or(1080);
    let strategy = inputs.strategy.or(file_cfg.strategy).unwrap_or_default();
    let connect_timeout = inputs
        .connect_timeout
        .or(file_cfg.connect_timeout)
        .unwrap_or(10);
    let ipv4_only = inputs.ipv4_only || file_cfg.ipv4_only.unwrap_or(false);
    let stats_interval = inputs
        .stats_interval
        .or(file_cfg.stats_interval)
        .unwrap_or(5);
    let refresh_interval = inputs
        .refresh_interval
        .or(file_cfg.refresh_interval)
        .unwrap_or(15);
    let max_connections = inputs
        .max_connections
        .or(file_cfg.max_connections)
        .unwrap_or(1024);
    let idle_timeout = inputs.idle_timeout.or(file_cfg.idle_timeout).unwrap_or(300);
    let health_check_target = inputs
        .health_check_target
        .or(file_cfg.health_check_target.clone())
        .or_else(|| Some("1.1.1.1:443".to_string()))
        .filter(|s| !s.trim().is_empty());

    let sticky_all = inputs.sticky_hosts || file_cfg.sticky_hosts.unwrap_or(false);
    let mut parsed_sticky = Vec::new();
    for pat in file_cfg.sticky_domains.clone().unwrap_or_default() {
        parsed_sticky.push(DomainPattern::parse(&pat)?);
    }
    for pat in inputs.sticky_domains {
        parsed_sticky.push(DomainPattern::parse(&pat)?);
    }
    let mut parsed_routes = Vec::new();
    for rule in file_cfg.routes.clone().unwrap_or_default() {
        parsed_routes.push(PinRule::from_str(&rule)?);
    }
    for rule in inputs.routes {
        parsed_routes.push(PinRule::from_str(&rule)?);
    }
    let mut parsed_process_routes = Vec::new();
    for rule in file_cfg.process_routes.clone().unwrap_or_default() {
        parsed_process_routes.push(ProcessRule::from_str(&rule)?);
    }
    for rule in inputs.process_routes {
        parsed_process_routes.push(ProcessRule::from_str(&rule)?);
    }
    let mut parsed_sticky_processes = file_cfg.sticky_processes.clone().unwrap_or_default();
    parsed_sticky_processes.extend(inputs.sticky_processes);
    let routing = RoutingRules {
        sticky_all,
        sticky_domains: parsed_sticky,
        pin_rules: parsed_routes,
        process_routes: parsed_process_routes,
        sticky_processes: parsed_sticky_processes,
    };

    let winhttp = inputs.winhttp || file_cfg.winhttp.unwrap_or(false);
    let proxy_bypass = inputs
        .proxy_bypass
        .or(file_cfg.proxy_bypass.clone())
        .unwrap_or_else(|| system_proxy::DEFAULT_PROXY_BYPASS.to_string());

    let tun_address = inputs
        .tun_address
        .or(file_cfg.tun_address.clone())
        .unwrap_or_else(|| tun::DEFAULT_TUN_ADDRESS.to_string());
    let tun_mtu = inputs
        .tun_mtu
        .or(file_cfg.tun_mtu)
        .unwrap_or(tun::DEFAULT_TUN_MTU);
    let wintun_dll = inputs
        .wintun_dll
        .or_else(|| file_cfg.wintun_dll.as_ref().map(PathBuf::from));

    let username = inputs.username.or(file_cfg.username.clone());
    let password = inputs.password.or(file_cfg.password.clone());
    let auth = match (username, password) {
        (Some(u), Some(p)) => Some(ProxyAuth::new(u, p)),
        (None, None) => None,
        _ => {
            return Err(eyre!(
                "Both --username and --password must be provided together"
            ));
        }
    };

    let raw_specs = if !inputs.addresses.is_empty() {
        inputs.addresses
    } else if let Some(ref cfg_addrs) = file_cfg.addresses {
        cfg_addrs
            .iter()
            .map(|s| RawWeightedAddress::from_str(s))
            .collect::<Result<Vec<_>>>()?
    } else {
        Vec::new()
    };

    let onboarding = raw_specs.is_empty();
    let default_web_ui: SocketAddr = DEFAULT_WEB_UI_ADDR.parse().unwrap();

    let web_ui = inputs
        .web_ui
        .or(file_cfg.web_ui)
        .or_else(|| (onboarding || inputs.desktop_launch).then_some(default_web_ui));
    if let Some(web_addr) = web_ui {
        if !web_addr.ip().is_loopback() {
            return Err(eyre!(
                "--web-ui address `{}` must be a loopback address (e.g. 127.0.0.1:9090 or [::1]:9090)",
                web_addr
            ));
        }
    }

    let tray = inputs.tray
        || file_cfg
            .tray
            .unwrap_or(cfg!(windows) && (onboarding || inputs.desktop_launch));

    let tun = if onboarding {
        false
    } else {
        inputs.tun || file_cfg.tun.unwrap_or(false)
    };

    let system_proxy = if onboarding || tun {
        false
    } else {
        inputs.system_proxy || file_cfg.system_proxy.unwrap_or(false)
    };

    let resolved = if onboarding {
        Vec::new()
    } else {
        let outcome = WeightedAddress::resolve(raw_specs.clone(), ipv4_only)?;
        for missing in &outcome.missing {
            eprintln!(
                "Warning: skipping unavailable endpoint `{}` (will be picked up automatically if it comes online)",
                missing
            );
            tracing::warn!("Skipping unavailable endpoint at startup: {}", missing);
        }
        outcome.resolved
    };

    let mut initial_file_config = file_cfg;
    initial_file_config.ip = Some(ip);
    initial_file_config.port = Some(port);
    initial_file_config.strategy = Some(strategy);
    initial_file_config.connect_timeout = Some(connect_timeout);
    initial_file_config.ipv4_only = Some(ipv4_only);
    initial_file_config.stats_interval = Some(stats_interval);
    initial_file_config.refresh_interval = Some(refresh_interval);
    initial_file_config.max_connections = Some(max_connections);
    initial_file_config.idle_timeout = Some(idle_timeout);
    initial_file_config.health_check_target = health_check_target.clone();
    initial_file_config.web_ui = web_ui;
    initial_file_config.tray = Some(tray);
    initial_file_config.proxy_bypass = Some(proxy_bypass.clone());
    initial_file_config.tun_address = Some(tun_address.clone());
    initial_file_config.tun_mtu = Some(tun_mtu);
    initial_file_config.wintun_dll = wintun_dll
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    if !onboarding {
        initial_file_config.system_proxy = Some(system_proxy);
        initial_file_config.tun = Some(tun);
    }

    let config = ServerConfig {
        addr: SocketAddr::new(ip, port),
        strategy,
        connect_timeout: Duration::from_secs(connect_timeout),
        stats_interval: Duration::from_secs(stats_interval),
        refresh_interval: Duration::from_secs(refresh_interval),
        max_connections,
        idle_timeout: Duration::from_secs(idle_timeout),
        health_check_target,
        routing,
        system_proxy,
        winhttp,
        proxy_bypass,
        tun,
        tun_address,
        tun_mtu,
        wintun_dll,
        web_ui,
        tray,
        auth,
        debug_stdout,
        config_path: inputs.config_path,
        initial_file_config,
        onboarding,
        open_browser: onboarding,
    };

    server::server(config, raw_specs, resolved, ipv4_only)
}

fn main() -> Result<()> {
    let opt = Opt::parse();

    let (loaded_cfg, desktop_launch) = match &opt.command {
        None => (Some(load_effective_config(None, false)?), true),
        Some(Command::Start {
            config, addresses, ..
        }) => (
            Some(load_effective_config(
                config.clone(),
                !addresses.is_empty(),
            )?),
            false,
        ),
        _ => (None, false),
    };

    let no_log_file = opt.no_log_file
        || loaded_cfg
            .as_ref()
            .and_then(|(_, c)| c.no_log_file)
            .unwrap_or(false);

    let log_strategy = if opt.debug {
        LogStrategy::Stdout
    } else if no_log_file {
        LogStrategy::Disabled
    } else {
        LogStrategy::File
    };

    let _guard = debug::install(log_strategy)?;

    match opt.command {
        Some(Command::List) => list::list(),
        Some(Command::ConfigPath) => {
            println!("{}", config::default_config_path()?.display());
        }
        Some(Command::Shortcut { remove, status }) => {
            if status {
                let st = shortcut::status();
                let path = st
                    .path
                    .as_deref()
                    .map_or_else(|| "-".into(), |p| p.display().to_string());
                println!(
                    "{}: {} ({})",
                    st.label,
                    if st.installed {
                        "installed"
                    } else if st.supported {
                        "not installed"
                    } else {
                        "unsupported"
                    },
                    path
                );
            } else if remove {
                let st = shortcut::remove()?;
                if let Some(path) = st.path {
                    println!("Removed shortcut from {} ({})", st.label, path.display());
                } else {
                    println!("Shortcut removed.");
                }
            } else {
                let st = shortcut::install()?;
                if let Some(path) = st.path {
                    println!("Installed shortcut in {} ({})", st.label, path.display());
                } else {
                    println!("Shortcut installed.");
                }
            }
        }
        Some(Command::ProxyReset { winhttp }) => system_proxy::reset_system_proxy(winhttp)?,
        Some(Command::TunSetup { zip_path }) => {
            let installed = tun::import_wintun_zip_file(&zip_path)?;
            println!(
                "Verified SHA-256 and installed Wintun {} to {}",
                tun::WINTUN_VERSION,
                installed.display()
            );
        }
        None => {
            let (config_path, file_cfg) = loaded_cfg.unwrap();
            run_start(
                opt.debug,
                StartInputs {
                    config_path,
                    file_cfg,
                    ip: None,
                    port: None,
                    strategy: None,
                    connect_timeout: None,
                    ipv4_only: false,
                    stats_interval: None,
                    refresh_interval: None,
                    max_connections: None,
                    idle_timeout: None,
                    health_check_target: None,
                    sticky_hosts: false,
                    sticky_domains: Vec::new(),
                    routes: Vec::new(),
                    process_routes: Vec::new(),
                    sticky_processes: Vec::new(),
                    web_ui: None,
                    tray: false,
                    system_proxy: false,
                    winhttp: false,
                    proxy_bypass: None,
                    tun: false,
                    tun_address: None,
                    tun_mtu: None,
                    wintun_dll: None,
                    username: None,
                    password: None,
                    addresses: Vec::new(),
                    desktop_launch,
                },
            )?;
        }
        Some(Command::Start {
            ip,
            port,
            strategy,
            connect_timeout,
            ipv4_only,
            stats_interval,
            refresh_interval,
            max_connections,
            idle_timeout,
            health_check_target,
            sticky_hosts,
            sticky_domains,
            routes,
            process_routes,
            sticky_processes,
            web_ui,
            tray,
            system_proxy,
            winhttp,
            proxy_bypass,
            tun,
            tun_address,
            tun_mtu,
            wintun_dll,
            username,
            password,
            addresses,
            ..
        }) => {
            let (config_path, file_cfg) = loaded_cfg.unwrap();
            run_start(
                opt.debug,
                StartInputs {
                    config_path,
                    file_cfg,
                    ip,
                    port,
                    strategy,
                    connect_timeout,
                    ipv4_only,
                    stats_interval,
                    refresh_interval,
                    max_connections,
                    idle_timeout,
                    health_check_target,
                    sticky_hosts,
                    sticky_domains,
                    routes,
                    process_routes,
                    sticky_processes,
                    web_ui,
                    tray,
                    system_proxy,
                    winhttp,
                    proxy_bypass,
                    tun,
                    tun_address,
                    tun_mtu,
                    wintun_dll,
                    username,
                    password,
                    addresses,
                    desktop_launch,
                },
            )?;
        }
    }

    Ok(())
}
