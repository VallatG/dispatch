pub mod sni;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(windows, target_os = "linux"))]
mod stack;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod wintun_dll;

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU32, AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use eyre::{eyre, Result};
use tokio::sync::Semaphore;

use crate::{dispatcher::LoadBalancer, system_proxy::SystemProxyController};

#[cfg(target_os = "linux")]
pub const TUN_ADAPTER_NAME: &str = "dispatch0";
#[cfg(not(target_os = "linux"))]
pub const TUN_ADAPTER_NAME: &str = "Dispatch";
#[cfg(target_os = "linux")]
pub const LINUX_TUN_FWMARK: u32 = 0xD15A;
pub const DEFAULT_TUN_ADDRESS: &str = "198.18.0.1/24";
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub const DEFAULT_TUN_IPV6_ADDRESS: &str = "fd00:d15c::1/64";
pub const DEFAULT_TUN_MTU: u16 = 1500;
pub const WINTUN_VERSION: &str = "0.14.1";
pub const WINTUN_DOWNLOAD_URL: &str = "https://www.wintun.net/";
pub const WINTUN_ZIP_SHA256: &str =
    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";

static ACTIVE_TUN_IF_INDEX: AtomicU32 = AtomicU32::new(0);
static ACTIVE_TUN_V4_IP: AtomicU32 = AtomicU32::new(0);
static ACTIVE_TUN_V4_PREFIX: AtomicU8 = AtomicU8::new(0);

pub fn active_tun_if_index() -> u32 {
    ACTIVE_TUN_IF_INDEX.load(Ordering::Acquire)
}

#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub(crate) fn set_active_tun_identity(if_index: u32, ipv4: Ipv4Addr, prefix: u8) {
    ACTIVE_TUN_V4_IP.store(u32::from(ipv4), Ordering::Release);
    ACTIVE_TUN_V4_PREFIX.store(prefix, Ordering::Release);
    ACTIVE_TUN_IF_INDEX.store(if_index, Ordering::Release);
}

#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub(crate) fn clear_active_tun_identity() {
    ACTIVE_TUN_IF_INDEX.store(0, Ordering::Release);
    ACTIVE_TUN_V4_IP.store(0, Ordering::Release);
    ACTIVE_TUN_V4_PREFIX.store(0, Ordering::Release);
}

pub fn is_tun_ipv4(ip: Ipv4Addr) -> bool {
    let active_ip = ACTIVE_TUN_V4_IP.load(Ordering::Acquire);
    let active_prefix = ACTIVE_TUN_V4_PREFIX.load(Ordering::Acquire);
    if active_ip != 0
        && active_prefix > 0
        && ipv4_in_cidr(ip, Ipv4Addr::from(active_ip), active_prefix)
    {
        return true;
    }
    // Always exclude Dispatch's default RFC 2544 TUN subnet so stale adapters can never be picked.
    ipv4_in_cidr(ip, Ipv4Addr::new(198, 18, 0, 1), 24)
}

pub fn parse_ipv4_cidr(s: &str) -> Result<(Ipv4Addr, u8)> {
    let trimmed = s.trim();
    let (ip_str, prefix_str) = trimmed
        .split_once('/')
        .ok_or_else(|| eyre!("Invalid TUN CIDR `{trimmed}` (expected e.g. 198.18.0.1/24)"))?;
    let ip: Ipv4Addr = ip_str
        .trim()
        .parse()
        .map_err(|_| eyre!("Invalid TUN IPv4 address `{}`", ip_str.trim()))?;
    let prefix: u8 = prefix_str
        .trim()
        .parse()
        .map_err(|_| eyre!("Invalid TUN prefix length `{}`", prefix_str.trim()))?;
    if !(8..=30).contains(&prefix) {
        return Err(eyre!(
            "TUN prefix length must be between 8 and 30, got `/{prefix}`"
        ));
    }
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() || ip.is_broadcast() {
        return Err(eyre!(
            "TUN IPv4 address `{ip}` cannot be loopback, multicast, broadcast, or unspecified"
        ));
    }
    Ok((ip, prefix))
}

#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub fn parse_ipv6_cidr(s: &str) -> Result<(Ipv6Addr, u8)> {
    let trimmed = s.trim();
    let (ip_str, prefix_str) = trimmed
        .split_once('/')
        .ok_or_else(|| eyre!("Invalid TUN IPv6 CIDR `{trimmed}`"))?;
    let ip: Ipv6Addr = ip_str
        .trim()
        .parse()
        .map_err(|_| eyre!("Invalid TUN IPv6 address `{}`", ip_str.trim()))?;
    let prefix: u8 = prefix_str
        .trim()
        .parse()
        .map_err(|_| eyre!("Invalid TUN IPv6 prefix length `{}`", prefix_str.trim()))?;
    if !(16..=126).contains(&prefix) {
        return Err(eyre!("TUN IPv6 prefix length must be between 16 and 126"));
    }
    Ok((ip, prefix))
}

pub fn ipv4_in_cidr(ip: Ipv4Addr, net_ip: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 32 {
        return false;
    }
    let mask = u32::MAX.checked_shl((32 - prefix) as u32).unwrap_or(0);
    (u32::from(ip) & mask) == (u32::from(net_ip) & mask)
}

#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub fn should_capture_ip_packet(pkt: &[u8]) -> bool {
    let Some(&first) = pkt.first() else {
        return false;
    };
    let version = first >> 4;
    match version {
        4 => {
            if pkt.len() < 20 {
                return false;
            }
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            if dst.is_loopback()
                || dst.is_link_local()
                || dst.is_multicast()
                || dst.is_broadcast()
                || dst.is_unspecified()
            {
                return false;
            }
            !is_tun_ipv4(dst)
        }
        6 => {
            if pkt.len() < 40 {
                return false;
            }
            let mut dst_bytes = [0u8; 16];
            dst_bytes.copy_from_slice(&pkt[24..40]);
            let dst = Ipv6Addr::from(dst_bytes);
            !(dst.is_loopback()
                || dst.is_unspecified()
                || dst.is_multicast()
                || (dst.segments()[0] & 0xffc0 == 0xfe80))
        }
        _ => false,
    }
}

#[cfg(any(windows, target_os = "linux"))]
pub(crate) trait TunPacketReader: Send + 'static {
    fn recv_packet(&mut self) -> Option<Vec<u8>>;
}

#[cfg(any(windows, target_os = "linux"))]
pub(crate) trait TunPacketWriter: Send + Sync + 'static {
    fn send_packet(&self, pkt: &[u8]);
}

#[cfg(any(windows, target_os = "linux"))]
pub(crate) trait TunDevice: Send + 'static {
    fn spawn_io(&self, mtu: u16) -> Result<(Box<dyn TunPacketReader>, Box<dyn TunPacketWriter>)>;
    fn shutdown(&self);
}

#[derive(Clone, Debug)]
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub struct TunRuntimeConfig {
    pub address: String,
    pub mtu: u16,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub wintun_dll: Option<PathBuf>,
}

impl Default for TunRuntimeConfig {
    fn default() -> Self {
        Self {
            address: DEFAULT_TUN_ADDRESS.to_string(),
            mtu: DEFAULT_TUN_MTU,
            wintun_dll: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct TunStatus {
    pub supported: bool,
    pub backend: &'static str,
    pub requires_driver: bool,
    pub can_relaunch_admin: bool,
    pub elevation_hint: &'static str,
    pub is_admin: bool,
    pub dll_present: bool,
    pub dll_path: Option<String>,
    pub enabled: bool,
    pub active: bool,
    pub adapter_name: &'static str,
    pub tun_ip: Option<String>,
    pub mtu: u16,
    pub active_tcp: usize,
    pub active_udp: usize,
    pub last_error: Option<String>,
    pub wintun_version: &'static str,
    pub download_url: &'static str,
    pub expected_sha256: &'static str,
}

#[allow(dead_code)]
struct TunInner {
    cfg: TunRuntimeConfig,
    enabled: bool,
    last_error: Option<String>,
    active_tun_ip: Option<String>,
    active_tcp: Arc<AtomicUsize>,
    active_udp: Arc<AtomicUsize>,
    #[cfg(any(windows, target_os = "linux"))]
    running: Option<stack::TunRunningSession>,
}

#[derive(Clone)]
#[allow(dead_code)]
pub struct TunController {
    inner: Arc<Mutex<TunInner>>,
    lb: LoadBalancer,
    proxy_ctrl: SystemProxyController,
    connect_timeout: Duration,
    idle_timeout: Duration,
    semaphore: Option<Arc<Semaphore>>,
    rt_handle: Option<tokio::runtime::Handle>,
}

impl TunController {
    pub fn new(
        lb: LoadBalancer,
        proxy_ctrl: SystemProxyController,
        cfg: TunRuntimeConfig,
        connect_timeout: Duration,
        idle_timeout: Duration,
        semaphore: Option<Arc<Semaphore>>,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(TunInner {
                cfg,
                enabled: false,
                last_error: None,
                active_tun_ip: None,
                active_tcp: Arc::new(AtomicUsize::new(0)),
                active_udp: Arc::new(AtomicUsize::new(0)),
                #[cfg(any(windows, target_os = "linux"))]
                running: None,
            })),
            lb,
            proxy_ctrl,
            connect_timeout,
            idle_timeout,
            semaphore,
            rt_handle: tokio::runtime::Handle::try_current().ok(),
        }
    }

    pub fn is_supported() -> bool {
        cfg!(any(windows, target_os = "linux"))
    }

    pub fn backend_name() -> &'static str {
        #[cfg(windows)]
        {
            "wintun"
        }
        #[cfg(target_os = "linux")]
        {
            "linux-tun"
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            "unsupported"
        }
    }

    pub fn elevation_hint() -> &'static str {
        #[cfg(windows)]
        {
            "Restart Dispatch as Administrator to enable TUN mode."
        }
        #[cfg(target_os = "linux")]
        {
            "Run with sudo or grant CAP_NET_ADMIN: sudo setcap cap_net_admin=ep $(which dispatch)"
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            ""
        }
    }

    pub fn is_elevated() -> bool {
        #[cfg(windows)]
        {
            windows::is_elevated()
        }
        #[cfg(target_os = "linux")]
        {
            linux::is_elevated()
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            false
        }
    }

    pub fn update_runtime_config(&self, cfg: TunRuntimeConfig) {
        let mut inner = self.inner.lock().expect("tun controller poisoned");
        inner.cfg = cfg;
    }

    pub fn status(&self) -> TunStatus {
        let inner = self.inner.lock().expect("tun controller poisoned");
        #[cfg(windows)]
        let (dll_present, dll_path) = {
            let resolved = wintun_dll::resolve_dll_path(inner.cfg.wintun_dll.as_deref());
            (
                resolved.is_some(),
                resolved.map(|p| p.to_string_lossy().into_owned()),
            )
        };
        #[cfg(target_os = "linux")]
        let (dll_present, dll_path) = (true, None);
        #[cfg(not(any(windows, target_os = "linux")))]
        let (dll_present, dll_path) = (false, None);

        #[cfg(any(windows, target_os = "linux"))]
        let active = inner.running.is_some();
        #[cfg(not(any(windows, target_os = "linux")))]
        let active = false;

        TunStatus {
            supported: Self::is_supported(),
            backend: Self::backend_name(),
            requires_driver: cfg!(windows),
            can_relaunch_admin: cfg!(windows),
            elevation_hint: Self::elevation_hint(),
            is_admin: Self::is_elevated(),
            dll_present,
            dll_path,
            enabled: inner.enabled,
            active,
            adapter_name: TUN_ADAPTER_NAME,
            tun_ip: inner.active_tun_ip.clone(),
            mtu: inner.cfg.mtu,
            active_tcp: inner.active_tcp.load(Ordering::Relaxed),
            active_udp: inner.active_udp.load(Ordering::Relaxed),
            last_error: inner.last_error.clone(),
            wintun_version: WINTUN_VERSION,
            download_url: WINTUN_DOWNLOAD_URL,
            expected_sha256: WINTUN_ZIP_SHA256,
        }
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<bool> {
        #[cfg(any(windows, target_os = "linux"))]
        {
            if !enabled {
                self.shutdown();
                return Ok(false);
            }

            if !Self::is_elevated() {
                #[cfg(windows)]
                let err = eyre!(
                    "TUN mode requires Administrator privileges. Restart Dispatch as Administrator first."
                );
                #[cfg(target_os = "linux")]
                let err = eyre!(
                    "TUN mode requires root or CAP_NET_ADMIN. {}",
                    Self::elevation_hint()
                );
                self.inner
                    .lock()
                    .expect("tun controller poisoned")
                    .last_error = Some(err.to_string());
                return Err(err);
            }

            let cfg = {
                let inner = self.inner.lock().expect("tun controller poisoned");
                if inner.running.is_some() {
                    return Ok(true);
                }
                inner.cfg.clone()
            };

            #[cfg(windows)]
            let dll_path = match wintun_dll::resolve_dll_path(cfg.wintun_dll.as_deref()) {
                Some(path) => path,
                None => {
                    let err = eyre!(
                        "wintun.dll not found. Download wintun-{WINTUN_VERSION}.zip from {WINTUN_DOWNLOAD_URL} and import it in Configuration or run `dispatch tun-setup <path-to-zip>`."
                    );
                    self.inner
                        .lock()
                        .expect("tun controller poisoned")
                        .last_error = Some(err.to_string());
                    return Err(err);
                }
            };

            let (ipv4, ipv4_prefix) = parse_ipv4_cidr(&cfg.address)?;
            if cfg.mtu < 576 {
                let err = eyre!("TUN MTU must be at least 576, got {}", cfg.mtu);
                self.inner
                    .lock()
                    .expect("tun controller poisoned")
                    .last_error = Some(err.to_string());
                return Err(err);
            }

            // Refuse to enable TUN without at least one active physical endpoint having a valid if_index.
            let physical_eps: Vec<_> = self
                .lb
                .all_active_endpoints()
                .into_iter()
                .filter(|ep| ep.if_index.is_some_and(|i| i != 0))
                .collect();
            if physical_eps.is_empty() {
                let err = eyre!(
                    "No active physical network interface with a valid interface index is available for TUN mode."
                );
                self.inner
                    .lock()
                    .expect("tun controller poisoned")
                    .last_error = Some(err.to_string());
                return Err(err);
            }

            let has_ipv6_ep =
                !self.lb.is_ipv4_only() && physical_eps.iter().any(|ep| ep.ip.is_ipv6());
            let ipv6_cfg = if has_ipv6_ep {
                Some(parse_ipv6_cidr(DEFAULT_TUN_IPV6_ADDRESS)?)
            } else {
                None
            };

            let active_tcp = Arc::new(AtomicUsize::new(0));
            let active_udp = Arc::new(AtomicUsize::new(0));

            #[cfg(windows)]
            let device_res: Result<Box<dyn TunDevice>> =
                windows::WintunDevice::create(&dll_path, ipv4, ipv4_prefix, ipv6_cfg, cfg.mtu)
                    .map(|dev| Box::new(dev) as Box<dyn TunDevice>);
            #[cfg(target_os = "linux")]
            let device_res: Result<Box<dyn TunDevice>> =
                linux::LinuxTunDevice::create(ipv4, ipv4_prefix, ipv6_cfg, cfg.mtu)
                    .map(|dev| Box::new(dev) as Box<dyn TunDevice>);

            let device = match device_res {
                Ok(dev) => dev,
                Err(err) => {
                    self.inner
                        .lock()
                        .expect("tun controller poisoned")
                        .last_error = Some(err.to_string());
                    return Err(err);
                }
            };

            let Some(ref handle) = self.rt_handle else {
                let err = eyre!("TUN mode requires an active async runtime");
                self.inner
                    .lock()
                    .expect("tun controller poisoned")
                    .last_error = Some(err.to_string());
                return Err(err);
            };

            let running = match stack::start_tun_stack(
                handle,
                device,
                cfg.mtu,
                self.lb.clone(),
                self.connect_timeout,
                self.idle_timeout,
                self.semaphore.clone(),
                Arc::clone(&active_tcp),
                Arc::clone(&active_udp),
            ) {
                Ok(s) => s,
                Err(err) => {
                    self.inner
                        .lock()
                        .expect("tun controller poisoned")
                        .last_error = Some(err.to_string());
                    return Err(err);
                }
            };

            // TUN supersedes system proxy for all apps; disable it cleanly if currently on.
            if self.proxy_ctrl.is_enabled() {
                if let Err(err) = self.proxy_ctrl.set_enabled(false) {
                    tracing::warn!("Failed to disable system proxy while enabling TUN: {}", err);
                }
            }

            let mut inner = self.inner.lock().expect("tun controller poisoned");
            inner.running = Some(running);
            inner.enabled = true;
            inner.active_tun_ip = Some(format!("{ipv4}/{ipv4_prefix}"));
            inner.active_tcp = active_tcp;
            inner.active_udp = active_udp;
            inner.last_error = None;
            tracing::info!(
                "TUN mode enabled on {} ({}/{}, IPv6={})",
                TUN_ADAPTER_NAME,
                ipv4,
                ipv4_prefix,
                ipv6_cfg.is_some()
            );
            Ok(true)
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            if enabled {
                Err(eyre!(
                    "TUN mode is currently supported on Windows and Linux"
                ))
            } else {
                Ok(false)
            }
        }
    }

    pub fn shutdown(&self) {
        #[cfg(any(windows, target_os = "linux"))]
        {
            let running = {
                let mut inner = self.inner.lock().expect("tun controller poisoned");
                inner.enabled = false;
                inner.active_tun_ip = None;
                inner.active_tcp.store(0, Ordering::Relaxed);
                inner.active_udp.store(0, Ordering::Relaxed);
                inner.running.take()
            };
            if let Some(session) = running {
                session.stop();
                tracing::info!("TUN mode disabled and virtual adapter cleaned up");
            }
        }
    }

    pub fn import_wintun_zip_bytes(&self, zip_bytes: &[u8]) -> Result<PathBuf> {
        #[cfg(windows)]
        {
            let path = wintun_dll::verify_and_extract_zip_bytes(zip_bytes)?;
            self.inner
                .lock()
                .expect("tun controller poisoned")
                .last_error = None;
            Ok(path)
        }
        #[cfg(not(windows))]
        {
            let _ = zip_bytes;
            Err(eyre!("Wintun driver import is only supported on Windows"))
        }
    }
}

pub fn import_wintun_zip_file(path: &Path) -> Result<PathBuf> {
    #[cfg(windows)]
    {
        wintun_dll::verify_and_extract_zip_file(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(eyre!("Wintun driver import is only supported on Windows"))
    }
}

pub fn relaunch_elevated(enable_tun: bool) -> Result<()> {
    #[cfg(windows)]
    {
        windows::relaunch_elevated(enable_tun)
    }
    #[cfg(not(windows))]
    {
        let _ = enable_tun;
        Err(eyre!("Administrator relaunch is only supported on Windows"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_ipv4_cidr() {
        let (ip, prefix) = parse_ipv4_cidr("198.18.0.1/24").unwrap();
        assert_eq!(ip, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(prefix, 24);
    }

    #[test]
    fn rejects_invalid_ipv4_cidrs() {
        assert!(parse_ipv4_cidr("198.18.0.1").is_err());
        assert!(parse_ipv4_cidr("127.0.0.1/24").is_err());
        assert!(parse_ipv4_cidr("224.0.0.1/24").is_err());
        assert!(parse_ipv4_cidr("198.18.0.1/31").is_err());
        assert!(parse_ipv4_cidr("198.18.0.1/7").is_err());
        assert!(parse_ipv4_cidr("0.0.0.0/24").is_err());
    }

    #[test]
    fn cidr_membership_works() {
        assert!(ipv4_in_cidr(
            Ipv4Addr::new(198, 18, 0, 42),
            Ipv4Addr::new(198, 18, 0, 1),
            24
        ));
        assert!(!ipv4_in_cidr(
            Ipv4Addr::new(198, 19, 0, 1),
            Ipv4Addr::new(198, 18, 0, 1),
            24
        ));
        assert!(is_tun_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(!is_tun_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
    }

    #[test]
    fn packet_filter_drops_special_destinations() {
        let make_v4 = |dst: [u8; 4]| {
            let mut pkt = vec![0u8; 20];
            pkt[0] = 0x45; // IPv4, IHL=5
            pkt[16..20].copy_from_slice(&dst);
            pkt
        };
        assert!(should_capture_ip_packet(&make_v4([1, 1, 1, 1])));
        assert!(!should_capture_ip_packet(&make_v4([127, 0, 0, 1])));
        assert!(!should_capture_ip_packet(&make_v4([169, 254, 1, 1])));
        assert!(!should_capture_ip_packet(&make_v4([224, 0, 0, 251])));
        assert!(!should_capture_ip_packet(&make_v4([255, 255, 255, 255])));
        assert!(!should_capture_ip_packet(&make_v4([0, 0, 0, 0])));
        assert!(!should_capture_ip_packet(&make_v4([198, 18, 0, 1])));
        assert!(!should_capture_ip_packet(&make_v4([198, 18, 0, 255])));
        assert!(!should_capture_ip_packet(&[0x45; 10]));

        let make_v6 = |dst: [u8; 16]| {
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x60; // IPv6
            pkt[24..40].copy_from_slice(&dst);
            pkt
        };
        assert!(should_capture_ip_packet(&make_v6(
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets()
        )));
        assert!(!should_capture_ip_packet(&make_v6(
            Ipv6Addr::LOCALHOST.octets()
        )));
        assert!(!should_capture_ip_packet(&make_v6(
            Ipv6Addr::UNSPECIFIED.octets()
        )));
        assert!(!should_capture_ip_packet(&make_v6(
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).octets()
        )));
        assert!(!should_capture_ip_packet(&make_v6(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets()
        )));
    }
}
