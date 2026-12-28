use std::{
    ffi::{CStr, CString},
    net::{Ipv4Addr, Ipv6Addr},
    os::unix::io::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

use eyre::{eyre, Result};

use super::{
    clear_active_tun_identity, set_active_tun_identity, should_capture_ip_packet, TunDevice,
    TunPacketReader, TunPacketWriter, LINUX_TUN_FWMARK, TUN_ADAPTER_NAME,
};

const TUN_ROUTE_TABLE: u32 = 51880;
const RULE_PREF_MAIN_LOCAL: u32 = 5190;
const RULE_PREF_TUN: u32 = 5200;
const CAP_NET_ADMIN_BIT: u32 = 12;

// Linux <linux/if_tun.h> ioctl & flags
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

pub fn is_elevated() -> bool {
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    std::fs::read_to_string("/proc/self/status")
        .map(|content| parse_cap_eff_has_net_admin(&content))
        .unwrap_or(false)
}

pub(crate) fn parse_cap_eff_has_net_admin(status_content: &str) -> bool {
    for line in status_content.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            if let Ok(caps) = u64::from_str_radix(rest.trim(), 16) {
                return (caps & (1u64 << CAP_NET_ADMIN_BIT)) != 0;
            }
            return false;
        }
    }
    false
}

fn find_ip_binary() -> Result<PathBuf> {
    for candidate in ["/sbin/ip", "/usr/sbin/ip", "/bin/ip", "/usr/bin/ip"] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Ok(path);
        }
    }
    match Command::new("ip").arg("-V").output() {
        Ok(out) if out.status.success() => Ok(PathBuf::from("ip")),
        _ => Err(eyre!(
            "Could not find the `ip` utility (install the `iproute2` package to use Linux TUN mode)."
        )),
    }
}

fn run_ip(ip_bin: &Path, args: &[&str]) -> Result<()> {
    let output = Command::new(ip_bin).args(args).output().map_err(|err| {
        eyre!(
            "Failed to execute `{} {}`: {err}",
            ip_bin.display(),
            args.join(" ")
        )
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let msg = stderr.trim();
        return Err(eyre!(
            "`ip {}` failed ({}): {}",
            args.join(" "),
            output.status,
            if msg.is_empty() { "unknown error" } else { msg }
        ));
    }
    Ok(())
}

fn cleanup_policy_rules(ip_bin: &Path, ipv6: bool) {
    let fam = if ipv6 { "-6" } else { "-4" };
    let table_str = TUN_ROUTE_TABLE.to_string();
    let pref_tun = RULE_PREF_TUN.to_string();
    let pref_main = RULE_PREF_MAIN_LOCAL.to_string();

    // Remove up to 4 times per preference to clean any stale duplicates left by crashes.
    for pref in [&pref_tun, &pref_main] {
        for _ in 0..4 {
            let status = Command::new(ip_bin)
                .args([fam, "rule", "del", "pref", pref])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            if !matches!(status, Ok(s) if s.success()) {
                break;
            }
        }
    }

    let _ = Command::new(ip_bin)
        .args([fam, "route", "flush", "table", &table_str])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

fn open_tun_interface(name: &str) -> Result<(OwnedFd, String)> {
    let dev_path = CString::new("/dev/net/tun").expect("static path");
    let raw_fd = unsafe {
        libc::open(
            dev_path.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(eyre!(
            "Failed to open /dev/net/tun: {err} (ensure the `tun` kernel module is loaded)"
        ));
    }
    let tun_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut ifr = IfReq {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0; 22],
    };
    let name_bytes = name.as_bytes();
    if name_bytes.len() >= libc::IFNAMSIZ {
        return Err(eyre!(
            "TUN interface name `{name}` exceeds Linux IFNAMSIZ limit"
        ));
    }
    for (dst, &src) in ifr.ifr_name.iter_mut().zip(name_bytes.iter()) {
        *dst = src as libc::c_char;
    }

    let res = unsafe { libc::ioctl(tun_fd.as_raw_fd(), TUNSETIFF as _, &mut ifr) };
    if res < 0 {
        let err = std::io::Error::last_os_error();
        return Err(eyre!("ioctl(TUNSETIFF) failed for `{name}`: {err}"));
    }

    let assigned_name = unsafe { CStr::from_ptr(ifr.ifr_name.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    Ok((tun_fd, assigned_name))
}

fn create_wake_pipe() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        return Err(eyre!("Failed to create TUN shutdown wake pipe: {err}"));
    }
    let rd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let wr = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((rd, wr))
}

pub struct LinuxTunDevice {
    tun_fd: Arc<OwnedFd>,
    wake_rd: Mutex<Option<OwnedFd>>,
    wake_wr: OwnedFd,
    shutdown_flag: AtomicBool,
    ip_bin: PathBuf,
    has_ipv6: bool,
    #[allow(dead_code)]
    pub if_name: String,
    #[allow(dead_code)]
    pub if_index: u32,
}

impl LinuxTunDevice {
    pub fn create(
        ipv4: Ipv4Addr,
        ipv4_prefix: u8,
        ipv6: Option<(Ipv6Addr, u8)>,
        mtu: u16,
    ) -> Result<Self> {
        let ip_bin = find_ip_binary()?;
        let (tun_fd, if_name) = open_tun_interface(TUN_ADAPTER_NAME)?;
        let (wake_rd, wake_wr) = create_wake_pipe()?;

        let c_ifname =
            CString::new(if_name.as_str()).map_err(|_| eyre!("Invalid TUN interface name"))?;
        let if_index = unsafe { libc::if_nametoindex(c_ifname.as_ptr()) };
        if if_index == 0 {
            return Err(eyre!(
                "Failed to resolve interface index for Linux TUN adapter `{if_name}`"
            ));
        }

        // Register identity immediately so Dispatch listings and outbound guards ignore dispatch0.
        set_active_tun_identity(if_index, ipv4, ipv4_prefix);

        let setup_res = (|| -> Result<()> {
            // Clear any stale policy rules left behind by a previous crashed run.
            cleanup_policy_rules(&ip_bin, false);
            cleanup_policy_rules(&ip_bin, true);

            let v4_cidr = format!("{ipv4}/{ipv4_prefix}");
            let mtu_str = mtu.to_string();
            let table_str = TUN_ROUTE_TABLE.to_string();
            let pref_main = RULE_PREF_MAIN_LOCAL.to_string();
            let pref_tun = RULE_PREF_TUN.to_string();
            let fwmark_hex = format!("0x{LINUX_TUN_FWMARK:x}");

            run_ip(&ip_bin, &["addr", "replace", &v4_cidr, "dev", &if_name])?;
            run_ip(
                &ip_bin,
                &["link", "set", "dev", &if_name, "mtu", &mtu_str, "up"],
            )?;
            run_ip(
                &ip_bin,
                &[
                    "-4", "route", "replace", "default", "dev", &if_name, "table", &table_str,
                ],
            )?;
            run_ip(
                &ip_bin,
                &[
                    "-4",
                    "rule",
                    "add",
                    "pref",
                    &pref_main,
                    "table",
                    "main",
                    "suppress_prefixlength",
                    "0",
                ],
            )?;
            run_ip(
                &ip_bin,
                &[
                    "-4",
                    "rule",
                    "add",
                    "pref",
                    &pref_tun,
                    "not",
                    "fwmark",
                    &fwmark_hex,
                    "lookup",
                    &table_str,
                ],
            )?;

            if let Some((v6, v6_prefix)) = ipv6 {
                let v6_cidr = format!("{v6}/{v6_prefix}");
                run_ip(
                    &ip_bin,
                    &["-6", "addr", "replace", &v6_cidr, "dev", &if_name],
                )?;
                run_ip(
                    &ip_bin,
                    &[
                        "-6", "route", "replace", "default", "dev", &if_name, "table", &table_str,
                    ],
                )?;
                run_ip(
                    &ip_bin,
                    &[
                        "-6",
                        "rule",
                        "add",
                        "pref",
                        &pref_main,
                        "table",
                        "main",
                        "suppress_prefixlength",
                        "0",
                    ],
                )?;
                run_ip(
                    &ip_bin,
                    &[
                        "-6",
                        "rule",
                        "add",
                        "pref",
                        &pref_tun,
                        "not",
                        "fwmark",
                        &fwmark_hex,
                        "lookup",
                        &table_str,
                    ],
                )?;
            }

            Ok(())
        })();

        if let Err(err) = setup_res {
            cleanup_policy_rules(&ip_bin, false);
            cleanup_policy_rules(&ip_bin, true);
            clear_active_tun_identity();
            return Err(err);
        }

        Ok(Self {
            tun_fd: Arc::new(tun_fd),
            wake_rd: Mutex::new(Some(wake_rd)),
            wake_wr,
            shutdown_flag: AtomicBool::new(false),
            ip_bin,
            has_ipv6: ipv6.is_some(),
            if_name,
            if_index,
        })
    }
}

struct LinuxTunReader {
    tun_fd: Arc<OwnedFd>,
    wake_rd: OwnedFd,
    buf: Vec<u8>,
}

impl TunPacketReader for LinuxTunReader {
    fn recv_packet(&mut self) -> Option<Vec<u8>> {
        let mut fds = [
            libc::pollfd {
                fd: self.tun_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.wake_rd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        loop {
            fds[0].revents = 0;
            fds[1].revents = 0;
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return None;
            }
            if fds[1].revents != 0 {
                return None;
            }
            if (fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                return None;
            }
            if (fds[0].revents & libc::POLLIN) != 0 {
                loop {
                    let n = unsafe {
                        libc::read(
                            self.tun_fd.as_raw_fd(),
                            self.buf.as_mut_ptr().cast(),
                            self.buf.len(),
                        )
                    };
                    if n > 0 {
                        let pkt = &self.buf[..n as usize];
                        if should_capture_ip_packet(pkt) {
                            return Some(pkt.to_vec());
                        }
                        continue;
                    }
                    if n == 0 {
                        return None;
                    }
                    let err = std::io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::EAGAIN) => break,
                        Some(libc::EINTR) => continue,
                        _ => return None,
                    }
                }
            }
        }
    }
}

struct LinuxTunWriter {
    tun_fd: Arc<OwnedFd>,
}

impl TunPacketWriter for LinuxTunWriter {
    fn send_packet(&self, pkt: &[u8]) {
        if pkt.is_empty() {
            return;
        }
        loop {
            let n = unsafe { libc::write(self.tun_fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
            }
            break;
        }
    }
}

impl TunDevice for LinuxTunDevice {
    fn spawn_io(&self, mtu: u16) -> Result<(Box<dyn TunPacketReader>, Box<dyn TunPacketWriter>)> {
        let wake_rd = self
            .wake_rd
            .lock()
            .expect("linux tun wake_rd poisoned")
            .take()
            .ok_or_else(|| eyre!("Linux TUN reader already spawned"))?;
        let buf_len = (mtu as usize + 128).max(4096);
        Ok((
            Box::new(LinuxTunReader {
                tun_fd: Arc::clone(&self.tun_fd),
                wake_rd,
                buf: vec![0u8; buf_len],
            }),
            Box::new(LinuxTunWriter {
                tun_fd: Arc::clone(&self.tun_fd),
            }),
        ))
    }

    fn shutdown(&self) {
        if !self.shutdown_flag.swap(true, Ordering::AcqRel) {
            let byte = [1u8; 1];
            unsafe {
                let _ = libc::write(self.wake_wr.as_raw_fd(), byte.as_ptr().cast(), byte.len());
            }
        }
    }
}

impl Drop for LinuxTunDevice {
    fn drop(&mut self) {
        self.shutdown();
        cleanup_policy_rules(&self.ip_bin, false);
        if self.has_ipv6 {
            cleanup_policy_rules(&self.ip_bin, true);
        }
        clear_active_tun_identity();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cap_eff_detects_cap_net_admin() {
        let only_net_admin =
            "Name:\tdispatch\nCapPrm:\t0000000000001000\nCapEff:\t0000000000001000\n";
        assert!(parse_cap_eff_has_net_admin(only_net_admin));

        let full_root = "Name:\tdispatch\nCapEff:\t000001ffffffffff\n";
        assert!(parse_cap_eff_has_net_admin(full_root));

        let unprivileged = "Name:\tdispatch\nCapEff:\t0000000000000000\n";
        assert!(!parse_cap_eff_has_net_admin(unprivileged));

        let other_cap = "Name:\tdispatch\nCapEff:\t0000000000000400\n";
        assert!(!parse_cap_eff_has_net_admin(other_cap));

        let malformed = "Name:\tdispatch\nCapEff:\tnot_hex\n";
        assert!(!parse_cap_eff_has_net_admin(malformed));
    }
}
