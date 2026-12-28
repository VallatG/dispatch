use std::net::{IpAddr, SocketAddr};

use network_interface::{Addr, NetworkInterface};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpSocket, UdpSocket};
use tracing::instrument;

#[instrument]
pub fn bind_socket(addr: IpAddr, if_index: Option<u32>) -> std::io::Result<TcpSocket> {
    ensure_safe_outbound_if_index(if_index)?;

    let socket = match addr {
        IpAddr::V4(_) => TcpSocket::new_v4()?,
        IpAddr::V6(_) => TcpSocket::new_v6()?,
    };

    socket.set_reuseaddr(true)?;

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        disable_socket_inheritance(socket.as_raw_socket());
    }

    if let Some(idx) = if_index.filter(|&i| i != 0) {
        apply_tcp_unicast_if(&socket, addr, idx)?;
    }

    socket.bind((addr, 0).into())?;

    Ok(socket)
}

#[instrument]
pub fn bind_udp_socket(addr: IpAddr, if_index: Option<u32>) -> std::io::Result<UdpSocket> {
    ensure_safe_outbound_if_index(if_index)?;

    let domain = match addr {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };

    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        disable_socket_inheritance(socket.as_raw_socket());
    }

    if let Some(idx) = if_index.filter(|&i| i != 0) {
        apply_udp_unicast_if(&socket, addr, idx)?;
    }

    socket.bind(&SocketAddr::new(addr, 0).into())?;

    let std_socket: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_socket)
}

#[cfg(windows)]
pub fn disable_socket_inheritance(raw_socket: u64) {
    use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};

    unsafe {
        let _ = SetHandleInformation(raw_socket as HANDLE, HANDLE_FLAG_INHERIT, 0);
    }
}

#[cfg(windows)]
fn apply_tcp_unicast_if(socket: &TcpSocket, addr: IpAddr, if_index: u32) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    set_windows_unicast_if(socket.as_raw_socket(), addr, if_index);
    Ok(())
}

#[cfg(windows)]
fn apply_udp_unicast_if(socket: &Socket, addr: IpAddr, if_index: u32) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    set_windows_unicast_if(socket.as_raw_socket(), addr, if_index);
    Ok(())
}

#[cfg(windows)]
fn set_windows_unicast_if(raw_socket: u64, addr: IpAddr, if_index: u32) {
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, WSAGetLastError, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF,
        SOCKET,
    };

    // Winsock quirk: IP_UNICAST_IF expects network byte order (big-endian),
    // whereas IPV6_UNICAST_IF expects host byte order (native-endian).
    #[allow(clippy::unnecessary_cast)]
    let (level, optname, bytes) = match addr {
        IpAddr::V4(_) => (
            IPPROTO_IP as i32,
            IP_UNICAST_IF as i32,
            if_index.to_be_bytes(),
        ),
        IpAddr::V6(_) => (
            IPPROTO_IPV6 as i32,
            IPV6_UNICAST_IF as i32,
            if_index.to_ne_bytes(),
        ),
    };

    let res = unsafe {
        setsockopt(
            raw_socket as SOCKET,
            level,
            optname,
            bytes.as_ptr(),
            bytes.len() as i32,
        )
    };

    if res != 0 {
        let wsa_err = unsafe { WSAGetLastError() };
        tracing::debug!(
            "setsockopt unicast interface binding failed for {} (if_index={}): WSA error {}",
            addr,
            if_index,
            wsa_err
        );
    }
}

#[cfg(unix)]
fn apply_tcp_unicast_if(socket: &TcpSocket, addr: IpAddr, if_index: u32) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    set_unix_unicast_if(socket.as_raw_fd(), addr, if_index)
}

#[cfg(unix)]
fn apply_udp_unicast_if(socket: &Socket, addr: IpAddr, if_index: u32) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    set_unix_unicast_if(socket.as_raw_fd(), addr, if_index)
}

#[cfg(target_os = "linux")]
fn set_unix_unicast_if(
    fd: std::os::unix::io::RawFd,
    addr: IpAddr,
    if_index: u32,
) -> std::io::Result<()> {
    // SO_BINDTOIFINDEX (Linux 5.7+)
    const SO_BINDTOIFINDEX: libc::c_int = 62;
    let tun_active = crate::tun::active_tun_if_index() != 0;

    let idx: libc::c_uint = if_index;
    let res = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_BINDTOIFINDEX,
            (&idx as *const libc::c_uint).cast(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if res != 0 {
        let err = std::io::Error::last_os_error();
        if tun_active {
            tracing::warn!(
                "SO_BINDTOIFINDEX failed while TUN mode is active for {} (if_index={}): {}",
                addr,
                if_index,
                err
            );
            return Err(err);
        }
        tracing::debug!(
            "SO_BINDTOIFINDEX failed for {} (if_index={}): {}",
            addr,
            if_index,
            err
        );
    }

    if tun_active {
        let mark: libc::c_uint = crate::tun::LINUX_TUN_FWMARK;
        let mark_res = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const libc::c_uint).cast(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        };
        if mark_res != 0 {
            let err = std::io::Error::last_os_error();
            tracing::warn!(
                "SO_MARK failed while TUN mode is active for {} (if_index={}): {}",
                addr,
                if_index,
                err
            );
            return Err(err);
        }
    }

    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn set_unix_unicast_if(
    fd: std::os::unix::io::RawFd,
    addr: IpAddr,
    if_index: u32,
) -> std::io::Result<()> {
    const IP_BOUND_IF: libc::c_int = 25;
    const IPV6_BOUND_IF: libc::c_int = 125;

    let (level, optname) = match addr {
        IpAddr::V4(_) => (libc::IPPROTO_IP, IP_BOUND_IF),
        IpAddr::V6(_) => (libc::IPPROTO_IPV6, IPV6_BOUND_IF),
    };
    let idx: libc::c_uint = if_index;
    let res = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (&idx as *const libc::c_uint).cast(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if res != 0 {
        let err = std::io::Error::last_os_error();
        tracing::debug!(
            "IP_BOUND_IF/IPV6_BOUND_IF failed for {} (if_index={}): {}",
            addr,
            if_index,
            err
        );
    }
    Ok(())
}

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "macos", target_os = "ios"))
))]
fn set_unix_unicast_if(
    _fd: std::os::unix::io::RawFd,
    _addr: IpAddr,
    _if_index: u32,
) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn apply_tcp_unicast_if(_socket: &TcpSocket, _addr: IpAddr, _if_index: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn apply_udp_unicast_if(_socket: &Socket, _addr: IpAddr, _if_index: u32) -> std::io::Result<()> {
    Ok(())
}

pub fn is_dispatch_tun_interface(iface: &NetworkInterface) -> bool {
    if iface
        .name
        .eq_ignore_ascii_case(crate::tun::TUN_ADAPTER_NAME)
    {
        return true;
    }
    let tun_idx = crate::tun::active_tun_if_index();
    if tun_idx != 0 && iface.index == tun_idx {
        return true;
    }
    iface.addr.iter().any(|addr| match addr.ip() {
        IpAddr::V4(v4) => crate::tun::is_tun_ipv4(v4),
        IpAddr::V6(_) => false,
    })
}

fn ensure_safe_outbound_if_index(if_index: Option<u32>) -> std::io::Result<()> {
    let tun_idx = crate::tun::active_tun_if_index();
    if tun_idx == 0 {
        return Ok(());
    }
    match if_index {
        Some(idx) if idx != 0 && idx != tun_idx => Ok(()),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing to bind outbound socket without a physical interface while TUN mode is active",
        )),
    }
}

pub fn find_interface_index(ip: IpAddr, interfaces: &[NetworkInterface]) -> Option<u32> {
    interfaces
        .iter()
        .find(|iface| iface.addr.iter().any(|addr| addr.ip() == ip))
        .map(|iface| iface.index)
        .filter(|&idx| idx != 0)
}

fn can_bind_local_ip(addr: IpAddr) -> bool {
    let Ok(socket) = (match addr {
        IpAddr::V4(_) => TcpSocket::new_v4(),
        IpAddr::V6(_) => TcpSocket::new_v6(),
    }) else {
        return false;
    };

    if socket.set_reuseaddr(true).is_err() {
        return false;
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        disable_socket_inheritance(socket.as_raw_socket());
    }

    socket.bind((addr, 0).into()).is_ok()
}

pub fn get_valid_addresses(addresses: &[Addr]) -> Vec<IpAddr> {
    addresses
        .iter()
        .map(|addr| addr.ip())
        .filter(|addr| !is_local_address(addr))
        .filter(|addr| can_bind_local_ip(*addr))
        .collect()
}

fn is_local_address(addr: &IpAddr) -> bool {
    if addr.is_loopback() {
        return true;
    }

    match addr {
        IpAddr::V4(ip) => {
            if ip.is_link_local() {
                return true;
            }
        }
        IpAddr::V6(ip) => {
            // Check for link-local (fe80::/10)
            if ip.segments()[0] & 0xffc0 == 0xfe80 {
                return true;
            }
        }
    }

    false
}

#[cfg(windows)]
mod change_watcher {
    use std::{ffi::c_void, ptr, sync::Arc};

    use tokio::sync::Notify;
    use windows_sys::Win32::{
        Foundation::{HANDLE, NO_ERROR},
        NetworkManagement::IpHelper::{
            CancelMibChangeNotify2, NotifyIpInterfaceChange, NotifyUnicastIpAddressChange,
            MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
        },
        Networking::WinSock::AF_UNSPEC,
    };

    pub struct NetworkChangeWatcher {
        iface_handle: HANDLE,
        addr_handle: HANDLE,
        ctx_ptr: *mut Arc<Notify>,
    }

    // Win32 MIB notification handles can be canceled from any thread, and Arc<Notify> is Send+Sync.
    unsafe impl Send for NetworkChangeWatcher {}

    unsafe extern "system" fn iface_change_cb(
        callercontext: *const c_void,
        row: *const MIB_IPINTERFACE_ROW,
        _notificationtype: MIB_NOTIFICATION_TYPE,
    ) {
        if !row.is_null() {
            let tun_idx = crate::tun::active_tun_if_index();
            if tun_idx != 0 && (*row).InterfaceIndex == tun_idx {
                return;
            }
        }
        if !callercontext.is_null() {
            let notify = &*(callercontext as *const Arc<Notify>);
            notify.notify_one();
        }
    }

    unsafe extern "system" fn addr_change_cb(
        callercontext: *const c_void,
        row: *const MIB_UNICASTIPADDRESS_ROW,
        _notificationtype: MIB_NOTIFICATION_TYPE,
    ) {
        if !row.is_null() {
            let tun_idx = crate::tun::active_tun_if_index();
            if tun_idx != 0 && (*row).InterfaceIndex == tun_idx {
                return;
            }
        }
        if !callercontext.is_null() {
            let notify = &*(callercontext as *const Arc<Notify>);
            notify.notify_one();
        }
    }

    impl NetworkChangeWatcher {
        pub fn start() -> std::io::Result<(Self, Arc<Notify>)> {
            let notify = Arc::new(Notify::new());
            let ctx_ptr = Box::into_raw(Box::new(Arc::clone(&notify)));

            let mut iface_handle: HANDLE = ptr::null_mut();
            let res_if = unsafe {
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(iface_change_cb),
                    ctx_ptr.cast(),
                    0,
                    &mut iface_handle,
                )
            };
            if res_if != NO_ERROR {
                unsafe {
                    drop(Box::from_raw(ctx_ptr));
                }
                return Err(std::io::Error::from_raw_os_error(res_if as i32));
            }

            let mut addr_handle: HANDLE = ptr::null_mut();
            let res_addr = unsafe {
                NotifyUnicastIpAddressChange(
                    AF_UNSPEC,
                    Some(addr_change_cb),
                    ctx_ptr.cast(),
                    0,
                    &mut addr_handle,
                )
            };
            if res_addr != NO_ERROR {
                unsafe {
                    CancelMibChangeNotify2(iface_handle);
                    drop(Box::from_raw(ctx_ptr));
                }
                return Err(std::io::Error::from_raw_os_error(res_addr as i32));
            }

            Ok((
                Self {
                    iface_handle,
                    addr_handle,
                    ctx_ptr,
                },
                notify,
            ))
        }
    }

    impl Drop for NetworkChangeWatcher {
        fn drop(&mut self) {
            unsafe {
                // Cancel notifications first: CancelMibChangeNotify2 waits for any in-flight callback.
                if !self.iface_handle.is_null() {
                    CancelMibChangeNotify2(self.iface_handle);
                    self.iface_handle = ptr::null_mut();
                }
                if !self.addr_handle.is_null() {
                    CancelMibChangeNotify2(self.addr_handle);
                    self.addr_handle = ptr::null_mut();
                }
                if !self.ctx_ptr.is_null() {
                    drop(Box::from_raw(self.ctx_ptr));
                    self.ctx_ptr = ptr::null_mut();
                }
            }
        }
    }
}

#[cfg(windows)]
pub use change_watcher::NetworkChangeWatcher;

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn windows_network_change_watcher_starts_and_drops_cleanly() {
        let (watcher, _notify) = NetworkChangeWatcher::start().expect("failed to start watcher");
        drop(watcher);
    }
}
