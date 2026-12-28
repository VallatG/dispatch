use std::net::SocketAddr;

pub async fn identify_client_source_async(
    client_addr: SocketAddr,
    proxy_addr: SocketAddr,
) -> String {
    #[cfg(windows)]
    {
        identify_client_source(client_addr, proxy_addr)
    }

    #[cfg(not(windows))]
    {
        tokio::task::spawn_blocking(move || identify_client_source(client_addr, proxy_addr))
            .await
            .unwrap_or_else(|_| client_addr.ip().to_string())
    }
}

pub fn identify_client_source(client_addr: SocketAddr, proxy_addr: SocketAddr) -> String {
    if !client_addr.ip().is_loopback() {
        return client_addr.ip().to_string();
    }

    #[cfg(windows)]
    {
        if let Some(pid) = find_owning_pid(client_addr, proxy_addr) {
            if let Some(name) = get_process_exe_name(pid) {
                return name;
            }
            return format!("pid:{pid}");
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(name) = identify_linux_source(client_addr, proxy_addr) {
            return name;
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(name) = identify_macos_source(client_addr, proxy_addr) {
            return name;
        }
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let _ = proxy_addr;

    client_addr.ip().to_string()
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn socket_addrs_match(a: SocketAddr, b: SocketAddr) -> bool {
    if a == b {
        return true;
    }
    if a.port() != b.port() {
        return false;
    }
    match (a.ip(), b.ip()) {
        (std::net::IpAddr::V6(v6), std::net::IpAddr::V4(v4))
        | (std::net::IpAddr::V4(v4), std::net::IpAddr::V6(v6)) => v6.to_ipv4_mapped() == Some(v4),
        _ => false,
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_net_tcp_v4(
    content: &str,
    client: std::net::SocketAddrV4,
    proxy: std::net::SocketAddrV4,
) -> Option<u64> {
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let (Some(local), Some(rem)) = (parse_proc_addr_v4(cols[1]), parse_proc_addr_v4(cols[2]))
        else {
            continue;
        };
        if local == client && rem == proxy {
            if let Ok(inode) = cols[9].parse::<u64>() {
                if inode > 0 {
                    return Some(inode);
                }
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_addr_v4(token: &str) -> Option<std::net::SocketAddrV4> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    if ip_hex.len() != 8 || port_hex.len() != 4 {
        return None;
    }
    let raw_ip = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::from(raw_ip.to_ne_bytes()),
        port,
    ))
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_net_tcp_v6(content: &str, client: SocketAddr, proxy: SocketAddr) -> Option<u64> {
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let (Some(local), Some(rem)) = (parse_proc_addr_v6(cols[1]), parse_proc_addr_v6(cols[2]))
        else {
            continue;
        };
        if socket_addrs_match(SocketAddr::V6(local), client)
            && socket_addrs_match(SocketAddr::V6(rem), proxy)
        {
            if let Ok(inode) = cols[9].parse::<u64>() {
                if inode > 0 {
                    return Some(inode);
                }
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_addr_v6(token: &str) -> Option<std::net::SocketAddrV6> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    if ip_hex.len() != 32 || port_hex.len() != 4 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
    }
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some(std::net::SocketAddrV6::new(
        std::net::Ipv6Addr::from(bytes),
        port,
        0,
        0,
    ))
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_net_udp_v4(content: &str, local: std::net::SocketAddrV4) -> Option<u64> {
    let mut wildcard_inode = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some(entry_local) = parse_proc_addr_v4(cols[1]) else {
            continue;
        };
        if entry_local.port() != local.port() {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        if entry_local.ip() == local.ip() {
            return Some(inode);
        }
        if entry_local.ip().is_unspecified() && wildcard_inode.is_none() {
            wildcard_inode = Some(inode);
        }
    }
    wildcard_inode
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_net_udp_v6(content: &str, local: SocketAddr) -> Option<u64> {
    let mut wildcard_inode = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some(entry_local) = parse_proc_addr_v6(cols[1]) else {
            continue;
        };
        if entry_local.port() != local.port() {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        if socket_addrs_match(SocketAddr::V6(entry_local), local) {
            return Some(inode);
        }
        let ip = entry_local.ip();
        let is_any_mapped = ip.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified());
        if (ip.is_unspecified() || is_any_mapped) && wildcard_inode.is_none() {
            wildcard_inode = Some(inode);
        }
    }
    wildcard_inode
}

#[cfg(any(target_os = "linux", test))]
fn clean_linux_exe_name(raw_name: &str) -> Option<String> {
    let cleaned = raw_name
        .strip_suffix(" (deleted)")
        .unwrap_or(raw_name)
        .trim();
    (!cleaned.is_empty()).then(|| cleaned.to_string())
}

#[cfg(target_os = "linux")]
fn find_linux_tcp_inode(client_addr: SocketAddr, proxy_addr: SocketAddr) -> Option<u64> {
    match (client_addr, proxy_addr) {
        (SocketAddr::V4(client), SocketAddr::V4(proxy)) => std::fs::read_to_string("/proc/net/tcp")
            .ok()
            .and_then(|c| parse_proc_net_tcp_v4(&c, client, proxy))
            .or_else(|| {
                std::fs::read_to_string("/proc/net/tcp6")
                    .ok()
                    .and_then(|c| parse_proc_net_tcp_v6(&c, client_addr, proxy_addr))
            }),
        (SocketAddr::V6(_), SocketAddr::V6(_)) => std::fs::read_to_string("/proc/net/tcp6")
            .ok()
            .and_then(|c| parse_proc_net_tcp_v6(&c, client_addr, proxy_addr)),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn find_linux_udp_inode(local_addr: SocketAddr) -> Option<u64> {
    match local_addr {
        SocketAddr::V4(local) => std::fs::read_to_string("/proc/net/udp")
            .ok()
            .and_then(|c| parse_proc_net_udp_v4(&c, local))
            .or_else(|| {
                std::fs::read_to_string("/proc/net/udp6")
                    .ok()
                    .and_then(|c| parse_proc_net_udp_v6(&c, local_addr))
            }),
        SocketAddr::V6(_) => std::fs::read_to_string("/proc/net/udp6")
            .ok()
            .and_then(|c| parse_proc_net_udp_v6(&c, local_addr)),
    }
}

#[cfg(target_os = "linux")]
fn find_linux_pid_and_name_by_inode(inode: u64) -> Option<(u32, String)> {
    let target_link = format!("socket:[{inode}]");
    let entries = std::fs::read_dir("/proc").ok()?;

    for entry in entries.flatten() {
        let pid_str = entry.file_name();
        let Some(pid) = pid_str.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(fd_dir) else {
            continue;
        };
        let mut matched = false;
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path()) {
                if link.to_string_lossy() == target_link {
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            continue;
        }

        if let Ok(exe_path) = std::fs::read_link(entry.path().join("exe")) {
            if let Some(name) = exe_path
                .file_name()
                .and_then(|n| clean_linux_exe_name(&n.to_string_lossy()))
            {
                return Some((pid, name));
            }
        }
        if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
            let trimmed = comm.trim();
            if !trimmed.is_empty() {
                return Some((pid, trimmed.to_string()));
            }
        }
        return Some((pid, format!("pid:{pid}")));
    }

    None
}

#[cfg(target_os = "linux")]
fn identify_linux_source(client_addr: SocketAddr, proxy_addr: SocketAddr) -> Option<String> {
    let inode = find_linux_tcp_inode(client_addr, proxy_addr)?;
    find_linux_pid_and_name_by_inode(inode).map(|(_, name)| name)
}

#[cfg(any(windows, target_os = "linux"))]
pub async fn identify_tun_tcp_process_async(
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
) -> (Option<u32>, String) {
    #[cfg(windows)]
    {
        identify_tun_tcp_process(local_addr, remote_addr)
    }
    #[cfg(target_os = "linux")]
    {
        tokio::task::spawn_blocking(move || identify_tun_tcp_process(local_addr, remote_addr))
            .await
            .unwrap_or_else(|_| (None, local_addr.ip().to_string()))
    }
}

#[cfg(any(windows, target_os = "linux"))]
pub async fn identify_tun_udp_process_async(local_addr: SocketAddr) -> (Option<u32>, String) {
    #[cfg(windows)]
    {
        identify_tun_udp_process(local_addr)
    }
    #[cfg(target_os = "linux")]
    {
        tokio::task::spawn_blocking(move || identify_tun_udp_process(local_addr))
            .await
            .unwrap_or_else(|_| (None, local_addr.ip().to_string()))
    }
}

#[cfg(target_os = "linux")]
pub fn identify_tun_tcp_process(
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
) -> (Option<u32>, String) {
    if let Some(inode) = find_linux_tcp_inode(local_addr, remote_addr) {
        if let Some((pid, name)) = find_linux_pid_and_name_by_inode(inode) {
            return (Some(pid), name);
        }
    }
    (None, local_addr.ip().to_string())
}

#[cfg(target_os = "linux")]
pub fn identify_tun_udp_process(local_addr: SocketAddr) -> (Option<u32>, String) {
    if let Some(inode) = find_linux_udp_inode(local_addr) {
        if let Some((pid, name)) = find_linux_pid_and_name_by_inode(inode) {
            return (Some(pid), name);
        }
    }
    (None, local_addr.ip().to_string())
}

#[cfg(any(target_os = "macos", test))]
fn decode_lsof_escapes(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'\\' {
                out.push(b'\\');
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'x' && i + 3 < bytes.len() {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 2]), hex_nibble(bytes[i + 3])) {
                    out.push((hi << 4) | lo);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(any(target_os = "macos", test))]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_lsof_tcp_output(
    output: &str,
    client_addr: SocketAddr,
    proxy_addr: SocketAddr,
) -> Option<String> {
    let mut current_pid: Option<u32> = None;
    let mut current_cmd: Option<String> = None;

    for line in output.lines() {
        if let Some(pid_str) = line.strip_prefix('p') {
            current_pid = pid_str.trim().parse::<u32>().ok();
            current_cmd = None;
        } else if let Some(cmd_raw) = line.strip_prefix('c') {
            let decoded = decode_lsof_escapes(cmd_raw);
            let trimmed = decoded.trim();
            current_cmd = (!trimmed.is_empty()).then(|| trimmed.to_string());
        } else if let Some(name) = line.strip_prefix('n') {
            let endpoint_pair = name.split_whitespace().next().unwrap_or("");
            let Some((local_str, remote_str)) = endpoint_pair.split_once("->") else {
                continue;
            };
            let (Ok(local), Ok(remote)) = (
                local_str.parse::<SocketAddr>(),
                remote_str.parse::<SocketAddr>(),
            ) else {
                continue;
            };
            if socket_addrs_match(local, client_addr) && socket_addrs_match(remote, proxy_addr) {
                if let Some(cmd) = current_cmd {
                    return Some(cmd);
                }
                if let Some(pid) = current_pid {
                    return Some(format!("pid:{pid}"));
                }
                return None;
            }
        }
    }

    None
}

#[cfg(target_os = "macos")]
fn identify_macos_source(client_addr: SocketAddr, proxy_addr: SocketAddr) -> Option<String> {
    use std::{io::ErrorKind, process::Command};

    let port_arg = format!("-iTCP:{}", client_addr.port());
    let args = ["-n", "-P", "-F", "pcn", &port_arg];
    let output = match Command::new("/usr/sbin/lsof").args(args).output() {
        Ok(out) => out,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            Command::new("lsof").args(args).output().ok()?
        }
        Err(_) => return None,
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_lsof_tcp_output(&stdout, client_addr, proxy_addr)
}

#[cfg(windows)]
fn find_owning_pid(client_addr: SocketAddr, proxy_addr: SocketAddr) -> Option<u32> {
    match (client_addr, proxy_addr) {
        (SocketAddr::V4(client), SocketAddr::V4(proxy)) => find_owning_pid_v4(client, proxy),
        (SocketAddr::V6(client), SocketAddr::V6(proxy)) => find_owning_pid_v6(client, proxy),
        _ => None,
    }
}

#[cfg(windows)]
fn port_from_mib(dw_port: u32) -> u16 {
    u16::from_be((dw_port & 0xFFFF) as u16)
}

#[cfg(windows)]
fn find_owning_pid_v4(
    client: std::net::SocketAddrV4,
    proxy: std::net::SocketAddrV4,
) -> Option<u32> {
    use std::{net::Ipv4Addr, ptr};
    use windows_sys::Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
        },
        Networking::WinSock::AF_INET,
    };

    let mut size: u32 = 0;
    let mut buffer: Vec<u64> = Vec::new();

    for _ in 0..3 {
        let res = unsafe {
            GetExtendedTcpTable(
                if buffer.is_empty() {
                    ptr::null_mut()
                } else {
                    buffer.as_mut_ptr().cast()
                },
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };

        if res == ERROR_INSUFFICIENT_BUFFER {
            buffer.resize((size as usize).div_ceil(std::mem::size_of::<u64>()), 0);
            continue;
        }
        if res != NO_ERROR || buffer.is_empty() {
            return None;
        }

        let buf_bytes = buffer.len() * std::mem::size_of::<u64>();
        if buf_bytes < std::mem::size_of::<u32>() {
            return None;
        }
        let table_ptr = buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        let num_entries = unsafe { ptr::addr_of!((*table_ptr).dwNumEntries).read_unaligned() };
        let rows_ptr = unsafe { ptr::addr_of!((*table_ptr).table).cast::<MIB_TCPROW_OWNER_PID>() };
        let rows_offset = (rows_ptr as usize).saturating_sub(buffer.as_ptr() as usize);
        let required = (num_entries as usize)
            .checked_mul(std::mem::size_of::<MIB_TCPROW_OWNER_PID>())
            .and_then(|n| n.checked_add(rows_offset));
        if required.is_none_or(|r| r > buf_bytes) {
            return None;
        }
        let rows = unsafe { std::slice::from_raw_parts(rows_ptr, num_entries as usize) };

        let target_local_ip = *client.ip();
        let target_local_port = client.port();
        let target_remote_ip = *proxy.ip();
        let target_remote_port = proxy.port();

        for row in rows {
            let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            let local_port = port_from_mib(row.dwLocalPort);
            let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            let remote_port = port_from_mib(row.dwRemotePort);

            if local_ip == target_local_ip
                && local_port == target_local_port
                && remote_ip == target_remote_ip
                && remote_port == target_remote_port
            {
                return Some(row.dwOwningPid);
            }
        }
        return None;
    }

    None
}

#[cfg(windows)]
fn find_owning_pid_v6(
    client: std::net::SocketAddrV6,
    proxy: std::net::SocketAddrV6,
) -> Option<u32> {
    use std::{net::Ipv6Addr, ptr};
    use windows_sys::Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
        },
        Networking::WinSock::AF_INET6,
    };

    let mut size: u32 = 0;
    let mut buffer: Vec<u64> = Vec::new();

    for _ in 0..3 {
        let res = unsafe {
            GetExtendedTcpTable(
                if buffer.is_empty() {
                    ptr::null_mut()
                } else {
                    buffer.as_mut_ptr().cast()
                },
                &mut size,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };

        if res == ERROR_INSUFFICIENT_BUFFER {
            buffer.resize((size as usize).div_ceil(std::mem::size_of::<u64>()), 0);
            continue;
        }
        if res != NO_ERROR || buffer.is_empty() {
            return None;
        }

        let buf_bytes = buffer.len() * std::mem::size_of::<u64>();
        if buf_bytes < std::mem::size_of::<u32>() {
            return None;
        }
        let table_ptr = buffer.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
        let num_entries = unsafe { ptr::addr_of!((*table_ptr).dwNumEntries).read_unaligned() };
        let rows_ptr = unsafe { ptr::addr_of!((*table_ptr).table).cast::<MIB_TCP6ROW_OWNER_PID>() };
        let rows_offset = (rows_ptr as usize).saturating_sub(buffer.as_ptr() as usize);
        let required = (num_entries as usize)
            .checked_mul(std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>())
            .and_then(|n| n.checked_add(rows_offset));
        if required.is_none_or(|r| r > buf_bytes) {
            return None;
        }
        let rows = unsafe { std::slice::from_raw_parts(rows_ptr, num_entries as usize) };

        let target_local_ip = *client.ip();
        let target_local_port = client.port();
        let target_remote_ip = *proxy.ip();
        let target_remote_port = proxy.port();

        for row in rows {
            let local_ip = Ipv6Addr::from(row.ucLocalAddr);
            let local_port = port_from_mib(row.dwLocalPort);
            let remote_ip = Ipv6Addr::from(row.ucRemoteAddr);
            let remote_port = port_from_mib(row.dwRemotePort);

            if local_ip == target_local_ip
                && local_port == target_local_port
                && remote_ip == target_remote_ip
                && remote_port == target_remote_port
            {
                return Some(row.dwOwningPid);
            }
        }
        return None;
    }

    None
}

#[cfg(windows)]
pub fn identify_tun_tcp_process(
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
) -> (Option<u32>, String) {
    if let Some(pid) = find_owning_pid(local_addr, remote_addr) {
        let name = get_process_exe_name(pid).unwrap_or_else(|| format!("pid:{pid}"));
        return (Some(pid), name);
    }
    (None, local_addr.ip().to_string())
}

#[cfg(windows)]
pub fn identify_tun_udp_process(local_addr: SocketAddr) -> (Option<u32>, String) {
    if let Some(pid) = find_owning_udp_pid(local_addr) {
        let name = get_process_exe_name(pid).unwrap_or_else(|| format!("pid:{pid}"));
        return (Some(pid), name);
    }
    (None, local_addr.ip().to_string())
}

#[cfg(windows)]
fn find_owning_udp_pid(local_addr: SocketAddr) -> Option<u32> {
    match local_addr {
        SocketAddr::V4(v4) => find_owning_udp_pid_v4(v4),
        SocketAddr::V6(v6) => find_owning_udp_pid_v6(v6),
    }
}

#[cfg(windows)]
fn find_owning_udp_pid_v4(local: std::net::SocketAddrV4) -> Option<u32> {
    use std::{net::Ipv4Addr, ptr};
    use windows_sys::Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
        NetworkManagement::IpHelper::{
            GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
        },
        Networking::WinSock::AF_INET,
    };

    let mut size: u32 = 0;
    let mut buffer: Vec<u64> = Vec::new();

    for _ in 0..3 {
        let res = unsafe {
            GetExtendedUdpTable(
                if buffer.is_empty() {
                    ptr::null_mut()
                } else {
                    buffer.as_mut_ptr().cast()
                },
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };

        if res == ERROR_INSUFFICIENT_BUFFER {
            buffer.resize((size as usize).div_ceil(std::mem::size_of::<u64>()), 0);
            continue;
        }
        if res != NO_ERROR || buffer.is_empty() {
            return None;
        }

        let buf_bytes = buffer.len() * std::mem::size_of::<u64>();
        if buf_bytes < std::mem::size_of::<u32>() {
            return None;
        }
        let table_ptr = buffer.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
        let num_entries = unsafe { ptr::addr_of!((*table_ptr).dwNumEntries).read_unaligned() };
        let rows_ptr = unsafe { ptr::addr_of!((*table_ptr).table).cast::<MIB_UDPROW_OWNER_PID>() };
        let rows_offset = (rows_ptr as usize).saturating_sub(buffer.as_ptr() as usize);
        let required = (num_entries as usize)
            .checked_mul(std::mem::size_of::<MIB_UDPROW_OWNER_PID>())
            .and_then(|n| n.checked_add(rows_offset));
        if required.is_none_or(|r| r > buf_bytes) {
            return None;
        }
        let rows = unsafe { std::slice::from_raw_parts(rows_ptr, num_entries as usize) };

        let target_ip = *local.ip();
        let target_port = local.port();
        let mut wildcard_pid = None;

        for row in rows {
            let local_port = port_from_mib(row.dwLocalPort);
            if local_port != target_port {
                continue;
            }
            let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            if local_ip == target_ip {
                return Some(row.dwOwningPid);
            }
            if local_ip.is_unspecified() && wildcard_pid.is_none() {
                wildcard_pid = Some(row.dwOwningPid);
            }
        }
        return wildcard_pid;
    }

    None
}

#[cfg(windows)]
fn find_owning_udp_pid_v6(local: std::net::SocketAddrV6) -> Option<u32> {
    use std::{net::Ipv6Addr, ptr};
    use windows_sys::Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
        NetworkManagement::IpHelper::{
            GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
            UDP_TABLE_OWNER_PID,
        },
        Networking::WinSock::AF_INET6,
    };

    let mut size: u32 = 0;
    let mut buffer: Vec<u64> = Vec::new();

    for _ in 0..3 {
        let res = unsafe {
            GetExtendedUdpTable(
                if buffer.is_empty() {
                    ptr::null_mut()
                } else {
                    buffer.as_mut_ptr().cast()
                },
                &mut size,
                0,
                AF_INET6 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };

        if res == ERROR_INSUFFICIENT_BUFFER {
            buffer.resize((size as usize).div_ceil(std::mem::size_of::<u64>()), 0);
            continue;
        }
        if res != NO_ERROR || buffer.is_empty() {
            return None;
        }

        let buf_bytes = buffer.len() * std::mem::size_of::<u64>();
        if buf_bytes < std::mem::size_of::<u32>() {
            return None;
        }
        let table_ptr = buffer.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>();
        let num_entries = unsafe { ptr::addr_of!((*table_ptr).dwNumEntries).read_unaligned() };
        let rows_ptr = unsafe { ptr::addr_of!((*table_ptr).table).cast::<MIB_UDP6ROW_OWNER_PID>() };
        let rows_offset = (rows_ptr as usize).saturating_sub(buffer.as_ptr() as usize);
        let required = (num_entries as usize)
            .checked_mul(std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>())
            .and_then(|n| n.checked_add(rows_offset));
        if required.is_none_or(|r| r > buf_bytes) {
            return None;
        }
        let rows = unsafe { std::slice::from_raw_parts(rows_ptr, num_entries as usize) };

        let target_ip = *local.ip();
        let target_port = local.port();
        let mut wildcard_pid = None;

        for row in rows {
            let local_port = port_from_mib(row.dwLocalPort);
            if local_port != target_port {
                continue;
            }
            let local_ip = Ipv6Addr::from(row.ucLocalAddr);
            if local_ip == target_ip {
                return Some(row.dwOwningPid);
            }
            if local_ip.is_unspecified() && wildcard_pid.is_none() {
                wildcard_pid = Some(row.dwOwningPid);
            }
        }
        return wildcard_pid;
    }

    None
}

#[cfg(windows)]
fn get_process_exe_name(pid: u32) -> Option<String> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::Path};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    if pid == 0 {
        return None;
    }

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let _guard = HandleGuard(handle);

    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 || len == 0 {
        return None;
    }

    let path = OsString::from_wide(&buf[..len as usize]);
    let file_name = Path::new(&path).file_name()?;
    Some(file_name.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn identifies_current_process_for_loopback_connection() {
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(proxy_addr).unwrap();
        let (_server, client_addr) = listener.accept().unwrap();

        let source = identify_client_source(client_addr, proxy_addr);
        drop(client);

        assert!(
            source.to_ascii_lowercase().contains("dispatch"),
            "expected current executable name containing 'dispatch', got `{source}`"
        );
    }

    #[test]
    fn linux_proc_net_tcp_v4_and_v6_parsing() {
        let local_v4 = std::net::Ipv4Addr::LOCALHOST;
        let v4_hex = format!("{:08X}", u32::from_ne_bytes(local_v4.octets()));
        let tcp4 = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: {v4_hex}:0438 {v4_hex}:D431 01 00000000:00000000 00:00000000 00000000  1000        0 11111\n\
             1: {v4_hex}:D431 {v4_hex}:0438 01 00000000:00000000 00:00000000 00000000  1000        0 22222\n"
        );
        let client_v4: std::net::SocketAddrV4 = "127.0.0.1:54321".parse().unwrap();
        let proxy_v4: std::net::SocketAddrV4 = "127.0.0.1:1080".parse().unwrap();
        assert_eq!(
            parse_proc_net_tcp_v4(&tcp4, client_v4, proxy_v4),
            Some(22222)
        );

        let encode_v6 = |ip: std::net::Ipv6Addr| -> String {
            let b = ip.octets();
            (0..4)
                .map(|i| {
                    let word =
                        u32::from_ne_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
                    format!("{word:08X}")
                })
                .collect::<String>()
        };
        let lo6_hex = encode_v6(std::net::Ipv6Addr::LOCALHOST);
        let mapped_hex = encode_v6(std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        let tcp6 = format!(
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: {lo6_hex}:D431 {lo6_hex}:0438 01 00000000:00000000 00:00000000 00000000  1000        0 33333\n\
             1: {mapped_hex}:D432 {mapped_hex}:0438 01 00000000:00000000 00:00000000 00000000  1000        0 44444\n"
        );
        assert_eq!(
            parse_proc_net_tcp_v6(
                &tcp6,
                "[::1]:54321".parse().unwrap(),
                "[::1]:1080".parse().unwrap()
            ),
            Some(33333)
        );
        assert_eq!(
            parse_proc_net_tcp_v6(
                &tcp6,
                "127.0.0.1:54322".parse().unwrap(),
                "127.0.0.1:1080".parse().unwrap()
            ),
            Some(44444)
        );
        assert_eq!(
            clean_linux_exe_name("firefox-bin (deleted)").as_deref(),
            Some("firefox-bin")
        );
    }

    #[test]
    fn linux_proc_net_udp_v4_and_v6_parsing() {
        let encode_v4 = |ip: std::net::Ipv4Addr| format!("{:08X}", u32::from_ne_bytes(ip.octets()));
        let tun_ip = std::net::Ipv4Addr::new(198, 18, 0, 1);
        let any_v4 = std::net::Ipv4Addr::UNSPECIFIED;
        let udp4 = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
             0: {}:C001 {}:0000 07 00000000:00000000 00:00000000 00000000  1000        0 55555 2 0 0\n\
             1: {}:C001 {}:0000 07 00000000:00000000 00:00000000 00000000  1000        0 66666 2 0 0\n\
             2: {}:C002 {}:0000 07 00000000:00000000 00:00000000 00000000  1000        0 77777 2 0 0\n",
            encode_v4(any_v4),
            encode_v4(any_v4),
            encode_v4(tun_ip),
            encode_v4(any_v4),
            encode_v4(any_v4),
            encode_v4(any_v4),
        );
        // Prefers exact IP match over wildcard on the same port.
        assert_eq!(
            parse_proc_net_udp_v4(&udp4, "198.18.0.1:49153".parse().unwrap()),
            Some(66666)
        );
        // Falls back to wildcard 0.0.0.0 when no exact IP match exists.
        assert_eq!(
            parse_proc_net_udp_v4(&udp4, "198.18.0.1:49154".parse().unwrap()),
            Some(77777)
        );
        assert_eq!(
            parse_proc_net_udp_v4(&udp4, "198.18.0.1:50000".parse().unwrap()),
            None
        );

        let encode_v6 = |ip: std::net::Ipv6Addr| -> String {
            let b = ip.octets();
            (0..4)
                .map(|i| {
                    let word =
                        u32::from_ne_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
                    format!("{word:08X}")
                })
                .collect::<String>()
        };
        let tun6: std::net::Ipv6Addr = "fd00:d15c::1".parse().unwrap();
        let any6 = std::net::Ipv6Addr::UNSPECIFIED;
        let any6_mapped = std::net::Ipv4Addr::UNSPECIFIED.to_ipv6_mapped();
        let udp6 = format!(
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
             0: {}:C001 {}:0000 07 00000000:00000000 00:00000000 00000000  1000        0 88888 2 0 0\n\
             1: {}:C001 {}:0000 07 00000000:00000000 00:00000000 00000000  1000        0 99999 2 0 0\n\
             2: {}:C003 {}:0000 07 00000000:00000000 00:00000000 00000000  1000        0 12345 2 0 0\n",
            encode_v6(any6),
            encode_v6(any6),
            encode_v6(tun6),
            encode_v6(any6),
            encode_v6(any6_mapped),
            encode_v6(any6),
        );
        assert_eq!(
            parse_proc_net_udp_v6(&udp6, "[fd00:d15c::1]:49153".parse().unwrap()),
            Some(99999)
        );
        assert_eq!(
            parse_proc_net_udp_v6(&udp6, "[fd00:d15c::2]:49153".parse().unwrap()),
            Some(88888)
        );
        assert_eq!(
            parse_proc_net_udp_v6(&udp6, "198.18.0.1:49155".parse().unwrap()),
            Some(12345)
        );
    }

    #[test]
    fn macos_lsof_output_parsing() {
        let sample = "\
p1000\n\
cdispatch\n\
n127.0.0.1:1080->127.0.0.1:54321 (ESTABLISHED)\n\
p2000\n\
cGoogle\\x20Chrome\n\
n127.0.0.1:54321->127.0.0.1:1080 (ESTABLISHED)\n\
p3000\n\
cSafari\n\
n[::1]:54322->[::1]:1080\n\
p4242\n\
n127.0.0.1:54323->127.0.0.1:1080\n";

        assert_eq!(
            parse_lsof_tcp_output(
                sample,
                "127.0.0.1:54321".parse().unwrap(),
                "127.0.0.1:1080".parse().unwrap()
            )
            .as_deref(),
            Some("Google Chrome")
        );
        assert_eq!(
            parse_lsof_tcp_output(
                sample,
                "[::1]:54322".parse().unwrap(),
                "[::1]:1080".parse().unwrap()
            )
            .as_deref(),
            Some("Safari")
        );
        assert_eq!(
            parse_lsof_tcp_output(
                sample,
                "127.0.0.1:54323".parse().unwrap(),
                "127.0.0.1:1080".parse().unwrap()
            )
            .as_deref(),
            Some("pid:4242")
        );
    }
}
