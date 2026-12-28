use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
    ptr,
    sync::Arc,
};

use eyre::{eyre, Result};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_OBJECT_ALREADY_EXISTS, HANDLE, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceLuidToIndex, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
            DeleteIpForwardEntry2, GetIpInterfaceEntry, InitializeIpForwardEntry,
            InitializeUnicastIpAddressEntry, SetIpInterfaceEntry, MIB_IPFORWARD_ROW2,
            MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
    System::Threading::{GetCurrentProcess, OpenProcessToken},
    UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
};

use super::{
    clear_active_tun_identity, set_active_tun_identity, should_capture_ip_packet, TunDevice,
    TunPacketReader, TunPacketWriter, TUN_ADAPTER_NAME,
};

// Deterministic GUID so Windows reuses the same virtual adapter instead of creating "Dispatch 2", etc.
const DISPATCH_ADAPTER_GUID: u128 = 0xD15A_7C40_4B12_4E91_9F03_0000_0000_0001;
const TUN_ROUTE_METRIC: u32 = 5;

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn relaunch_elevated(enable_tun: bool) -> Result<()> {
    let exe = std::env::current_exe()
        .map_err(|err| eyre!("Failed to locate current executable: {err}"))?;
    let exe_wide = to_wide_null(&exe.to_string_lossy());
    let verb_wide = to_wide_null("runas");

    let args_str = if enable_tun { "start --tun" } else { "" };
    let args_wide = to_wide_null(args_str);

    let res = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb_wide.as_ptr(),
            exe_wide.as_ptr(),
            if args_str.is_empty() {
                ptr::null()
            } else {
                args_wide.as_ptr()
            },
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res as isize) <= 32 {
        return Err(eyre!(
            "Administrator launch was cancelled or failed (ShellExecuteW code {})",
            res as isize
        ));
    }
    Ok(())
}

pub struct WintunDevice {
    pub session: Arc<wintun::Session>,
    _adapter: Arc<wintun::Adapter>,
    created_routes: Vec<MIB_IPFORWARD_ROW2>,
    #[allow(dead_code)]
    pub if_index: u32,
}

impl WintunDevice {
    pub fn create(
        dll_path: &Path,
        ipv4: Ipv4Addr,
        ipv4_prefix: u8,
        ipv6: Option<(Ipv6Addr, u8)>,
        mtu: u16,
    ) -> Result<Self> {
        let wintun = unsafe { wintun::load_from_path(dll_path) }.map_err(|err| {
            eyre!(
                "Failed to load wintun.dll from `{}`: {err}",
                dll_path.display()
            )
        })?;

        let adapter = match wintun::Adapter::create(
            &wintun,
            TUN_ADAPTER_NAME,
            TUN_ADAPTER_NAME,
            Some(DISPATCH_ADAPTER_GUID),
        ) {
            Ok(a) => a,
            Err(create_err) => wintun::Adapter::open(&wintun, TUN_ADAPTER_NAME).map_err(|_| {
                eyre!("Failed to create Wintun adapter `{TUN_ADAPTER_NAME}`: {create_err}")
            })?,
        };

        let raw_luid = adapter.get_luid();
        let luid = NET_LUID_LH {
            Value: unsafe { raw_luid.Value },
        };

        let mut if_index: u32 = 0;
        let idx_status = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut if_index) };
        if idx_status != NO_ERROR || if_index == 0 {
            return Err(eyre!(
                "Failed to resolve interface index for Wintun adapter (Win32 error {idx_status})"
            ));
        }

        // Register identity immediately so NetworkChangeWatcher and interface listings ignore it.
        set_active_tun_identity(if_index, ipv4, ipv4_prefix);

        let mut created_routes: Vec<MIB_IPFORWARD_ROW2> = Vec::new();
        let setup_res = (|| -> Result<()> {
            add_ipv4_address(luid, ipv4, ipv4_prefix)?;
            configure_interface_metrics_and_mtu(luid, AF_INET, mtu)?;

            // Crash-safe split-default routes (never deletes Windows' existing 0.0.0.0/0 route).
            for (dest, prefix) in [
                (Ipv4Addr::new(0, 0, 0, 0), 1u8),
                (Ipv4Addr::new(128, 0, 0, 0), 1u8),
            ] {
                let row = add_ipv4_route(luid, dest, prefix, TUN_ROUTE_METRIC)?;
                created_routes.push(row);
            }

            if let Some((v6, v6_prefix)) = ipv6 {
                add_ipv6_address(luid, v6, v6_prefix)?;
                configure_interface_metrics_and_mtu(luid, AF_INET6, mtu)?;
                for (dest, prefix) in [
                    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 1u8),
                    (Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1u8),
                ] {
                    let row = add_ipv6_route(luid, dest, prefix, TUN_ROUTE_METRIC)?;
                    created_routes.push(row);
                }
            }

            Ok(())
        })();

        if let Err(err) = setup_res {
            for row in &created_routes {
                unsafe {
                    let _ = DeleteIpForwardEntry2(row);
                }
            }
            clear_active_tun_identity();
            return Err(err);
        }

        let session = match adapter.start_session(wintun::MAX_RING_CAPACITY) {
            Ok(s) => Arc::new(s),
            Err(err) => {
                for row in &created_routes {
                    unsafe {
                        let _ = DeleteIpForwardEntry2(row);
                    }
                }
                clear_active_tun_identity();
                return Err(eyre!("Failed to start Wintun session: {err}"));
            }
        };

        Ok(Self {
            session,
            _adapter: adapter,
            created_routes,
            if_index,
        })
    }
}

struct WintunReader(Arc<wintun::Session>);

impl TunPacketReader for WintunReader {
    fn recv_packet(&mut self) -> Option<Vec<u8>> {
        loop {
            let pkt = self.0.receive_blocking().ok()?;
            let bytes = pkt.bytes();
            if should_capture_ip_packet(bytes) {
                return Some(bytes.to_vec());
            }
        }
    }
}

struct WintunWriter(Arc<wintun::Session>);

impl TunPacketWriter for WintunWriter {
    fn send_packet(&self, pkt: &[u8]) {
        if pkt.len() > u16::MAX as usize {
            return;
        }
        if let Ok(mut send_pkt) = self.0.allocate_send_packet(pkt.len() as u16) {
            send_pkt.bytes_mut().copy_from_slice(pkt);
            self.0.send_packet(send_pkt);
        }
    }
}

impl TunDevice for WintunDevice {
    fn spawn_io(&self, _mtu: u16) -> Result<(Box<dyn TunPacketReader>, Box<dyn TunPacketWriter>)> {
        Ok((
            Box::new(WintunReader(Arc::clone(&self.session))),
            Box::new(WintunWriter(Arc::clone(&self.session))),
        ))
    }

    fn shutdown(&self) {
        let _ = self.session.shutdown();
    }
}

impl Drop for WintunDevice {
    fn drop(&mut self) {
        let _ = self.session.shutdown();
        for row in self.created_routes.drain(..) {
            unsafe {
                let _ = DeleteIpForwardEntry2(&row);
            }
        }
        clear_active_tun_identity();
    }
}

fn add_ipv4_address(luid: NET_LUID_LH, ip: Ipv4Addr, prefix: u8) -> Result<()> {
    unsafe {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid = luid;
        row.Address.Ipv4.sin_family = AF_INET;
        row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        row.OnLinkPrefixLength = prefix;
        row.SkipAsSource = 0;

        let status = CreateUnicastIpAddressEntry(&row);
        if status != NO_ERROR && status != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(eyre!(
                "Failed to assign IPv4 address {ip}/{prefix} to Wintun adapter (Win32 error {status})"
            ));
        }
    }
    Ok(())
}

fn add_ipv6_address(luid: NET_LUID_LH, ip: Ipv6Addr, prefix: u8) -> Result<()> {
    unsafe {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid = luid;
        row.Address.Ipv6.sin6_family = AF_INET6;
        row.Address.Ipv6.sin6_addr.u.Byte = ip.octets();
        row.OnLinkPrefixLength = prefix;
        row.SkipAsSource = 0;

        let status = CreateUnicastIpAddressEntry(&row);
        if status != NO_ERROR && status != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(eyre!(
                "Failed to assign IPv6 address {ip}/{prefix} to Wintun adapter (Win32 error {status})"
            ));
        }
    }
    Ok(())
}

fn configure_interface_metrics_and_mtu(luid: NET_LUID_LH, family: u16, mtu: u16) -> Result<()> {
    unsafe {
        let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        row.Family = family;
        row.InterfaceLuid = luid;

        let status = GetIpInterfaceEntry(&mut row);
        if status != NO_ERROR {
            return Err(eyre!(
                "GetIpInterfaceEntry failed for Wintun adapter (family={family}, Win32 error {status})"
            ));
        }

        row.NlMtu = mtu as u32;
        row.UseAutomaticMetric = 0;
        row.Metric = TUN_ROUTE_METRIC;
        if family == AF_INET {
            row.SitePrefixLength = 0;
        }

        let set_status = SetIpInterfaceEntry(&mut row);
        if set_status != NO_ERROR {
            return Err(eyre!(
                "SetIpInterfaceEntry failed for Wintun adapter (family={family}, Win32 error {set_status})"
            ));
        }
    }
    Ok(())
}

fn add_ipv4_route(
    luid: NET_LUID_LH,
    dest: Ipv4Addr,
    prefix: u8,
    metric: u32,
) -> Result<MIB_IPFORWARD_ROW2> {
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid = luid;
        row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
        row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(dest.octets());
        row.DestinationPrefix.PrefixLength = prefix;
        row.NextHop.Ipv4.sin_family = AF_INET;
        row.NextHop.Ipv4.sin_addr.S_un.S_addr = 0;
        row.Metric = metric;
        row.ValidLifetime = u32::MAX;
        row.PreferredLifetime = u32::MAX;
        row.Protocol = 3; // MIB_IPPROTO_NETMGMT

        let status = CreateIpForwardEntry2(&row);
        if status != NO_ERROR && status != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(eyre!(
                "Failed to add IPv4 route {dest}/{prefix} to Wintun adapter (Win32 error {status})"
            ));
        }
        Ok(row)
    }
}

fn add_ipv6_route(
    luid: NET_LUID_LH,
    dest: Ipv6Addr,
    prefix: u8,
    metric: u32,
) -> Result<MIB_IPFORWARD_ROW2> {
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid = luid;
        row.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
        row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte = dest.octets();
        row.DestinationPrefix.PrefixLength = prefix;
        row.NextHop.Ipv6.sin6_family = AF_INET6;
        row.NextHop.Ipv6.sin6_addr.u.Byte = [0u8; 16];
        row.Metric = metric;
        row.ValidLifetime = u32::MAX;
        row.PreferredLifetime = u32::MAX;
        row.Protocol = 3; // MIB_IPPROTO_NETMGMT

        let status = CreateIpForwardEntry2(&row);
        if status != NO_ERROR && status != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(eyre!(
                "Failed to add IPv6 route {dest}/{prefix} to Wintun adapter (Win32 error {status})"
            ));
        }
        Ok(row)
    }
}
