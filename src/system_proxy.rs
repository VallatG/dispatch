use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use eyre::Result;

pub const DEFAULT_PROXY_BYPASS: &str = "localhost;127.0.0.1;192.168.*;10.*;<local>";

struct ProxyControllerInner {
    bypass: String,
    guard: Option<SystemProxyGuard>,
}

#[derive(Clone)]
pub struct SystemProxyController {
    listen_addr: SocketAddr,
    winhttp: bool,
    inner: Arc<Mutex<ProxyControllerInner>>,
}

impl SystemProxyController {
    pub fn new(listen_addr: SocketAddr, bypass: String, winhttp: bool) -> Self {
        Self {
            listen_addr,
            winhttp,
            inner: Arc::new(Mutex::new(ProxyControllerInner {
                bypass,
                guard: None,
            })),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner
            .lock()
            .expect("proxy controller mutex poisoned")
            .guard
            .is_some()
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<bool> {
        let mut inner = self.inner.lock().expect("proxy controller mutex poisoned");
        match (enabled, inner.guard.is_some()) {
            (true, false) => {
                let guard =
                    SystemProxyGuard::enable(self.listen_addr, &inner.bypass, self.winhttp)?;
                inner.guard = Some(guard);
                Ok(true)
            }
            (false, true) => {
                if let Some(mut guard) = inner.guard.take() {
                    guard.restore();
                }
                Ok(false)
            }
            (state, _) => Ok(state),
        }
    }

    pub fn set_bypass(&self, new_bypass: String) -> Result<()> {
        let mut inner = self.inner.lock().expect("proxy controller mutex poisoned");
        inner.bypass = new_bypass.clone();
        if let Some(ref guard) = inner.guard {
            guard.update_bypass(&new_bypass)?;
        }
        Ok(())
    }

    pub fn restore_if_enabled(&self) {
        let mut inner = self.inner.lock().expect("proxy controller mutex poisoned");
        if let Some(mut guard) = inner.guard.take() {
            guard.restore();
        }
    }
}

pub fn format_proxy_addr(addr: SocketAddr) -> String {
    if addr.ip().is_unspecified() {
        let loopback = match addr.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        SocketAddr::new(loopback, addr.port()).to_string()
    } else {
        addr.to_string()
    }
}

#[cfg(any(windows, test))]
fn to_wide_null(s: &str) -> Vec<u16> {
    use std::iter::once;
    s.encode_utf16().chain(once(0)).collect()
}

#[cfg(any(windows, test))]
fn from_wide_slice(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

#[cfg(windows)]
mod imp {
    use std::{net::SocketAddr, process::Command, ptr};

    use eyre::{eyre, Result};
    use windows_sys::Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
        Networking::WinInet::{
            InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
        },
        System::Registry::{
            RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
            HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ, REG_VALUE_TYPE,
        },
    };

    use super::{format_proxy_addr, from_wide_slice, to_wide_null};

    const INTERNET_SETTINGS_KEY: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const VALUE_PROXY_ENABLE: &str = "ProxyEnable";
    const VALUE_PROXY_SERVER: &str = "ProxyServer";
    const VALUE_PROXY_OVERRIDE: &str = "ProxyOverride";

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    #[derive(Debug)]
    struct SavedProxySettings {
        proxy_enable: Option<u32>,
        proxy_server: Option<String>,
        proxy_override: Option<String>,
    }

    pub struct SystemProxyGuard {
        previous: SavedProxySettings,
        winhttp_enabled: bool,
        restored: bool,
    }

    impl SystemProxyGuard {
        pub fn enable(listen_addr: SocketAddr, bypass: &str, enable_winhttp: bool) -> Result<Self> {
            let proxy_addr = format_proxy_addr(listen_addr);
            let key = open_internet_settings(KEY_READ | KEY_WRITE)?;

            let previous = SavedProxySettings {
                proxy_enable: read_dword(key.0, VALUE_PROXY_ENABLE)?,
                proxy_server: read_string(key.0, VALUE_PROXY_SERVER)?,
                proxy_override: read_string(key.0, VALUE_PROXY_OVERRIDE)?,
            };

            write_string(key.0, VALUE_PROXY_SERVER, &proxy_addr)?;
            write_string(key.0, VALUE_PROXY_OVERRIDE, bypass)?;
            write_dword(key.0, VALUE_PROXY_ENABLE, 1)?;
            drop(key);

            notify_wininet();

            let mut winhttp_enabled = false;
            if enable_winhttp {
                match run_netsh(&["winhttp", "import", "proxy", "source=ie"]) {
                    Ok(()) => {
                        winhttp_enabled = true;
                        tracing::info!("WinHTTP proxy imported from system proxy");
                        println!("WinHTTP proxy enabled (will be reset on exit).");
                    }
                    Err(err) => {
                        eprintln!(
                            "Warning: failed to import WinHTTP proxy (run as Administrator for --winhttp): {}",
                            err
                        );
                        tracing::warn!("Failed to import WinHTTP proxy: {}", err);
                    }
                }
            }

            tracing::info!(
                "Windows user system proxy enabled: {} (bypass: {})",
                proxy_addr,
                bypass
            );

            Ok(Self {
                previous,
                winhttp_enabled,
                restored: false,
            })
        }

        pub fn update_bypass(&self, bypass: &str) -> Result<()> {
            if self.restored {
                return Ok(());
            }
            let key = open_internet_settings(KEY_WRITE)?;
            write_string(key.0, VALUE_PROXY_OVERRIDE, bypass)?;
            drop(key);
            notify_wininet();

            if self.winhttp_enabled {
                run_netsh(&["winhttp", "import", "proxy", "source=ie"])?;
                tracing::info!("WinHTTP proxy updated with new bypass list");
            }
            tracing::info!("Windows user system proxy bypass updated: {}", bypass);
            Ok(())
        }

        pub fn restore(&mut self) {
            if self.restored {
                return;
            }
            self.restored = true;

            if self.winhttp_enabled {
                if let Err(err) = run_netsh(&["winhttp", "reset", "proxy"]) {
                    tracing::warn!("Failed to reset WinHTTP proxy: {}", err);
                } else {
                    tracing::info!("WinHTTP proxy reset");
                }
            }

            match open_internet_settings(KEY_WRITE) {
                Ok(key) => {
                    if let Err(err) =
                        restore_dword(key.0, VALUE_PROXY_ENABLE, self.previous.proxy_enable)
                    {
                        tracing::warn!("Failed to restore {}: {}", VALUE_PROXY_ENABLE, err);
                    }
                    if let Err(err) = restore_string(
                        key.0,
                        VALUE_PROXY_SERVER,
                        self.previous.proxy_server.as_deref(),
                    ) {
                        tracing::warn!("Failed to restore {}: {}", VALUE_PROXY_SERVER, err);
                    }
                    if let Err(err) = restore_string(
                        key.0,
                        VALUE_PROXY_OVERRIDE,
                        self.previous.proxy_override.as_deref(),
                    ) {
                        tracing::warn!("Failed to restore {}: {}", VALUE_PROXY_OVERRIDE, err);
                    }
                    drop(key);
                    notify_wininet();
                    tracing::info!("Windows user system proxy restored to previous state");
                }
                Err(err) => {
                    tracing::warn!(
                        "Failed to open Internet Settings key to restore proxy: {}",
                        err
                    );
                }
            }
        }
    }

    impl Drop for SystemProxyGuard {
        fn drop(&mut self) {
            self.restore();
        }
    }

    pub fn reset_system_proxy(include_winhttp: bool) -> Result<()> {
        let key = open_internet_settings(KEY_WRITE)?;
        write_dword(key.0, VALUE_PROXY_ENABLE, 0)?;
        drop(key);
        notify_wininet();
        println!("Windows user system proxy disabled.");

        if include_winhttp {
            run_netsh(&["winhttp", "reset", "proxy"])?;
            println!("WinHTTP proxy reset.");
        }

        Ok(())
    }

    fn run_netsh(args: &[&str]) -> Result<()> {
        let output = Command::new("netsh").args(args).output()?;
        if !output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(eyre!(
                "`netsh {}` exited with {}: {}",
                args.join(" "),
                output.status,
                detail
            ));
        }
        Ok(())
    }

    fn open_internet_settings(access: u32) -> Result<RegKeyGuard> {
        let subkey = to_wide_null(INTERNET_SETTINGS_KEY);
        let mut hkey: HKEY = ptr::null_mut();
        let status =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, access, &mut hkey) };
        if status != ERROR_SUCCESS {
            return Err(eyre!(
                "Failed to open HKCU\\{} (Win32 error {})",
                INTERNET_SETTINGS_KEY,
                status
            ));
        }
        Ok(RegKeyGuard(hkey))
    }

    fn read_dword(hkey: HKEY, name: &str) -> Result<Option<u32>> {
        let wide_name = to_wide_null(name);
        let mut val_type: REG_VALUE_TYPE = 0;
        let mut data: u32 = 0;
        let mut data_len: u32 = std::mem::size_of::<u32>() as u32;

        let status = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                ptr::null(),
                &mut val_type,
                (&mut data as *mut u32).cast::<u8>(),
                &mut data_len,
            )
        };

        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(eyre!(
                "Failed to read registry value `{}` (Win32 error {})",
                name,
                status
            ));
        }
        if val_type != REG_DWORD {
            return Ok(None);
        }
        Ok(Some(data))
    }

    fn read_string(hkey: HKEY, name: &str) -> Result<Option<String>> {
        let wide_name = to_wide_null(name);
        let mut val_type: REG_VALUE_TYPE = 0;
        let mut data_len: u32 = 0;

        let status = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                ptr::null(),
                &mut val_type,
                ptr::null_mut(),
                &mut data_len,
            )
        };

        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(eyre!(
                "Failed to query size of registry value `{}` (Win32 error {})",
                name,
                status
            ));
        }
        if val_type != REG_SZ {
            return Ok(None);
        }

        let u16_len = (data_len as usize).div_ceil(2);
        let mut buf = vec![0u16; u16_len];
        let mut actual_len = (buf.len() * 2) as u32;

        let status = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                ptr::null(),
                &mut val_type,
                buf.as_mut_ptr().cast::<u8>(),
                &mut actual_len,
            )
        };

        if status != ERROR_SUCCESS {
            return Err(eyre!(
                "Failed to read registry value `{}` (Win32 error {})",
                name,
                status
            ));
        }

        let read_u16s = (actual_len as usize) / 2;
        Ok(Some(from_wide_slice(&buf[..read_u16s])))
    }

    fn write_dword(hkey: HKEY, name: &str, value: u32) -> Result<()> {
        let wide_name = to_wide_null(name);
        let status = unsafe {
            RegSetValueExW(
                hkey,
                wide_name.as_ptr(),
                0,
                REG_DWORD,
                (&value as *const u32).cast::<u8>(),
                std::mem::size_of::<u32>() as u32,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(eyre!(
                "Failed to write registry value `{}` (Win32 error {})",
                name,
                status
            ));
        }
        Ok(())
    }

    fn write_string(hkey: HKEY, name: &str, value: &str) -> Result<()> {
        let wide_name = to_wide_null(name);
        let wide_val = to_wide_null(value);
        let byte_len = (wide_val.len() * std::mem::size_of::<u16>()) as u32;

        let status = unsafe {
            RegSetValueExW(
                hkey,
                wide_name.as_ptr(),
                0,
                REG_SZ,
                wide_val.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(eyre!(
                "Failed to write registry value `{}` (Win32 error {})",
                name,
                status
            ));
        }
        Ok(())
    }

    fn delete_value(hkey: HKEY, name: &str) -> Result<()> {
        let wide_name = to_wide_null(name);
        let status = unsafe { RegDeleteValueW(hkey, wide_name.as_ptr()) };
        if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
            return Err(eyre!(
                "Failed to delete registry value `{}` (Win32 error {})",
                name,
                status
            ));
        }
        Ok(())
    }

    fn restore_dword(hkey: HKEY, name: &str, value: Option<u32>) -> Result<()> {
        match value {
            Some(v) => write_dword(hkey, name, v),
            None => delete_value(hkey, name),
        }
    }

    fn restore_string(hkey: HKEY, name: &str, value: Option<&str>) -> Result<()> {
        match value {
            Some(v) => write_string(hkey, name, v),
            None => delete_value(hkey, name),
        }
    }

    fn notify_wininet() {
        unsafe {
            let ok_changed = InternetSetOptionW(
                ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                ptr::null(),
                0,
            );
            let ok_refresh =
                InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null(), 0);
            if ok_changed == 0 || ok_refresh == 0 {
                tracing::warn!(
                    "InternetSetOptionW notification returned changed={}, refresh={}",
                    ok_changed,
                    ok_refresh
                );
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::net::SocketAddr;

    use eyre::{eyre, Result};

    pub struct SystemProxyGuard;

    impl SystemProxyGuard {
        pub fn enable(
            _listen_addr: SocketAddr,
            _bypass: &str,
            _enable_winhttp: bool,
        ) -> Result<Self> {
            Err(eyre!(
                "--system-proxy is currently only supported on Windows"
            ))
        }

        pub fn update_bypass(&self, _bypass: &str) -> Result<()> {
            Ok(())
        }

        pub fn restore(&mut self) {}
    }

    pub fn reset_system_proxy(_include_winhttp: bool) -> Result<()> {
        Err(eyre!("proxy-reset is currently only supported on Windows"))
    }
}

pub use imp::{reset_system_proxy, SystemProxyGuard};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_proxy_addr_maps_unspecified_to_loopback() {
        assert_eq!(
            format_proxy_addr("127.0.0.1:1080".parse().unwrap()),
            "127.0.0.1:1080"
        );
        assert_eq!(
            format_proxy_addr("0.0.0.0:1080".parse().unwrap()),
            "127.0.0.1:1080"
        );
        assert_eq!(
            format_proxy_addr("[::]:1080".parse().unwrap()),
            "[::1]:1080"
        );
        assert_eq!(
            format_proxy_addr("192.168.1.5:8080".parse().unwrap()),
            "192.168.1.5:8080"
        );
    }

    #[test]
    fn wide_null_round_trip() {
        let original = "localhost;127.0.0.1;192.168.*;<local>";
        let encoded = to_wide_null(original);
        assert_eq!(encoded.last().copied(), Some(0));
        assert_eq!(from_wide_slice(&encoded), original);
        assert_eq!(from_wide_slice(&encoded[..encoded.len() - 1]), original);
    }
}
