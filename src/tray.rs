#[cfg(windows)]
mod imp {
    use std::{net::SocketAddr, process::Command, ptr, thread};

    use eyre::{eyre, Result};
    use tokio::sync::oneshot;
    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
        System::{Console::GetConsoleWindow, LibraryLoader::GetModuleHandleW},
        UI::{
            Shell::{
                Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
                NOTIFYICONDATAW,
            },
            WindowsAndMessaging::{
                AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
                DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, GetSystemMetrics,
                GetWindowLongPtrW, IsWindowVisible, LoadIconW, LoadImageW, PostMessageW,
                PostQuitMessage, RegisterClassW, SetForegroundWindow, SetWindowLongPtrW,
                ShowWindow, TrackPopupMenu, TranslateMessage, GWLP_USERDATA, IDI_APPLICATION,
                IMAGE_ICON, LR_SHARED, MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING,
                MF_UNCHECKED, MSG, SM_CXSMICON, SM_CYSMICON, SW_HIDE, SW_SHOW, TPM_BOTTOMALIGN,
                TPM_LEFTALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_CLOSE, WM_DESTROY,
                WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_USER, WNDCLASSW,
            },
        },
    };

    use crate::{system_proxy::SystemProxyController, tun::TunController};

    const WM_TRAY_ICON: u32 = WM_USER + 1;
    const CMD_TOGGLE_PROXY: usize = 1001;
    const CMD_OPEN_WEB_UI: usize = 1002;
    const CMD_TOGGLE_CONSOLE: usize = 1003;
    const CMD_QUIT: usize = 1004;
    const CMD_TOGGLE_TUN: usize = 1005;

    struct TrayContext {
        web_ui_addr: Option<SocketAddr>,
        proxy_ctrl: SystemProxyController,
        tun_ctrl: TunController,
        shutdown_tx: Option<oneshot::Sender<()>>,
        nid: NOTIFYICONDATAW,
    }

    pub struct TrayHandle {
        hwnd: usize,
        thread: Option<thread::JoinHandle<()>>,
    }

    impl TrayHandle {
        pub fn close(&mut self) {
            if self.hwnd != 0 {
                unsafe {
                    PostMessageW(self.hwnd as HWND, WM_CLOSE, 0, 0);
                }
                self.hwnd = 0;
            }
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }

    impl Drop for TrayHandle {
        fn drop(&mut self) {
            self.close();
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn toggle_console_visibility() {
        unsafe {
            let console = GetConsoleWindow();
            if console.is_null() {
                return;
            }
            if IsWindowVisible(console) != 0 {
                ShowWindow(console, SW_HIDE);
            } else {
                ShowWindow(console, SW_SHOW);
                SetForegroundWindow(console);
            }
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let ctx_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayContext;
        if msg == WM_TRAY_ICON && !ctx_ptr.is_null() {
            let ctx = &mut *ctx_ptr;
            let event = (lparam as u32) & 0xFFFF;
            if event == WM_LBUTTONDBLCLK {
                toggle_console_visibility();
                return 0;
            }
            if event == WM_RBUTTONUP {
                let hmenu = CreatePopupMenu();
                if !hmenu.is_null() {
                    let proxy_on = ctx.proxy_ctrl.is_enabled();
                    let tun_st = ctx.tun_ctrl.status();
                    let (proxy_flags, proxy_text) = if tun_st.active {
                        (
                            MF_STRING | MF_GRAYED,
                            "Windows System Proxy (disabled in TUN mode)",
                        )
                    } else if proxy_on {
                        (MF_STRING | MF_CHECKED, "Windows System Proxy")
                    } else {
                        (MF_STRING | MF_UNCHECKED, "Windows System Proxy")
                    };
                    let proxy_label = to_wide_null(proxy_text);
                    AppendMenuW(hmenu, proxy_flags, CMD_TOGGLE_PROXY, proxy_label.as_ptr());

                    let (tun_flags, tun_text) = if !tun_st.is_admin {
                        (MF_STRING | MF_GRAYED, "TUN Mode (Admin required)")
                    } else if !tun_st.dll_present {
                        (MF_STRING | MF_GRAYED, "TUN Mode (wintun.dll missing)")
                    } else if tun_st.active {
                        (MF_STRING | MF_CHECKED, "TUN Mode (All Apps)")
                    } else {
                        (MF_STRING | MF_UNCHECKED, "TUN Mode (All Apps)")
                    };
                    let tun_label = to_wide_null(tun_text);
                    AppendMenuW(hmenu, tun_flags, CMD_TOGGLE_TUN, tun_label.as_ptr());

                    if ctx.web_ui_addr.is_some() {
                        let web_label = to_wide_null("Open Web UI");
                        AppendMenuW(hmenu, MF_STRING, CMD_OPEN_WEB_UI, web_label.as_ptr());
                    }

                    let console_label = to_wide_null("Show / Hide Console");
                    AppendMenuW(hmenu, MF_STRING, CMD_TOGGLE_CONSOLE, console_label.as_ptr());

                    AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());

                    let quit_label = to_wide_null("Quit Dispatch");
                    AppendMenuW(hmenu, MF_STRING, CMD_QUIT, quit_label.as_ptr());

                    let mut pt = POINT { x: 0, y: 0 };
                    GetCursorPos(&mut pt);
                    SetForegroundWindow(hwnd);
                    let selected = TrackPopupMenu(
                        hmenu,
                        TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_LEFTALIGN,
                        pt.x,
                        pt.y,
                        0,
                        hwnd,
                        ptr::null(),
                    ) as usize;
                    DestroyMenu(hmenu);

                    match selected {
                        CMD_TOGGLE_PROXY => {
                            if !tun_st.active {
                                if let Err(err) = ctx.proxy_ctrl.set_enabled(!proxy_on) {
                                    tracing::warn!("Tray failed to toggle system proxy: {}", err);
                                }
                            }
                        }
                        CMD_TOGGLE_TUN => {
                            if let Err(err) = ctx.tun_ctrl.set_enabled(!tun_st.active) {
                                tracing::warn!("Tray failed to toggle TUN mode: {}", err);
                            }
                        }
                        CMD_OPEN_WEB_UI => {
                            if let Some(addr) = ctx.web_ui_addr {
                                let url = format!("http://{addr}");
                                let _ = Command::new("explorer").arg(&url).spawn();
                            }
                        }
                        CMD_TOGGLE_CONSOLE => {
                            toggle_console_visibility();
                        }
                        CMD_QUIT => {
                            if let Some(tx) = ctx.shutdown_tx.take() {
                                let _ = tx.send(());
                            }
                            PostMessageW(hwnd, WM_CLOSE, 0, 0);
                        }
                        _ => {}
                    }
                }
                return 0;
            }
        }

        if msg == WM_CLOSE {
            DestroyWindow(hwnd);
            return 0;
        }

        if msg == WM_DESTROY {
            if !ctx_ptr.is_null() {
                let ctx = Box::from_raw(ctx_ptr);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                Shell_NotifyIconW(NIM_DELETE, &ctx.nid);
            }
            PostQuitMessage(0);
            return 0;
        }

        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    pub fn spawn_tray(
        listen_addr: SocketAddr,
        web_ui_addr: Option<SocketAddr>,
        proxy_ctrl: SystemProxyController,
        tun_ctrl: TunController,
        shutdown_tx: oneshot::Sender<()>,
    ) -> Result<TrayHandle> {
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<usize>>(1);

        let handle = thread::Builder::new()
            .name("dispatch-tray".into())
            .spawn(move || unsafe {
                let hinstance = GetModuleHandleW(ptr::null());
                let class_name = to_wide_null("DispatchTrayClass");

                let wc = WNDCLASSW {
                    style: 0,
                    lpfnWndProc: Some(wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: hinstance,
                    hIcon: ptr::null_mut(),
                    hCursor: ptr::null_mut(),
                    hbrBackground: ptr::null_mut(),
                    lpszMenuName: ptr::null(),
                    lpszClassName: class_name.as_ptr(),
                };
                RegisterClassW(&wc);

                let window_name = to_wide_null("Dispatch");
                let hwnd = CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    window_name.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    hinstance,
                    ptr::null(),
                );
                if hwnd.is_null() {
                    let _ = ready_tx.send(Err(eyre!("Failed to create hidden tray window")));
                    return;
                }

                let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = hwnd;
                nid.uID = 1;
                nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                nid.uCallbackMessage = WM_TRAY_ICON;
                let cx = GetSystemMetrics(SM_CXSMICON);
                let cy = GetSystemMetrics(SM_CYSMICON);
                let icon_id = ptr::without_provenance::<u16>(1);
                let mut hicon = LoadImageW(hinstance, icon_id, IMAGE_ICON, cx, cy, LR_SHARED);
                if hicon.is_null() {
                    hicon = LoadIconW(hinstance, icon_id);
                }
                if hicon.is_null() {
                    hicon = LoadIconW(ptr::null_mut(), IDI_APPLICATION);
                }
                nid.hIcon = hicon;

                let tip = to_wide_null(&format!("Dispatch ({listen_addr})"));
                let tip_len = tip.len().min(nid.szTip.len());
                nid.szTip[..tip_len].copy_from_slice(&tip[..tip_len]);
                nid.szTip[nid.szTip.len() - 1] = 0;

                if Shell_NotifyIconW(NIM_ADD, &nid) == 0 {
                    DestroyWindow(hwnd);
                    let _ = ready_tx.send(Err(eyre!("Shell_NotifyIconW(NIM_ADD) failed")));
                    return;
                }

                let ctx = Box::new(TrayContext {
                    web_ui_addr,
                    proxy_ctrl,
                    tun_ctrl,
                    shutdown_tx: Some(shutdown_tx),
                    nid,
                });
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(ctx) as isize);

                let _ = ready_tx.send(Ok(hwnd as usize));

                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            })?;

        let hwnd = ready_rx
            .recv()
            .map_err(|_| eyre!("Tray thread exited before signaling readiness"))??;

        Ok(TrayHandle {
            hwnd,
            thread: Some(handle),
        })
    }
}

#[cfg(not(windows))]
mod imp {
    use std::net::SocketAddr;

    use eyre::{eyre, Result};
    use tokio::sync::oneshot;

    use crate::{system_proxy::SystemProxyController, tun::TunController};

    pub struct TrayHandle;

    impl TrayHandle {
        pub fn close(&mut self) {}
    }

    pub fn spawn_tray(
        _listen_addr: SocketAddr,
        _web_ui_addr: Option<SocketAddr>,
        _proxy_ctrl: SystemProxyController,
        _tun_ctrl: TunController,
        _shutdown_tx: oneshot::Sender<()>,
    ) -> Result<TrayHandle> {
        Err(eyre!("--tray is currently only supported on Windows"))
    }
}

pub use imp::spawn_tray;
