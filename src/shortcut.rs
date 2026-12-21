use std::path::PathBuf;

use eyre::Result;

#[derive(Clone, Debug)]
pub struct ShortcutStatus {
    pub supported: bool,
    pub installed: bool,
    pub label: &'static str,
    pub path: Option<PathBuf>,
}

pub fn status() -> ShortcutStatus {
    imp::status()
}

pub fn install() -> Result<ShortcutStatus> {
    imp::install()
}

pub fn remove() -> Result<ShortcutStatus> {
    imp::remove()
}

pub fn set_installed(installed: bool) -> Result<ShortcutStatus> {
    if installed {
        install()
    } else {
        remove()
    }
}

#[cfg(windows)]
mod imp {
    use std::{
        os::windows::process::CommandExt,
        path::{Path, PathBuf},
        process::Command,
    };

    use eyre::{eyre, Result, WrapErr};

    use super::ShortcutStatus;

    const LABEL: &str = "Windows Start Menu";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SHORTCUT_DESC: &str = "Dispatch — Network connection aggregator";

    pub fn shortcut_path() -> Result<PathBuf> {
        let app_data = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| directories::BaseDirs::new().map(|d| d.config_dir().to_path_buf()))
            .ok_or_else(|| eyre!("Couldn't locate Windows APPDATA directory"))?;
        Ok(app_data
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Dispatch.lnk"))
    }

    pub fn status() -> ShortcutStatus {
        let path = shortcut_path().ok();
        let installed = path.as_ref().is_some_and(|p| p.exists());
        ShortcutStatus {
            supported: true,
            installed,
            label: LABEL,
            path,
        }
    }

    pub(crate) fn install_at(exe_path: &Path, lnk_path: &Path) -> Result<()> {
        if let Some(parent) = lnk_path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Failed to create Start Menu directory `{}`",
                    parent.display()
                )
            })?;
        }
        let work_dir = exe_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        let script = concat!(
            "$ws = New-Object -ComObject WScript.Shell; ",
            "$sc = $ws.CreateShortcut($env:DISPATCH_LNK_PATH); ",
            "$sc.TargetPath = $env:DISPATCH_EXE_PATH; ",
            "$sc.WorkingDirectory = $env:DISPATCH_WORKDIR; ",
            "$sc.IconLocation = \"$env:DISPATCH_EXE_PATH,0\"; ",
            "$sc.Description = $env:DISPATCH_DESC; ",
            "$sc.Save()"
        );

        let output = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-WindowStyle",
                "Hidden",
                "-Command",
                script,
            ])
            .env("DISPATCH_LNK_PATH", lnk_path)
            .env("DISPATCH_EXE_PATH", exe_path)
            .env("DISPATCH_WORKDIR", work_dir)
            .env("DISPATCH_DESC", SHORTCUT_DESC)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .wrap_err("Failed to launch powershell.exe to create Start Menu shortcut")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(eyre!(
                "Failed to create Start Menu shortcut: {}",
                stderr.trim()
            ));
        }

        if !lnk_path.exists() {
            return Err(eyre!(
                "Shortcut file was not created at `{}`",
                lnk_path.display()
            ));
        }

        Ok(())
    }

    pub(crate) fn remove_at(lnk_path: &Path) -> Result<()> {
        match std::fs::remove_file(lnk_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err)
                .wrap_err_with(|| format!("Failed to remove shortcut `{}`", lnk_path.display())),
        }
    }

    pub fn install() -> Result<ShortcutStatus> {
        let exe_path =
            std::env::current_exe().wrap_err("Failed to determine current executable path")?;
        let lnk_path = shortcut_path()?;
        install_at(&exe_path, &lnk_path)?;
        Ok(ShortcutStatus {
            supported: true,
            installed: true,
            label: LABEL,
            path: Some(lnk_path),
        })
    }

    pub fn remove() -> Result<ShortcutStatus> {
        let lnk_path = shortcut_path()?;
        remove_at(&lnk_path)?;
        Ok(ShortcutStatus {
            supported: true,
            installed: false,
            label: LABEL,
            path: Some(lnk_path),
        })
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::path::{Path, PathBuf};

    use eyre::{eyre, Result, WrapErr};

    use super::ShortcutStatus;

    const LABEL: &str = "Applications Menu (Linux)";

    pub fn shortcut_path() -> Result<PathBuf> {
        let base_dirs = directories::BaseDirs::new()
            .ok_or_else(|| eyre!("Couldn't locate user data directory"))?;
        Ok(base_dirs
            .data_local_dir()
            .join("applications")
            .join("dispatch.desktop"))
    }

    pub fn status() -> ShortcutStatus {
        let path = shortcut_path().ok();
        let installed = path.as_ref().is_some_and(|p| p.exists());
        ShortcutStatus {
            supported: true,
            installed,
            label: LABEL,
            path,
        }
    }

    pub(crate) fn install_at(exe_path: &Path, desktop_path: &Path) -> Result<()> {
        if let Some(parent) = desktop_path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Failed to create applications directory `{}`",
                    parent.display()
                )
            })?;
        }
        let escaped_exe = exe_path
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let content = format!(
            "[Desktop Entry]\nType=Application\nName=Dispatch\nComment=Network connection aggregator proxy\nExec=\"{escaped_exe}\"\nTerminal=true\nCategories=Network;Utility;\n"
        );
        std::fs::write(desktop_path, content).with_context(|| {
            format!("Failed to write desktop entry `{}`", desktop_path.display())
        })?;
        Ok(())
    }

    pub(crate) fn remove_at(desktop_path: &Path) -> Result<()> {
        match std::fs::remove_file(desktop_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).wrap_err_with(|| {
                format!(
                    "Failed to remove desktop entry `{}`",
                    desktop_path.display()
                )
            }),
        }
    }

    pub fn install() -> Result<ShortcutStatus> {
        let exe_path =
            std::env::current_exe().wrap_err("Failed to determine current executable path")?;
        let desktop_path = shortcut_path()?;
        install_at(&exe_path, &desktop_path)?;
        Ok(ShortcutStatus {
            supported: true,
            installed: true,
            label: LABEL,
            path: Some(desktop_path),
        })
    }

    pub fn remove() -> Result<ShortcutStatus> {
        let desktop_path = shortcut_path()?;
        remove_at(&desktop_path)?;
        Ok(ShortcutStatus {
            supported: true,
            installed: false,
            label: LABEL,
            path: Some(desktop_path),
        })
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::{
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
    };

    use eyre::{eyre, Result, WrapErr};

    use super::ShortcutStatus;

    const LABEL: &str = "~/Applications folder (macOS)";

    pub fn shortcut_path() -> Result<PathBuf> {
        let base_dirs =
            directories::BaseDirs::new().ok_or_else(|| eyre!("Couldn't locate home directory"))?;
        Ok(base_dirs
            .home_dir()
            .join("Applications")
            .join("Dispatch.app"))
    }

    pub fn status() -> ShortcutStatus {
        let path = shortcut_path().ok();
        let installed = path.as_ref().is_some_and(|p| p.exists());
        ShortcutStatus {
            supported: true,
            installed,
            label: LABEL,
            path,
        }
    }

    pub(crate) fn install_at(exe_path: &Path, app_path: &Path) -> Result<()> {
        let contents_dir = app_path.join("Contents");
        let macos_dir = contents_dir.join("MacOS");
        std::fs::create_dir_all(&macos_dir).with_context(|| {
            format!(
                "Failed to create app bundle directory `{}`",
                macos_dir.display()
            )
        })?;

        let plist = concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" ",
            "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n<dict>\n",
            "  <key>CFBundleExecutable</key><string>Dispatch</string>\n",
            "  <key>CFBundleIdentifier</key><string>local.dispatch.proxy</string>\n",
            "  <key>CFBundleName</key><string>Dispatch</string>\n",
            "  <key>CFBundlePackageType</key><string>APPL</string>\n",
            "  <key>CFBundleVersion</key><string>1.0</string>\n",
            "</dict>\n</plist>\n"
        );
        std::fs::write(contents_dir.join("Info.plist"), plist)
            .wrap_err("Failed to write Info.plist")?;

        let escaped_exe = exe_path
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let launcher_path = macos_dir.join("Dispatch");
        let launcher = format!("#!/bin/sh\nexec \"{escaped_exe}\" \"$@\"\n");
        std::fs::write(&launcher_path, launcher).wrap_err("Failed to write launcher script")?;
        let mut perms = std::fs::metadata(&launcher_path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&launcher_path, perms)?;

        Ok(())
    }

    pub(crate) fn remove_at(app_path: &Path) -> Result<()> {
        match std::fs::remove_dir_all(app_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err)
                .wrap_err_with(|| format!("Failed to remove app bundle `{}`", app_path.display())),
        }
    }

    pub fn install() -> Result<ShortcutStatus> {
        let exe_path =
            std::env::current_exe().wrap_err("Failed to determine current executable path")?;
        let app_path = shortcut_path()?;
        install_at(&exe_path, &app_path)?;
        Ok(ShortcutStatus {
            supported: true,
            installed: true,
            label: LABEL,
            path: Some(app_path),
        })
    }

    pub fn remove() -> Result<ShortcutStatus> {
        let app_path = shortcut_path()?;
        remove_at(&app_path)?;
        Ok(ShortcutStatus {
            supported: true,
            installed: false,
            label: LABEL,
            path: Some(app_path),
        })
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod imp {
    use eyre::{eyre, Result};

    use super::ShortcutStatus;

    const LABEL: &str = "System shortcut";

    pub fn status() -> ShortcutStatus {
        ShortcutStatus {
            supported: false,
            installed: false,
            label: LABEL,
            path: None,
        }
    }

    pub fn install() -> Result<ShortcutStatus> {
        Err(eyre!("Launcher shortcuts are not supported on this OS"))
    }

    pub fn remove() -> Result<ShortcutStatus> {
        Err(eyre!("Launcher shortcuts are not supported on this OS"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcut_status_reports_platform_path() {
        let st = status();
        #[cfg(windows)]
        {
            assert!(st.supported);
            let p = st.path.expect("expected Windows shortcut path");
            assert_eq!(p.file_name().and_then(|s| s.to_str()), Some("Dispatch.lnk"));
        }
        #[cfg(target_os = "linux")]
        {
            assert!(st.supported);
            let p = st.path.expect("expected Linux desktop path");
            assert_eq!(
                p.file_name().and_then(|s| s.to_str()),
                Some("dispatch.desktop")
            );
        }
        #[cfg(target_os = "macos")]
        {
            assert!(st.supported);
            let p = st.path.expect("expected macOS app path");
            assert_eq!(p.file_name().and_then(|s| s.to_str()), Some("Dispatch.app"));
        }
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[test]
    fn install_and_remove_shortcut_in_temp_dir() {
        let exe = std::env::current_exe().unwrap();
        let file_name = if cfg!(windows) {
            format!("dispatch_shortcut_test_{}.lnk", std::process::id())
        } else if cfg!(target_os = "macos") {
            format!("dispatch_shortcut_test_{}.app", std::process::id())
        } else {
            format!("dispatch_shortcut_test_{}.desktop", std::process::id())
        };
        let target = std::env::temp_dir().join(file_name);
        let _ = imp::remove_at(&target);

        imp::install_at(&exe, &target).unwrap();
        assert!(target.exists(), "shortcut should exist after install");

        imp::remove_at(&target).unwrap();
        assert!(!target.exists(), "shortcut should be gone after remove");
    }
}
