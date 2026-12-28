use std::{
    io::{Cursor, Read},
    path::{Path, PathBuf},
};

use eyre::{eyre, Context, Result};
use sha2::{Digest, Sha256};

use crate::config;

use super::{WINTUN_DOWNLOAD_URL, WINTUN_VERSION, WINTUN_ZIP_SHA256};

const MAX_ZIP_BYTES: u64 = 2 * 1024 * 1024;
const MAX_DLL_BYTES: u64 = 10 * 1024 * 1024;

pub fn target_arch_zip_entry() -> Result<&'static str> {
    if cfg!(target_arch = "x86_64") {
        Ok("wintun/bin/amd64/wintun.dll")
    } else if cfg!(target_arch = "aarch64") {
        Ok("wintun/bin/arm64/wintun.dll")
    } else if cfg!(target_arch = "x86") {
        Ok("wintun/bin/x86/wintun.dll")
    } else {
        Err(eyre!(
            "Unsupported Windows architecture for Wintun: {}",
            std::env::consts::ARCH
        ))
    }
}

pub fn default_dll_path() -> Result<PathBuf> {
    Ok(config::default_app_dir()?.join("wintun.dll"))
}

pub fn resolve_dll_path(custom_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(custom) = custom_path {
        if custom.is_file() {
            return Some(custom.to_path_buf());
        }
    }
    if let Some(exe_dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
    {
        let beside_exe = exe_dir.join("wintun.dll");
        if beside_exe.is_file() {
            return Some(beside_exe);
        }
    }
    if let Ok(default_path) = default_dll_path() {
        if default_path.is_file() {
            return Some(default_path);
        }
    }
    None
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn verify_zip_sha256(zip_bytes: &[u8], expected_hex: &str) -> Result<()> {
    let actual = sha256_hex(zip_bytes);
    if actual != expected_hex {
        return Err(eyre!(
            "SHA-256 verification failed for wintun-{WINTUN_VERSION}.zip.\nExpected: {expected_hex}\nActual:   {actual}\nDownload the official archive from {WINTUN_DOWNLOAD_URL} and try again."
        ));
    }
    Ok(())
}

pub fn verify_and_extract_zip_bytes(zip_bytes: &[u8]) -> Result<PathBuf> {
    if (zip_bytes.len() as u64) > MAX_ZIP_BYTES {
        return Err(eyre!(
            "Archive is too large ({} bytes; expected official wintun-{WINTUN_VERSION}.zip under 2 MiB).",
            zip_bytes.len()
        ));
    }

    verify_zip_sha256(zip_bytes, WINTUN_ZIP_SHA256)?;

    let entry_name = target_arch_zip_entry()?;
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .with_context(|| "Failed to open wintun zip archive")?;
    let mut entry = archive
        .by_name(entry_name)
        .with_context(|| format!("Missing `{entry_name}` inside wintun archive"))?;

    if entry.size() > MAX_DLL_BYTES {
        return Err(eyre!("Unexpected wintun.dll size ({} bytes)", entry.size()));
    }

    let mut dll_bytes = Vec::with_capacity(entry.size() as usize);
    entry
        .by_ref()
        .take(MAX_DLL_BYTES + 1)
        .read_to_end(&mut dll_bytes)
        .with_context(|| format!("Failed to extract `{entry_name}`"))?;
    if (dll_bytes.len() as u64) > MAX_DLL_BYTES {
        return Err(eyre!("Extracted wintun.dll exceeded safety limit"));
    }

    let dest = default_dll_path()?;
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "Failed to create Dispatch data directory `{}`",
                parent.display()
            )
        })?;
    }

    let tmp_path = dest.with_extension("dll.tmp");
    std::fs::write(&tmp_path, &dll_bytes)
        .with_context(|| format!("Failed to write `{}`", tmp_path.display()))?;
    if dest.exists() {
        std::fs::remove_file(&dest).with_context(|| {
            format!(
                "Failed to replace existing `{}` (disable TUN mode first if it is loaded)",
                dest.display()
            )
        })?;
    }
    std::fs::rename(&tmp_path, &dest).with_context(|| {
        format!(
            "Failed to finalize `{}` from `{}`",
            dest.display(),
            tmp_path.display()
        )
    })?;

    Ok(dest)
}

pub fn verify_and_extract_zip_file(path: &Path) -> Result<PathBuf> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("Failed to access `{}`", path.display()))?;
    if meta.len() > MAX_ZIP_BYTES {
        return Err(eyre!(
            "File `{}` is too large ({} bytes; expected official wintun-{WINTUN_VERSION}.zip under 2 MiB).",
            path.display(),
            meta.len()
        ));
    }
    let bytes =
        std::fs::read(path).with_context(|| format!("Failed to read `{}`", path.display()))?;
    verify_and_extract_zip_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_sha256_before_extraction() {
        let err = verify_and_extract_zip_bytes(b"not a real wintun zip").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("SHA-256 verification failed"));
        assert!(msg.contains(WINTUN_ZIP_SHA256));
    }

    #[test]
    fn sha256_helper_matches_known_digest() {
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert!(verify_zip_sha256(
            b"hello",
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        )
        .is_ok());
    }
}
