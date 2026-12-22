use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn preferred_sdk_arches(target_arch: &str) -> &'static [&'static str] {
    match target_arch {
        "x86_64" => &["x64", "x86"],
        "aarch64" => &["arm64", "x64", "x86"],
        "x86" => &["x86", "x64"],
        _ => &["x64", "x86"],
    }
}

fn parse_sdk_version(name: &str) -> Option<Vec<u32>> {
    let trimmed = name.trim_end_matches(['\\', '/']);
    let parts: Option<Vec<u32>> = trimmed.split('.').map(|p| p.parse::<u32>().ok()).collect();
    parts.filter(|v| !v.is_empty())
}

fn find_rc_in_sdk_bin(bin_dir: &Path, arches: &[&str]) -> Option<PathBuf> {
    if !bin_dir.is_dir() {
        return None;
    }

    let mut versions: Vec<(Vec<u32>, PathBuf)> = Vec::new();
    if let Ok(entries) = fs::read_dir(bin_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if let Some(ver_str) = entry.file_name().to_str() {
                if let Some(parsed) = parse_sdk_version(ver_str) {
                    versions.push((parsed, path));
                }
            }
        }
    }

    versions.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, ver_dir) in versions {
        for arch in arches {
            let candidate = ver_dir.join(arch).join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    for arch in arches {
        let legacy = bin_dir.join(arch).join("rc.exe");
        if legacy.is_file() {
            return Some(legacy);
        }
    }

    None
}

fn find_rc_exe(target_arch: &str) -> Option<PathBuf> {
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let arches = preferred_sdk_arches(target_arch);

    if let (Some(sdk_dir), Some(sdk_ver)) = (
        env::var_os("WindowsSdkDir"),
        env::var("WindowsSDKVersion").ok(),
    ) {
        let ver_trimmed = sdk_ver.trim().trim_end_matches(['\\', '/']);
        if !ver_trimmed.is_empty() {
            let base = PathBuf::from(sdk_dir).join("bin").join(ver_trimmed);
            for arch in arches {
                let candidate = base.join(arch).join("rc.exe");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(val) = env::var_os(var) {
            roots.push(PathBuf::from(val));
        }
    }
    let fallback_root = PathBuf::from(r"C:\Program Files (x86)");
    if !roots.contains(&fallback_root) {
        roots.push(fallback_root);
    }

    for root in roots {
        let bin_dir = root.join("Windows Kits").join("10").join("bin");
        if let Some(found) = find_rc_in_sdk_bin(&bin_dir, arches) {
            return Some(found);
        }
    }

    None
}

fn main() {
    println!("cargo:rerun-if-changed=assets/dispatch.ico");
    println!("cargo:rerun-if-changed=assets/dispatch.rc");
    println!("cargo:rerun-if-env-changed=DISPATCH_REQUIRE_ICON");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    let require_icon = env::var_os("DISPATCH_REQUIRE_ICON").is_some();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let res_path = out_dir.join("dispatch.res");

    let Some(rc_path) = find_rc_exe(&target_arch) else {
        let msg = "rc.exe not found in PATH or Windows Kits 10 SDK — cannot embed dispatch.ico";
        if require_icon {
            panic!("{msg}");
        }
        println!("cargo:warning={msg}");
        return;
    };

    let status = Command::new(&rc_path)
        .args([
            "/nologo",
            &format!("/fo{}", res_path.display()),
            "assets/dispatch.rc",
        ])
        .status();

    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg-bin=dispatch={}", res_path.display());
        }
        Ok(s) => {
            let msg = format!(
                "rc.exe ({}) failed with status {} — cannot embed dispatch.ico",
                rc_path.display(),
                s
            );
            if require_icon {
                panic!("{msg}");
            }
            println!("cargo:warning={msg}");
        }
        Err(err) => {
            let msg = format!(
                "failed to run rc.exe ({}): {} — cannot embed dispatch.ico",
                rc_path.display(),
                err
            );
            if require_icon {
                panic!("{msg}");
            }
            println!("cargo:warning={msg}");
        }
    }
}
