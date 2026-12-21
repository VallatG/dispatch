use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=assets/dispatch.ico");
    println!("cargo:rerun-if-changed=assets/dispatch.rc");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let res_path = out_dir.join("dispatch.res");

    let status = Command::new("rc.exe")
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
            println!(
                "cargo:warning=rc.exe failed with status {} — building dispatch.exe without embedded icon",
                s
            );
        }
        Err(err) => {
            println!(
                "cargo:warning=rc.exe not found ({}) — building dispatch.exe without embedded icon",
                err
            );
        }
    }
}
