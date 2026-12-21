use std::path::PathBuf;

fn main() -> std::io::Result<()> {
    // Ensure ../dist/index.html exists before tauri::generate_context!() runs so
    // `cargo clippy --workspace` and `cargo test --workspace` succeed even after `cargo clean`.
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let dist_dir = manifest_dir.join("../dist");
    if !dist_dir.exists() {
        std::fs::create_dir_all(&dist_dir)?;
    }
    let index_html = dist_dir.join("index.html");
    if !index_html.exists() {
        std::fs::write(&index_html, "<!doctype html><html><body></body></html>")?;
    }

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let rustc_ver = std::process::Command::new(&rustc)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "rustc (unknown)".to_string());
    println!("cargo:rustc-env=AKSYNC_RUSTC_VERSION={rustc_ver}");

    let build_ts = std::process::Command::new("date")
        .args(["-u", "+%Y-%m-%d %H:%M:%S UTC"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=AKSYNC_BUILD_TIMESTAMP={build_ts}");

    let target_triple = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_string());
    println!("cargo:rustc-env=AKSYNC_TARGET_TRIPLE={target_triple}");

    let build_profile = std::env::var("PROFILE").unwrap_or_else(|_| "unknown".to_string());
    println!("cargo:rustc-env=AKSYNC_BUILD_PROFILE={build_profile}");

    tauri_build::build();
    Ok(())
}
