use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    for name in [
        "WEIR_TUN_SERVICE_SHA256",
        "WEIR_TUN_INSTALLER_SHA256",
        "WEIR_TUN_UNINSTALLER_SHA256",
        "WEIR_MIHOMO_SHA256",
    ] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let icon = manifest_dir
        .join("..")
        .join("..")
        .join("assets")
        .join("weir.ico");
    println!("cargo:rerun-if-changed={}", icon.display());
    assert!(icon.is_file(), "missing {}", icon.display());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let local_icon = out_dir.join("weir.ico");
    fs::copy(&icon, &local_icon).expect("copy icon for resource embedding");
    let rc_path = out_dir.join("weir-icon.rc");
    // Keep the resource script free of absolute build-machine paths.
    fs::write(&rc_path, "1 ICON \"weir.ico\"\n").expect("write icon rc");
    if let Err(err) = embed_resource::compile(&rc_path, embed_resource::NONE).manifest_required() {
        panic!("failed to embed Weir icon resource: {err}");
    }
}
