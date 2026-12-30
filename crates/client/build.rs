use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=windows/fuckipv6.manifest");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("windows")
            .join("fuckipv6.manifest");
        println!("cargo:rustc-link-arg-bin=fuckipv6=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=fuckipv6=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }
}
