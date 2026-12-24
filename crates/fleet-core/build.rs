//! Compiles the XDP guard (xdp/xdp_guard.c) with clang. Without clang the
//! gateway still builds; `fleet-gateway xdp run` then reports that it was
//! built without the filter.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let source = "xdp/xdp_guard.c";
    println!("cargo:rerun-if-changed={source}");
    println!("cargo:rerun-if-env-changed=CLANG");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("xdp_guard.o");
    let clang = std::env::var("CLANG").unwrap_or_else(|_| "clang".into());
    let built = Command::new(&clang)
        .args([
            "-O2", "-g", "-target", "bpfel", "-Wall", "-Werror", "-c", source, "-o",
        ])
        .arg(&out)
        .status()
        .is_ok_and(|status| status.success());
    if !built {
        println!("cargo:warning=clang could not compile {source}: building without the XDP guard");
        std::fs::write(&out, b"").unwrap();
    }
}
