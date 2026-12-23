//! Compile both packages against the exact verified dependency and fixtures.
use std::{env, path::PathBuf, process::Command};

fn main() {
    let dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let root = match env!("CARGO_PKG_NAME") {
        "dn7-relay" => dir,
        "dn7-relay-lab" => dir.join("../.."),
        _ => panic!("unexpected workspace package"),
    };
    for path in ["core.lock", "Cargo.toml", "scripts/core.sh"] {
        println!("cargo:rerun-if-changed={}", root.join(path).display());
    }
    let checked = Command::new("sh")
        .current_dir(root)
        .args(["scripts/core.sh", "path"])
        .output()
        .expect("verify locked Core");
    assert!(
        checked.status.success(),
        "Core checkout verification failed: {}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let output = String::from_utf8(checked.stdout).expect("Core path must be UTF-8");
    let core = output.strip_suffix('\n').expect("missing verified path");
    assert!(
        !core.is_empty() && !core.chars().any(char::is_control),
        "unsupported Core path"
    );
    println!("cargo:rerun-if-changed={core}");
    println!("cargo:rustc-env=DN7_CORE={core}");
}
