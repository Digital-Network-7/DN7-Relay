//! Keep direct Cargo builds subject to the same offline check as CI.
use std::process::Command;

fn main() {
    for path in ["core.lock", "scripts/core.sh", ".deps/DN7-Core-transfer-v1"] {
        println!("cargo:rerun-if-changed={path}");
    }
    let checked = Command::new("sh")
        .args(["scripts/core.sh", "check"])
        .status()
        .expect("run the Core revision check with sh");
    assert!(checked.success(), "Core checkout verification failed");
}
