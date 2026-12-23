//! Isolated test material for the two-role loopback lab.
use dn7_relay::Result;
use std::{env, path::Path, process::ExitCode};
fn init() -> Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let [root, terminal, files] = args.as_slice() else {
        return Err("invalid arguments".into());
    };
    dn7_relay_lab::setup::metering(Path::new(root), [terminal.parse()?, files.parse()?])
}
fn main() -> ExitCode {
    if init().is_err() {
        eprintln!("Expected a fresh directory and two distinct lab instances");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
