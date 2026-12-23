//! The simulated target cannot open a TCP connection or authenticate to SSH.
use dn7_relay::{config::Settings, runtime, tls::Identity};
use dn7_relay_lab::{lab_settings, sim::Simulated};
use std::{path::PathBuf, process::ExitCode};

#[tokio::main]
async fn main() -> ExitCode {
    if start().await.is_err() {
        eprintln!("Lab Relay refused startup. Use a fresh loopback lab directory.");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
async fn start() -> dn7_relay::Result<()> {
    let dir = PathBuf::from(std::env::args_os().nth(1).ok_or("expected lab directory")?);
    let (settings, _): (Settings, _) = lab_settings(&dir)?;
    let tls = Identity::load(&dir)?;
    // Boot credentials are single-use, even after a crash.
    std::fs::File::create_new(dir.join("instance.claimed"))?;
    runtime::run(settings, tls, Simulated::default()).await
}
