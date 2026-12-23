//! The default target cannot access SSH. --openssh selects one test fixture.
use dn7_relay::{config::Settings, runtime, tls::Identity};
use dn7_relay_lab::{lab_settings, sim::Simulated};
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    if start().await.is_err() {
        eprintln!("Lab Relay refused startup. Use a fresh loopback lab directory.");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
async fn start() -> dn7_relay::Result<()> {
    let (dir, fixture) = dn7_relay_lab::arguments()?;
    let (settings, _): (Settings, _) = lab_settings(&dir)?;
    let tls = Identity::load(&dir)?;
    // Boot credentials are single-use, even after a crash.
    std::fs::File::create_new(dir.join("instance.claimed"))?;
    let books = dn7_relay::usage::LocalBooks::new(uuid::Uuid::parse_str(
        &std::fs::read_to_string(dir.join("instance.id"))?,
    )?)?;
    match fixture {
        Some(policy) => runtime::run(settings, tls, dn7_relay::ssh::Ssh(policy), books).await,
        None => runtime::run(settings, tls, Simulated::default(), books).await,
    }
}
