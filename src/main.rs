//! No lab credentials, simulated target, or public authorization fallback.
use dn7_relay::{Result, config::Settings, runtime, tls::Identity};
use std::{env, path::PathBuf, process::ExitCode};
async fn command() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let (Some(mode), Some(dir), None) = (args.next(), args.next(), args.next()) else {
        return Err("usage: dn7-relay --check|--standby <configuration-directory>".into());
    };
    let dir = PathBuf::from(dir);
    let settings = Settings::read(&dir)?;
    Identity::load(&dir)?;
    if mode == "--check" {
        println!("Settings and TLS material loaded. Live admission is disabled.");
        Ok(())
    } else if mode == "--standby" {
        runtime::standby(settings).await
    } else {
        Err("Live admission requires an approved target policy".into())
    }
}
#[tokio::main]
async fn main() -> ExitCode {
    if command().await.is_err() {
        eprintln!("Startup refused. Check settings, TLS identity and mode (--check or --standby).");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
