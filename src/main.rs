//! No lab credentials, simulated target, or public authorization fallback.
use dn7_relay::{Result, config::Settings, runtime, tls::Identity};
use std::{env, path::PathBuf, process::ExitCode};
async fn command() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let (Some(mode), Some(dir)) = (args.next(), args.next()) else {
        return Err(
            "usage: dn7-relay --check|--standby|--local|--local-files|--local-routes <configuration-directory> [--metering-dir <directory>]"
                .into(),
        );
    };
    let dir = PathBuf::from(dir);
    let meter = match (args.next(), args.next(), args.next()) {
        (None, None, None) => None,
        (Some(flag), Some(path), None)
            if flag == "--metering-dir" && (mode == "--local" || mode == "--local-files") =>
        {
            Some(PathBuf::from(path))
        }
        _ => return Err("invalid role options".into()),
    };
    if mode == "--local-routes" {
        return dn7_relay::routes::run(&dir).await;
    }
    if mode == "--local-files" {
        return dn7_relay::files::run_authorized(&dir, meter.as_deref()).await;
    }
    if mode == "--local" {
        return dn7_relay::managed::run(&dir, meter.as_deref()).await;
    }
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
    if let Err(error) = command().await {
        if let Some(reason) = error.downcast_ref::<dn7_relay::managed::MeteredServiceStopped>() {
            eprintln!("{reason}");
            return ExitCode::FAILURE;
        }
        eprintln!(
            "Startup refused. Check settings, TLS identity and mode (--check, --standby, --local, --local-files or --local-routes)."
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
