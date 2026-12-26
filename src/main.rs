//! No lab credentials, simulated target, or public authorization fallback.
use dn7_relay::{Result, config::Settings, runtime, tls::Identity};
use std::{env, path::PathBuf, process::ExitCode};
async fn command() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let (Some(mode), Some(dir)) = (args.next(), args.next()) else {
        return Err(
            "usage: dn7-relay --check|--verify-server|--unpaired|--standby|--local|--local-files|--local-routes|--local-networks <configuration-directory> [--metering-dir <directory>]"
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
    if mode == "--verify-server" {
        dn7_relay::preflight::verify_server(&dir).await?;
        println!("Server identity verified. Admission remains disabled.");
        return Ok(());
    }
    if mode == "--local-networks" {
        return dn7_relay::networks::run(&dir).await;
    }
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
    if mode == "--unpaired" {
        return runtime::unpaired(settings).await;
    }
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
// Keep the default unwinding behavior. Only replace the diagnostic, before
// creating the runtime. Panic payloads and backtraces can include user data.
fn install_panic_reporter() {
    use std::io::Write;
    std::panic::set_hook(Box::new(|_| {
        let _ = std::io::stderr()
            .write_all(b"DN7 Relay encountered an internal error. Panic details withheld.\n");
    }));
}

fn main() -> ExitCode {
    install_panic_reporter();
    run()
}

#[tokio::main]
async fn run() -> ExitCode {
    if let Err(error) = command().await {
        if let Some(reason) = error.downcast_ref::<dn7_relay::managed::MeteredServiceStopped>() {
            eprintln!("{reason}");
            return ExitCode::FAILURE;
        }
        eprintln!(
            "Startup refused. Check settings, TLS identity and mode (--check, --verify-server, --unpaired, --standby, --local, --local-files, --local-routes or --local-networks)."
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::{env, panic, process::Command};

    #[test]
    fn a_panic_never_prints_credentials_or_backtraces() {
        const CHILD: &str = "DN7_PANIC_FIXTURE_CHILD";
        const PRIVATE: &str = "dn7-synthetic-private-content";
        // Panic hooks are process-wide. Trigger one only in an isolated copy
        // of this test binary, never via a special mode in the shipped relay.
        if env::var_os(CHILD).is_some() {
            super::install_panic_reporter();
            assert!(panic::catch_unwind(|| panic!("{PRIVATE}")).is_err());
            return;
        }
        let child = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::a_panic_never_prints_credentials_or_backtraces",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("RUST_BACKTRACE", "full")
            .output()
            .unwrap();
        assert!(child.status.success());
        assert!(!String::from_utf8_lossy(&child.stdout).contains(PRIVATE));
        assert!(!String::from_utf8_lossy(&child.stderr).contains(PRIVATE));
        assert!(
            child.stderr == b"DN7 Relay encountered an internal error. Panic details withheld.\n"
        );
    }
}
