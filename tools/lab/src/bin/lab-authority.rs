use dn7_relay_lab::authority::{Fault, Lab};
use std::{process::ExitCode, time::Duration};

async fn start() -> dn7_relay::Result<()> {
    let (dir, fixture) = dn7_relay_lab::arguments()?;
    let mut lab = Lab::load(&dir, Duration::from_secs(60), Fault::None)?;
    if let Some(ssh) = fixture {
        lab = lab.with_ssh(ssh)?;
    }
    lab.run().await
}
#[tokio::main]
async fn main() -> ExitCode {
    if start().await.is_ok() {
        return ExitCode::SUCCESS;
    }
    eprintln!(
        "Isolated test authority stopped. Check the private lab directory and loopback ports."
    );
    ExitCode::FAILURE
}
