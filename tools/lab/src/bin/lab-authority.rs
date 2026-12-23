use dn7_relay_lab::authority::{Fault, Lab};
use std::{path::PathBuf, process::ExitCode, time::Duration};
#[tokio::main]
async fn main() -> ExitCode {
    if let Some(dir) = std::env::args_os().nth(1)
        && let Ok(lab) = Lab::load(&PathBuf::from(dir), Duration::from_secs(60), Fault::None)
        && lab.run().await.is_ok()
    {
        return ExitCode::SUCCESS;
    }
    eprintln!(
        "Isolated test authority stopped. Check the private lab directory and loopback ports."
    );
    ExitCode::FAILURE
}
