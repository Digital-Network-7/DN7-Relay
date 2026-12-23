//! Initialize a disposable, loopback-only lab.
use std::{env, path::Path, process::ExitCode};

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let (Some(dir), None) = (args.next(), args.next()) else {
        eprintln!("usage: lab-init <new-directory>");
        return ExitCode::FAILURE;
    };
    match dn7_relay_lab::setup::init(Path::new(&dir), [17443, 19090, 18443, 19443]) {
        Ok(()) => {
            println!("Loopback lab initialized. Certificates expire in 24 hours.");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Could not initialize a new lab directory. {error}");
            ExitCode::FAILURE
        }
    }
}
