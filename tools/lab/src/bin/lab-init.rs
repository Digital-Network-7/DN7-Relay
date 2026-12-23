//! Initialize a disposable, loopback-only lab.
use std::{env, path::Path, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let (dir, web) = match args.as_slice() {
        [dir] => (dir, false),
        [mode, dir] if mode == "--web" => (dir, true),
        _ => {
            eprintln!("usage: lab-init [--web] <new-directory>");
            return ExitCode::FAILURE;
        }
    };
    match dn7_relay_lab::setup::init_for_origin(Path::new(dir), [17443, 19090, 18443, 19443], web) {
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
