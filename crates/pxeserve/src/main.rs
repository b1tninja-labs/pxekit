//! Command-line entry point for `pxeserve`.
//!
//! For now this parses the arguments, validates the whole configuration, prints the plan and exits.
//! No socket is opened.

use std::process::ExitCode;

use pxeserve::cli::{self, CliError, Command};

fn main() -> ExitCode {
    let mut args = Vec::new();
    for arg in std::env::args_os().skip(1) {
        if let Ok(s) = arg.into_string() {
            args.push(s);
        } else {
            eprintln!("pxeserve: {}", CliError::NotUnicode);
            return ExitCode::from(2);
        }
    }
    let invocation = match cli::parse(args) {
        Ok(Command::Help) => {
            print!("{}", cli::usage());
            return ExitCode::SUCCESS;
        }
        Ok(Command::Run(inv)) => *inv,
        Err(e) => {
            eprintln!("pxeserve: {e}");
            return ExitCode::from(2);
        }
    };
    match invocation.into_config() {
        Ok(config) => {
            if let Some(warning) = config.dhcp_warning() {
                eprintln!("{warning}");
            }
            print!("{}", config.startup_message());
            println!("configuration valid; sockets are not opened yet");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("pxeserve: configuration error: {e}");
            ExitCode::from(2)
        }
    }
}
