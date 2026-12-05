//! Command-line entry point for `pxeserve`.
//!
//! Parses the arguments, validates the whole configuration, prints the plan and the warning
//! for full DHCP mode, then binds and serves until told to stop.
//!
//! # Stopping
//!
//! `std` has no signal API, and installing a Ctrl-C handler needs either a crate or `unsafe`
//! (the workspace forbids it), so Ctrl-C is not intercepted: the console's default action ends
//! the process at once. A clean shutdown, which flushes the log, closes the sockets and aborts
//! transfers, is requested instead by
//!
//! * a line `q`, `quit`, `stop` or `exit` on standard input (a second one exits at once), or
//! * the creation of the file named by the environment variable `PXESERVE_STOP_FILE`.
//!
//! Standard input at end of file does not stop the server. Because Ctrl-C bypasses the clean
//! path, the log is flushed every quarter second so a kill loses at most that much.

use std::io::BufRead;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use pxeserve::cli::{self, CliError, Command};
use pxeserve::config::Config;
use pxeserve::limits::{Limits, SystemClock};
use pxeserve::logging::{HexCapture, PacketLog};
use pxeserve::server::Server;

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
        Ok(config) => run(&config),
        Err(e) => {
            eprintln!("pxeserve: configuration error: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(config: &Config) -> ExitCode {
    let limits = match Limits::from_pairs(&config.limits) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("pxeserve: configuration error: {e}");
            return ExitCode::from(2);
        }
    };
    let stop_file = std::env::var_os("PXESERVE_STOP_FILE").map(PathBuf::from);
    if stop_file.as_ref().is_some_and(|p| p.exists()) {
        eprintln!("pxeserve: PXESERVE_STOP_FILE already exists; remove it first");
        return ExitCode::from(2);
    }
    let log = match open_log(config) {
        Ok(l) => Arc::new(l),
        Err(e) => {
            eprintln!("pxeserve: cannot open the log: {e}");
            return ExitCode::from(2);
        }
    };
    if let Some(warning) = config.dhcp_warning() {
        eprintln!("{warning}");
    }
    print!("{}", config.startup_message());
    let server = match Server::start(config, Arc::clone(&log), limits) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("pxeserve: {e}");
            return ExitCode::FAILURE;
        }
    };
    for note in server.notes() {
        println!("note: {note}");
    }
    let a = server.addrs();
    println!(
        "listening: dhcp {:?}, proxy {:?}, tftp {:?}, http {:?}",
        a.dhcp, a.proxy, a.tftp, a.http
    );
    println!(
        "stop with `quit` on standard input or by creating PXESERVE_STOP_FILE; Ctrl-C ends the process without a clean shutdown"
    );

    let (tx, rx) = mpsc::channel::<()>();
    spawn_stdin_watcher(tx.clone());
    let mut echoed = Echo::default();
    loop {
        if rx.recv_timeout(Duration::from_millis(250)).is_ok() {
            break;
        }
        log.flush();
        echoed.print(&log);
        if stop_file.as_ref().is_some_and(|p| p.exists()) {
            break;
        }
    }
    println!("shutting down");
    let report = server.shutdown();
    echoed.print(&log);
    println!(
        "stopped: {} threads joined, {} left running, {:?}",
        report.joined, report.detached, report.elapsed
    );
    drop(tx);
    ExitCode::SUCCESS
}

fn open_log(config: &Config) -> std::io::Result<PacketLog> {
    let log = PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory();
    match &config.log_file {
        Some(path) => log
            .with_file_outside(path, &config.root)
            .map_err(|e| std::io::Error::other(e.to_string())),
        None => Ok(log),
    }
}

/// A line on standard input asks for a stop; a second one exits at once.
fn spawn_stdin_watcher(tx: mpsc::Sender<()>) {
    let _ = std::thread::Builder::new()
        .name("pxeserve-stdin".to_owned())
        .spawn(move || {
            let mut asked = false;
            for line in std::io::stdin().lock().lines() {
                let Ok(line) = line else { break };
                if matches!(line.trim(), "q" | "quit" | "stop" | "exit") {
                    if asked {
                        std::process::exit(1);
                    }
                    asked = true;
                    let _ = tx.send(());
                }
            }
        });
}

/// Prints decision lines to standard output once each, from the log's memory sink.
#[derive(Default)]
struct Echo {
    last: Option<String>,
}

impl Echo {
    fn print(&mut self, log: &PacketLog) {
        let lines = log.lines();
        let start = self
            .last
            .as_ref()
            .and_then(|l| lines.iter().rposition(|x| x == l))
            .map_or(0, |i| i + 1);
        for line in &lines[start..] {
            println!("{line}");
        }
        if let Some(l) = lines.last() {
            self.last = Some(l.clone());
        }
    }
}
