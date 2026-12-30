// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/mtr.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! mtr-windows: an unofficial Windows port of mtr, the network diagnostic tool that combines traceroute and ping.

#[cfg(not(windows))]
compile_error!("mtr-windows targets Windows; use upstream mtr elsewhere");

mod address;
mod analysis;
mod background;
mod cli;
mod fields;
mod monitor;
mod output;
mod probe;
mod resolve;
mod session;
mod trace;
mod tui;

use std::ffi::OsString;
use std::fmt::Display;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cli::{CliError, Command};

fn main() -> ExitCode {
    let environment = std::env::var("MTR_OPTIONS").ok();
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let failure = failure_code(environment.as_deref(), &arguments);

    let command = match cli::parse(environment.as_deref(), arguments.iter().cloned()) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("mtr: {error}");

            if matches!(error, CliError::Usage(_)) {
                eprint!("{}", cli::USAGE);
            }

            return failure;
        }
    };

    let options = match command {
        Command::Run(options) => *options,
        Command::Help => {
            print!("{}", cli::USAGE);
            return ExitCode::SUCCESS;
        }
        Command::Version { verbose } => {
            print!("{}", cli::version_text(verbose));
            return ExitCode::SUCCESS;
        }
        Command::Stop(folder) => return stop(&folder),
    };

    if let Some(folder) = options.log.as_deref()
        && options.background
        && !background::is_child()
    {
        return start_background(&arguments, folder);
    }

    match session::run(options) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            if !error.is_broken_pipe() {
                complain(error);
            }

            failure
        }
    }
}

fn start_background(arguments: &[OsString], folder: &Path) -> ExitCode {
    match background::start(arguments) {
        Ok(process) => {
            let folder = full_path(folder);
            println!(
                "mtr is running in the background as process {process}.\n\
                 Logs: {0}\n\
                 Stop: mtr --stop \"{0}\"",
                folder.display()
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            complain(error);
            ExitCode::FAILURE
        }
    }
}

fn stop(folder: &Path) -> ExitCode {
    match background::stop(folder) {
        Ok(()) => {
            println!("mtr has stopped. Logs: {}", full_path(folder).display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            complain(error);
            ExitCode::FAILURE
        }
    }
}

/// The absolute path without a last backslash, which would escape a quote on the command line.
fn full_path(folder: &Path) -> PathBuf {
    std::path::absolute(folder)
        .unwrap_or_else(|_| folder.to_owned())
        .components()
        .collect()
}

/// `eprintln` would panic in a background process whose reader is gone.
fn complain(message: impl Display) {
    let _ = writeln!(io::stderr(), "mtr: {message}");
}

/// Monitoring systems read 1 as a warning, so with `--check` a failure of mtr itself is 3.
fn failure_code(environment: Option<&str>, arguments: &[OsString]) -> ExitCode {
    let is_in_environment = environment
        .is_some_and(|options| options.split_whitespace().any(|option| option == "--check"));

    if is_in_environment || arguments.iter().any(|argument| argument == "--check") {
        return ExitCode::from(3);
    }

    ExitCode::FAILURE
}
