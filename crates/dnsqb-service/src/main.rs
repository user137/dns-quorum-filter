// Release/MSIX: no console window (T-181). Debug keeps the console so a
// `cargo run` still shows `tracing` on stdout — same split as `dnsqb-tray`.
// The server edition (`server` feature, T-305 batch 5) is a console program.
#![cfg_attr(
    all(not(debug_assertions), not(feature = "server")),
    windows_subsystem = "windows"
)]
#![forbid(unsafe_code)]
#![warn(clippy::pedantic)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! `dnsqb-service` binary entry point. All orchestration lives in
//! `dnsqb_service::run` (T-210, DECISIONS.md 2026-09-11) — this file used to
//! carry that logic directly, but `main.rs` is a separate crate that links
//! the lib externally, so keeping it here forced ~20 internal helpers
//! (persistence/updater loop entry points, `serve`, `AppState`, …) to stay
//! `pub` at the crate root for no reason other than this one file needing
//! them. See `dnsqb_service::orchestrate`'s module doc for the moved code
//! and its own doc comments (unchanged by the move).

use std::io::Write;
use std::process::ExitCode;

/// A refused command line (`sysexits.h` `EX_USAGE`).
const EXIT_USAGE: u8 = 64;

#[tokio::main]
async fn main() -> ExitCode {
    // T-235 Батч 5.6: checked before anything else - no app-data dir, no
    // logging, no listener bind.
    if dnsqb_service::print_help_if_requested(dnsqb_service::CliHelpBinary::Service) {
        return ExitCode::SUCCESS;
    }
    match dnsqb_service::parse_service_args(std::env::args_os().skip(1)) {
        Ok(dnsqb_service::Invocation::Run(mode)) => {
            dnsqb_service::run(mode).await;
            ExitCode::SUCCESS
        }
        #[cfg(feature = "server")]
        Ok(dnsqb_service::Invocation::Cli(command)) => dnsqb_service::run_cli(&command).await,
        Err(err) => {
            // No console in the desktop release build; the exit code still
            // tells the caller. A closed stderr is not worth a panic (T-246).
            let _ = writeln!(std::io::stderr(), "dnsqb-service: {err}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}
