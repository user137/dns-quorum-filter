//! T-305 batch 7b — the server edition as a Windows service. SCM starts
//! `dnsqb-service --supervised --data-dir <dir> --windows-service`; this runs
//! the same [`crate::orchestrate`] start-up inside `dnsqb_winsvc`'s
//! dispatcher. SCM's Stop asks for the same graceful shutdown as SIGTERM;
//! `Running` is reported only once the listeners are bound. A start-up
//! failure exits the process without reporting a stop (as on Linux), which
//! SCM records as an unexpected termination and follows with its recovery
//! actions.

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use crate::orchestrate::ServiceHooks;
use crate::RunMode;

/// The service name `packaging/windows-server/install-service.ps1` creates.
/// SCM ignores it for a service in its own process, but it names the
/// dispatcher entry.
const SERVICE_NAME: &str = "dnsqb-service";

/// After `run_with` returns (its final flushes already awaited), what is left
/// on the runtime — a blocking OS lookup, say — gets this long, so `Stopped`
/// is reported inside the 30 s the service manager was told to wait.
const RUNTIME_SHUTDOWN_LIMIT: Duration = Duration::from_secs(5);

/// Runs `mode` as the Windows service; returns once it has stopped.
#[must_use]
pub fn run_windows_service(mode: RunMode) -> ExitCode {
    let stop = Arc::new(tokio::sync::Notify::new());
    let on_stop = {
        let stop = Arc::clone(&stop);
        move || stop.notify_one()
    };
    let result = dnsqb_winsvc::run(SERVICE_NAME, on_stop, move |status| {
        // Nothing is logged yet (the log file opens in `run_with`); SCM
        // records the exit code.
        let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        else {
            return 1;
        };
        let ready = Box::new(move || {
            if let Err(err) = status.running() {
                tracing::warn!("could not report the running state to the service manager: {err}");
            }
        });
        runtime.block_on(crate::orchestrate::run_with(
            mode,
            Some(ServiceHooks { stop, ready }),
        ));
        runtime.shutdown_timeout(RUNTIME_SHUTDOWN_LIMIT);
        0
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // Run from a console, not by SCM: say so where the user looks.
            let cause = std::error::Error::source(&err)
                .map(|cause| format!(" ({cause})"))
                .unwrap_or_default();
            // A closed stderr is not worth a panic (T-246); the exit code
            // still says it failed.
            let _ = writeln!(
                std::io::stderr(),
                "dnsqb-service: not started by the Windows service manager: {err}{cause}"
            );
            ExitCode::FAILURE
        }
    }
}
