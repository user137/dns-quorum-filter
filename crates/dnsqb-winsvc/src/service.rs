use std::ffi::OsString;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_dispatcher;

pub use windows_service::Error;

/// How long a start may take before SCM gives up: the TLS key, the config,
/// the listeners and the persisted state all load before `Running`.
const START_WAIT: Duration = Duration::from_secs(60);

/// How long a stop may take before SCM gives up: the service drains
/// connections for up to 5 s, then flushes its state for up to 10 s.
const STOP_WAIT: Duration = Duration::from_secs(30);

type Body = Box<dyn FnOnce(Status) -> u32 + Send>;
type OnStop = Box<dyn Fn() + Send + Sync>;

struct Pending {
    name: &'static str,
    on_stop: OnStop,
    body: Body,
}

/// Handed from [`run`] to the service-main thread SCM starts; the dispatcher
/// takes a bare function pointer, so there is no other way across.
static PENDING: Mutex<Option<Pending>> = Mutex::new(None);

/// Reports the service's state to SCM.
#[derive(Clone, Copy)]
pub struct Status {
    handle: ServiceStatusHandle,
}

impl std::fmt::Debug for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Status")
    }
}

impl Status {
    /// The service is up: call once its listeners are bound, so `sc start`
    /// does not report a start that is about to fail.
    ///
    /// # Errors
    ///
    /// SCM refused the report.
    pub fn running(self) -> Result<(), Error> {
        report(
            self.handle,
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            ServiceExitCode::Win32(0),
            Duration::ZERO,
        )
    }
}

/// Runs this process as the Windows service `name`. Blocks until the service
/// has stopped. `on_stop` is called (on an SCM thread) for Stop and
/// Shutdown, after `StopPending` is reported; `body` runs the service on the
/// service-main thread, calls [`Status::running`] when it is up, and returns
/// its exit code (non-zero: SCM's recovery actions apply).
///
/// # Errors
///
/// The process was not started by SCM, or the dispatcher failed.
pub fn run<S, B>(name: &'static str, on_stop: S, body: B) -> Result<(), Error>
where
    S: Fn() + Send + Sync + 'static,
    B: FnOnce(Status) -> u32 + Send + 'static,
{
    *PENDING.lock().unwrap_or_else(PoisonError::into_inner) = Some(Pending {
        name,
        on_stop: Box::new(on_stop),
        body: Box::new(body),
    });
    service_dispatcher::start(name, ffi::entry())
}

#[allow(unsafe_code)]
mod ffi {
    // SAFETY: the macro's only `unsafe` reads the argument array SCM hands to
    // service-main: `argc` pointers to NUL-terminated UTF-16 strings, valid for
    // the duration of that call, which is where they are copied into
    // `OsString`s.
    windows_service::define_windows_service!(ffi_service_main, service_main);

    /// The macro's function is private to this module.
    pub(super) fn entry() -> extern "system" fn(u32, *mut *mut u16) {
        ffi_service_main
    }

    fn service_main(arguments: Vec<std::ffi::OsString>) {
        super::service_main(arguments);
    }
}

fn service_main(_arguments: Vec<OsString>) {
    let Some(pending) = PENDING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
    else {
        // SCM starts service-main once per dispatcher; a second call has
        // nothing to run.
        return;
    };
    let registered: Arc<OnceLock<ServiceStatusHandle>> = Arc::new(OnceLock::new());
    let handler_handle = Arc::clone(&registered);
    let on_stop = pending.on_stop;
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(handle) = handler_handle.get() {
                // A refused report changes nothing about stopping; SCM keeps
                // the previous state until `Stopped`.
                let _ = report(
                    *handle,
                    ServiceState::StopPending,
                    ServiceControlAccept::empty(),
                    ServiceExitCode::Win32(0),
                    STOP_WAIT,
                );
            }
            on_stop();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(handle) = service_control_handler::register(pending.name, handler) else {
        // Without a handle nothing can be reported: returning ends the
        // dispatcher, and SCM records the service as failed to start.
        return;
    };
    // `set` fails only if already set; it is set once, here.
    let _ = registered.set(handle);
    // A refused report: SCM times the start out after START_WAIT, which is
    // the failure it would report anyway.
    let _ = report(
        handle,
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        START_WAIT,
    );
    let code = (pending.body)(Status { handle });
    let exit_code = if code == 0 {
        ServiceExitCode::Win32(0)
    } else {
        ServiceExitCode::ServiceSpecific(code)
    };
    // The process is about to end; SCM notices that too.
    let _ = report(
        handle,
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit_code,
        Duration::ZERO,
    );
}

fn report(
    handle: ServiceStatusHandle,
    state: ServiceState,
    controls_accepted: ServiceControlAccept,
    exit_code: ServiceExitCode,
    wait_hint: Duration,
) -> Result<(), Error> {
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted,
        exit_code,
        checkpoint: u32::from(pending),
        wait_hint,
        process_id: None,
    })
}
