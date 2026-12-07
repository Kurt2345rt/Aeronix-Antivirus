//! The Windows service: real-time protection that keeps running when the window is closed or nobody
//! is signed in. Runs as LocalSystem, started by the Service Control Manager with `--service`.

use std::ffi::OsString;
use std::sync::mpsc;
use std::time::Duration;

use aeronix_core::{log, monitors, paths, services::SERVICE_NAME, settings};
use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

define_windows_service!(ffi_service_main, service_main);

pub fn run() {
    if service_dispatcher::start(SERVICE_NAME, ffi_service_main).is_err() {
        crate::message_box("Aeronix Antivirus", "This option is used by Windows to start the protection service. Open Aeronix normally instead.", false);
    }
}

fn status(state: ServiceState, accept: ServiceControlAccept, wait: Duration) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: wait,
        process_id: None,
    }
}

fn service_main(_args: Vec<OsString>) {
    let (tx, rx) = mpsc::channel::<()>();
    let handler = move |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            let _ = tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(h) = service_control_handler::register(SERVICE_NAME, handler) else { return };
    let _ = h.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, Duration::ZERO));

    // Return to the SCM quickly; loading signatures can take a few seconds.
    std::thread::spawn(|| match aeronix_core::init(paths::Role::Service) {
        Ok(()) => {
            monitors::start();
            log::write("Protection service started");
        }
        Err(e) => log::write(format!("Protection service failed to start: {e:#}")),
    });

    let _ = rx.recv();
    let _ = h.set_service_status(status(ServiceState::StopPending, ServiceControlAccept::empty(), Duration::from_secs(10)));
    monitors::stop();
    settings::ConfigWatcher::stop();
    log::write("Protection service stopped");
    let _ = h.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), Duration::ZERO));
}
