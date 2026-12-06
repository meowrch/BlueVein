//! macOS support (10.13 through 26+).
//!
//! Entry point and CLI live here; the backend is split into:
//! * `bluetooth` — `BluetoothManager` implementation over `system_profiler`
//!   plus a key store;
//! * `keychain` — System keychain storage (macOS 12+);
//! * `plist_store` — legacy bluetoothd preferences storage (10.13-11);
//! * `store` — shared storage trait, version selection and byte-order
//!   conversions;
//! * `monitor` — polling monitor (the Windows design);
//! * `service` — launchd install/uninstall/start/stop;
//! * `system` — `sw_vers`, `csrutil`, `system_profiler`, `diskutil`.

mod bluetooth;
mod doctor;
mod keychain;
pub(crate) mod logfile;
mod monitor;
mod plist_store;
mod selftest;
mod service;
mod store;
pub(crate) mod system;

#[cfg(target_os = "macos")]
mod shutdown {
    //! SIGTERM (used by `launchctl stop`) must reach the same graceful path as
    //! SIGINT so `release_mounted_efi` runs. `ctrlc` 3.5+ links Foundation on
    //! macOS and cannot be used in an SDK-free cross-build, so the handlers are
    //! installed directly with `libc::signal` and only touch atomics.

    use std::error::Error;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

    static REQUESTED: AtomicBool = AtomicBool::new(false);
    static SIGNAL: AtomicI32 = AtomicI32::new(0);

    extern "C" fn request_shutdown(signal: libc::c_int) {
        SIGNAL.store(signal, Ordering::SeqCst);
        REQUESTED.store(true, Ordering::SeqCst);
    }

    pub fn install() -> Result<(), Box<dyn Error>> {
        for signal in [libc::SIGINT, libc::SIGTERM] {
            // SAFETY: the handler is async-signal-safe (it only stores into
            // atomics) and stays installed for the lifetime of the process.
            let previous =
                unsafe { libc::signal(signal, request_shutdown as libc::sighandler_t) };
            if previous == libc::SIG_ERR {
                return Err(format!(
                    "Cannot install the macOS shutdown handler for signal {signal}: {}",
                    std::io::Error::last_os_error()
                )
                .into());
            }
        }
        Ok(())
    }

    pub fn requested() -> bool {
        REQUESTED.load(Ordering::SeqCst)
    }

    /// A line for the log after a graceful shutdown, naming the signal.
    pub fn message() -> Option<&'static str> {
        if !requested() {
            return None;
        }
        Some(match SIGNAL.load(Ordering::SeqCst) {
            libc::SIGTERM => "shutting down on SIGTERM",
            libc::SIGINT => "shutting down on SIGINT",
            _ => "shutting down",
        })
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn shutdown_requested() -> bool {
    shutdown::requested()
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn shutdown_requested() -> bool {
    false
}

use crate::efi::EfiContext;
use crate::log;
use crate::sync::SyncManager;
use std::error::Error;
use std::sync::atomic::AtomicBool;
#[cfg(not(target_os = "macos"))]
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// macOS entry point, called from `main` on `target_os = "macos"`.
pub fn run() -> Result<(), Box<dyn Error>> {
    // Install before mounting anything: launchd stops the daemon with SIGTERM.
    #[cfg(target_os = "macos")]
    shutdown::install()?;

    if std::env::args().any(|argument| argument == "--service") {
        // Tell the logger that launchd already captures stdout; see logger.rs.
        std::env::set_var("BLUEVEIN_LAUNCHD_CAPTURE", "1");
        std::env::set_var("BLUEVEIN_SERVICE", "1");
        return service::run_service();
    }

    let arguments: Vec<String> = std::env::args().skip(1).collect();
    // Help, doctor and status are console-only: they must not create
    // /Library/Logs, and a normal user must not see file-permission errors.
    // File logging opens lazily on the first log line of a command that needs it.
    #[cfg(target_os = "macos")]
    if command_needs_log_file(&arguments) {
        crate::logger::enable_file_logging();
    }

    log!("[BlueVein] Starting macOS service...");
    if arguments.is_empty() {
        log!("[BlueVein] Running in standalone mode...");
        return run_sync_loop();
    }

    match arguments[0].as_str() {
        "audit-sync" | "--audit-sync" | "sync-once" | "--sync-once" | "repair-efi-only" => {
            if arguments.len() != 1 {
                return Err("Usage: bluevein [audit-sync|sync-once|repair-efi-only]".into());
            }
            let audit = matches!(arguments[0].as_str(), "audit-sync" | "--audit-sync");
            let repair = arguments[0] == "repair-efi-only";
            run_once(audit, repair)
        }
        "install" => single_argument(&arguments, service::install_service),
        "uninstall" => single_argument(&arguments, service::uninstall_service),
        "start" => single_argument(&arguments, service::start_service),
        "stop" => single_argument(&arguments, service::stop_service),
        "status" => single_argument(&arguments, service::status_service),
        "doctor" => single_argument(&arguments, doctor::run_doctor),
        "selftest" => selftest::run_selftest(&arguments[1..]),
        _ => {
            log!("BlueVein - Bluetooth Synchronization Service");
            log!("\nUsage:");
            log!("  bluevein audit-sync - Preview synchronization without changing keys");
            log!("  bluevein sync-once  - Synchronize once, then exit");
            log!("  bluevein repair-efi-only - Publish local keys to EFI without local writes");
            log!("  bluevein install    - Install launchd service (requires root)");
            log!("  bluevein uninstall  - Uninstall launchd service (requires root)");
            log!("  bluevein start      - Start launchd service (requires root)");
            log!("  bluevein stop       - Stop launchd service (requires root)");
            log!("  bluevein status     - Show launchd service status");
            log!("  bluevein doctor     - Run read-only macOS diagnostics");
            log!("  bluevein selftest   - Write a diagnostic report; optional reversible import tests");
            log!("  bluevein --service  - Run in the foreground under launchd");
            Ok(())
        }
    }
}

/// Whether this invocation performs work whose log line should also reach the
/// system log file. `doctor`, `status` and the help screen are read-only for
/// ordinary users, so they stay console-only and never create the file.
pub(crate) fn command_needs_log_file(arguments: &[String]) -> bool {
    match arguments.first().map(String::as_str) {
        None => true, // standalone monitor loop
        Some(
            "audit-sync"
            | "--audit-sync"
            | "sync-once"
            | "--sync-once"
            | "repair-efi-only"
            | "install"
            | "uninstall"
            | "start"
            | "stop",
        ) => true,
        // doctor, status, --help/-h/help and unknown commands print to stdout.
        Some(_) => false,
    }
}

fn single_argument(
    arguments: &[String],
    command: fn() -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    if arguments.len() != 1 {
        return Err(format!(
            "Usage: bluevein {}",
            arguments[0]
        )
        .into());
    }
    command()
}

fn run_once(audit: bool, repair: bool) -> Result<(), Box<dyn Error>> {
    let result = run_once_inner(audit, repair);
    // Do not leave an ESP mounted when this process mounted it.
    system::release_mounted_efi();
    result
}

fn run_once_inner(audit: bool, repair: bool) -> Result<(), Box<dyn Error>> {
    let manager = Box::new(bluetooth::MacosBluetoothManager::new()?);
    let context = EfiContext::from_env();
    context.validate()?;
    let mut sync = SyncManager::new(manager, context);
    if audit {
        sync.preview_bidirectional()
    } else if repair {
        sync.repair_efi_only()
    } else {
        sync.sync_bidirectional()
    }
}

fn run_sync_loop() -> Result<(), Box<dyn Error>> {
    let result = run_sync_loop_inner();
    // Only volumes mounted by BlueVein are unmounted; a pre-existing mount is
    // left in place for the user.
    system::release_mounted_efi();
    result
}

fn run_sync_loop_inner() -> Result<(), Box<dyn Error>> {
    let bt_manager = Box::new(bluetooth::MacosBluetoothManager::new()?);

    let efi_context = EfiContext::from_env();
    efi_context.validate()?;

    let mut sync_manager = SyncManager::new(bt_manager, efi_context);
    let running = Arc::new(AtomicBool::new(true));
    sync_manager.set_running_flag(running.clone());

    log!("[BlueVein] Performing initial bidirectional sync...");
    // The daemon runs under launchd with KeepAlive. "Bluetooth is turned off"
    // and other snapshot read failures are temporary, so they must not exit
    // the process: the monitor retries the initial sync while it polls. Missing
    // EFI/root problems already failed in `validate` above and still exit.
    let mut retry_initial_sync = false;
    if let Err(error) = sync_manager.sync_bidirectional() {
        if error.downcast_ref::<crate::sync::UnfinishedRemovals>().is_some() {
            log!("[BlueVein] Continuing after {}", error);
        } else {
            log!(
                "[BlueVein] Initial synchronization failed; the monitor will retry it without a restart: {}",
                error
            );
            retry_initial_sync = true;
        }
    }

    // macOS installs SIGINT and SIGTERM handlers in `run` (`shutdown`); other
    // targets that compile the macOS backend for tests keep `ctrlc`.
    #[cfg(not(target_os = "macos"))]
    {
        let running_clone = running.clone();
        ctrlc::set_handler(move || {
            log!("\n[BlueVein] Shutting down...");
            running_clone.store(false, Ordering::Relaxed);
        })
        .ok();
    }

    log!("[BlueVein] Starting Bluetooth monitoring...");
    let result = monitor::monitor_bluetooth_changes(sync_manager, running, retry_initial_sync);
    #[cfg(target_os = "macos")]
    if let Some(message) = shutdown::message() {
        log!("[BlueVein] {}", message);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_only_commands_do_not_enable_the_log_file() {
        for command in ["doctor", "status", "selftest", "--help", "-h", "help", "unknown"] {
            assert!(
                !command_needs_log_file(&[command.to_string()]),
                "{command} must not create a log file"
            );
        }
        assert!(
            command_needs_log_file(&[]),
            "the standalone monitor loop keeps its durable log"
        );
    }

    #[test]
    fn work_commands_enable_the_log_file() {
        for command in [
            "audit-sync",
            "--audit-sync",
            "sync-once",
            "--sync-once",
            "repair-efi-only",
            "install",
            "uninstall",
            "start",
            "stop",
        ] {
            assert!(
                command_needs_log_file(&[command.to_string()]),
                "{command} should log to the system file"
            );
        }
    }
}
