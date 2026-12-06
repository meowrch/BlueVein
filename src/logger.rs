//! Cross-platform logging module
//!
//! On Windows: logs to C:\ProgramData\BlueVein\bluevein.log
//! On Linux: logs to stdout (captured by systemd)
//! On macOS: logs to stdout (captured by launchd) and, when the process runs
//! as root with file logging enabled, to /Library/Logs/BlueVein/bluevein.log.
//!
//! File logging on macOS is explicitly enabled by the commands that need it
//! (`sync-once`, the monitor loop, service management). `--help`, `doctor` and
//! `status` stay console-only, so an ordinary user never sees permission
//! errors and no log file is created for read-only commands. The macOS file is
//! never rotated by BlueVein (and launchd does not rotate StandardOutPath
//! either). Use newsyslog or truncate the file manually if it grows too large;
//! the log intentionally survives uninstall.

#[cfg(target_os = "windows")]
use std::fs::{create_dir_all, OpenOptions};
#[cfg(target_os = "macos")]
use std::fs::File;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use std::io::Write;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(target_os = "windows", target_os = "macos"))]
use std::sync::Mutex;
#[cfg(target_os = "macos")]
use std::sync::OnceLock;
#[cfg(target_os = "windows")]
use std::path::PathBuf;

#[cfg(target_os = "windows")]
static LOGGER: once_cell::sync::Lazy<Mutex<Option<std::fs::File>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(init_logger()));

/// Several CLI commands never enable the file, so this starts `false` and the
/// file is only opened on the first log line after `enable_file_logging`.
#[cfg(target_os = "macos")]
static FILE_LOGGING: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "macos")]
static MACOS_LOGGER: OnceLock<Mutex<Option<File>>> = OnceLock::new();

#[cfg(target_os = "windows")]
fn init_logger() -> Option<std::fs::File> {
    // Use C:\ProgramData\BlueVein for logs (writable by SYSTEM)
    let log_dir = PathBuf::from("C:\\ProgramData\\BlueVein");

    if let Err(e) = create_dir_all(&log_dir) {
        eprintln!("[BlueVein] Failed to create log directory: {}", e);
        return None;
    }

    let log_path = log_dir.join("bluevein.log");

    match OpenOptions::new().create(true).append(true).open(&log_path) {
        Ok(file) => {
            eprintln!("[BlueVein] Logging to: {:?}", log_path);
            Some(file)
        }
        Err(e) => {
            eprintln!("[BlueVein] Failed to open log file: {}", e);
            None
        }
    }
}

/// Enable the macOS system log file for commands that perform work. The file
/// itself is still opened lazily on the next log line; help/doctor/status never
/// call this, so they create nothing.
#[cfg(target_os = "macos")]
pub fn enable_file_logging() {
    FILE_LOGGING.store(true, Ordering::Relaxed);
}

#[cfg(target_os = "macos")]
fn macos_log_file() -> &'static Mutex<Option<File>> {
    MACOS_LOGGER.get_or_init(|| {
        // When launchd runs the job, its StandardOutPath already captures
        // stdout into the same file; writing it again would duplicate lines.
        let launchd_capture = std::env::var("BLUEVEIN_LAUNCHD_CAPTURE")
            .is_ok_and(|value| value == "1")
            || std::env::var("XPC_SERVICE_NAME")
                .is_ok_and(|label| label == "com.bluevein.daemon");
        if launchd_capture {
            return Mutex::new(None);
        }
        let service = std::env::var("BLUEVEIN_SERVICE").is_ok_and(|value| value == "1");
        let crate::macos::logfile::LoggingSetup { log, warning } =
            crate::macos::logfile::open_system_log(service);
        if let Some(warning) = warning {
            eprintln!("[BlueVein] {}", warning);
        }
        if let Some(log) = &log {
            eprintln!("[BlueVein] Logging to: {}", log.path.display());
        }
        Mutex::new(log.map(|log| log.file))
    })
}

/// Log a message (cross-platform)
#[cfg(target_os = "windows")]
pub fn log(msg: &str) {
    let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
    let log_line = format!("[{}] {}", timestamp, msg);

    // Print to console (for standalone mode)
    println!("{}", log_line);

    // Write to file
    if let Ok(mut logger) = LOGGER.lock() {
        if let Some(ref mut file) = *logger {
            let _ = writeln!(file, "{}", log_line);
            let _ = file.flush();
        }
    }
}

#[cfg(target_os = "linux")]
pub fn log(msg: &str) {
    // On Linux, just print to stdout (systemd will capture it)
    println!("{}", msg);
}

#[cfg(target_os = "macos")]
pub fn log(msg: &str) {
    // UTC avoids chrono's `clock` feature (iana-time-zone), whose
    // core-foundation-sys link needs an Apple SDK in SDK-free cross-builds.
    let timestamp = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
    let log_line = format!("[{}] {}", timestamp, msg);

    // launchd's StandardOutPath captures this.
    println!("{}", log_line);

    if !FILE_LOGGING.load(Ordering::Relaxed) {
        return;
    }
    if let Ok(mut logger) = macos_log_file().lock() {
        if let Some(ref mut file) = *logger {
            let _ = writeln!(file, "{}", log_line);
            let _ = file.flush();
        }
    }
}

/// Convenience macro for formatted logging
#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => {{
        $crate::logger::log(&format!($($arg)*));
    }};
}
