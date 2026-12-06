//! The macOS system log file (`/Library/Logs/BlueVein/bluevein.log`).
//!
//! Only root can write under `/Library`, and a normal user running `--help`,
//! `doctor` or `status` must not see permission errors from the logger. File
//! logging is therefore root-only and completely silent about failures; the
//! caller may print the single short service-mode warning returned here.

use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub(crate) const LOG_DIR: &str = "/Library/Logs/BlueVein";
pub(crate) const LOG_FILE: &str = "/Library/Logs/BlueVein/bluevein.log";
pub(crate) const FALLBACK_LOG_FILE: &str = "/var/log/bluevein.log";

pub(crate) struct SystemLog {
    pub file: File,
    pub path: PathBuf,
}

pub(crate) struct LoggingSetup {
    pub log: Option<SystemLog>,
    /// At most one short line, only for `--service`.
    pub warning: Option<String>,
}

/// Open the system log for the current process. An ordinary user gets `None`
/// without any filesystem changes; root tries the service log and then the
/// `/var/log` fallback.
pub(crate) fn open_system_log(service: bool) -> LoggingSetup {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let is_root = unsafe { libc::geteuid() } == 0;
    open_candidates(&[LOG_FILE, FALLBACK_LOG_FILE], is_root, service)
}

fn open_candidates(candidates: &[&str], is_root: bool, service: bool) -> LoggingSetup {
    if !is_root {
        // Never create directories or files as a normal user: CLI output must
        // stay clean even when /Library/Logs is not writable.
        return LoggingSetup {
            log: None,
            warning: None,
        };
    }
    for path in candidates {
        let path = Path::new(path);
        if let Some(directory) = path
            .parent()
            .filter(|directory| !directory.as_os_str().is_empty())
        {
            if fs::create_dir_all(directory).is_err() {
                continue;
            }
            // The service directory is readable by administrators, never
            // world-writable; the fallback directory (/var/log) is system-owned.
            if directory == Path::new(LOG_DIR) {
                let _ = fs::set_permissions(directory, fs::Permissions::from_mode(0o755));
            }
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        options.mode(0o640);
        let file = match options.open(path) {
            Ok(file) => file,
            Err(_) => continue,
        };
        // `mode` only applies at creation; tighten a pre-existing file.
        #[cfg(unix)]
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o640));
        return LoggingSetup {
            log: Some(SystemLog {
                file,
                path: path.to_path_buf(),
            }),
            warning: None,
        };
    }
    LoggingSetup {
        log: None,
        warning: service.then(|| "System log is not writable; logging to stdout only".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "bluevein-macos-logfile-{}-{}-{}",
            std::process::id(),
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn a_non_root_logger_is_silent_and_creates_no_file() {
        let root = unique_temp_dir("nonroot");
        let first = root.join("Library/Logs/BlueVein/bluevein.log");
        let second = root.join("var/log/bluevein.log");
        let setup = open_candidates(
            &[first.to_str().unwrap(), second.to_str().unwrap()],
            false,
            true,
        );
        assert!(setup.log.is_none());
        assert!(
            setup.warning.is_none(),
            "a non-root CLI must not print file errors"
        );
        assert!(!first.exists());
        assert!(!root.join("Library").exists());
        assert!(!second.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_writable_system_log_is_opened_and_made_private() {
        let root = unique_temp_dir("root");
        let path = root.join("Library/Logs/BlueVein/bluevein.log");
        let setup = open_candidates(&[path.to_str().unwrap()], true, false);
        let log = setup.log.expect("root can open the log");
        assert_eq!(log.path, path);
        assert!(setup.warning.is_none());
        assert!(path.is_file());
        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640);
        }
        drop(log);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_first_unwritable_candidate_falls_back_to_the_next_one() {
        let root = unique_temp_dir("fallback");
        let blocker = root.join("blocker");
        fs::write(&blocker, b"not a directory").unwrap();
        let first = blocker.join("bluevein.log");
        let second = root.join("var/log/bluevein.log");
        let setup = open_candidates(
            &[first.to_str().unwrap(), second.to_str().unwrap()],
            true,
            false,
        );
        assert_eq!(
            setup.log.as_ref().map(|log| log.path.clone()),
            Some(second)
        );
        assert!(setup.warning.is_none());
        drop(setup);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_service_without_a_writable_log_gets_one_short_warning() {
        let root = unique_temp_dir("service");
        let blocker = root.join("blocker");
        fs::write(&blocker, b"not a directory").unwrap();
        let path = blocker.join("bluevein.log");
        let service = open_candidates(&[path.to_str().unwrap()], true, true);
        assert!(service.log.is_none());
        let warning = service
            .warning
            .expect("service mode reports the fallback once");
        assert!(warning.len() < 80, "{warning}");
        assert!(!warning.contains('\n'), "{warning}");
        let cli = open_candidates(&[path.to_str().unwrap()], true, false);
        assert!(cli.warning.is_none(), "CLI mode stays quiet");
        fs::remove_dir_all(root).unwrap();
    }
}
