//! launchd service management for macOS.
//!
//! The daemon binary is installed as `/usr/local/libexec/bluevein`, the CLI as
//! `/usr/local/bin/bluevein`, and the job definition as
//! `/Library/LaunchDaemons/com.bluevein.daemon.plist` with `KeepAlive=true`.
//! The process launched by launchd runs in the foreground with `--service`;
//! launchd captures stdout/stderr into `/Library/Logs/BlueVein/bluevein.log`.
//!
//! Uninstall removes the job and both binaries but deliberately keeps
//! `/Library/Application Support/BlueVein` (state) and the log directory so
//! that data is not destroyed by an uninstall/reinstall cycle.

use crate::log;
use plist::{Dictionary, Value};
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub const SERVICE_LABEL: &str = "com.bluevein.daemon";
pub const LAUNCHD_PLIST: &str = "/Library/LaunchDaemons/com.bluevein.daemon.plist";
pub const DAEMON_BINARY: &str = "/usr/local/libexec/bluevein";
pub const CLI_BINARY: &str = "/usr/local/bin/bluevein";
pub const DATA_DIR: &str = "/Library/Application Support/BlueVein";
pub const LOG_DIR: &str = "/Library/Logs/BlueVein";
pub const LOG_FILE: &str = "/Library/Logs/BlueVein/bluevein.log";

const LAUNCHCTL: &str = "/bin/launchctl";
const ID: &str = "/usr/bin/id";
const XATTR: &str = "/usr/bin/xattr";

fn set_mode(path: &Path, mode: u32) -> Result<(), Box<dyn Error>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| format!("Cannot set permissions on {}: {error}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

/// `/Library` items of a root daemon belong to root:wheel. Wheel's gid is 0.
fn set_root_owner(path: &Path) -> Result<(), Box<dyn Error>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::chown;
        chown(path, Some(0), Some(0))
            .map_err(|error| format!("Cannot set owner root:wheel on {}: {error}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Parse `id -u` output. Kept separate so the root check is testable on Linux.
pub fn parse_uid(text: &str) -> Result<u32, String> {
    text.split_whitespace()
        .next()
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| format!("Cannot parse user id from '{text}'"))
}

fn effective_uid() -> Result<u32, Box<dyn Error>> {
    let output = Command::new(ID)
        .arg("-u")
        .output()
        .map_err(|error| format!("Cannot run {ID}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "{ID} -u failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    parse_uid(&String::from_utf8_lossy(&output.stdout)).map_err(Into::into)
}

fn require_root() -> Result<(), Box<dyn Error>> {
    if effective_uid()? != 0 {
        return Err(
            "This command requires root privileges; run it with sudo (for example: sudo bluevein install)"
                .into(),
        );
    }
    Ok(())
}

/// The exact launchd job definition (also covered by unit tests).
fn launchd_plist() -> Value {
    let mut environment = Dictionary::new();
    environment.insert(
        "PATH".into(),
        Value::String("/usr/bin:/bin:/usr/sbin:/sbin".into()),
    );

    let mut dictionary = Dictionary::new();
    dictionary.insert("Label".into(), Value::String(SERVICE_LABEL.into()));
    dictionary.insert(
        "ProgramArguments".into(),
        Value::Array(vec![
            Value::String(DAEMON_BINARY.into()),
            Value::String("--service".into()),
        ]),
    );
    dictionary.insert("KeepAlive".into(), Value::Boolean(true));
    dictionary.insert("ThrottleInterval".into(), Value::Integer(10.into()));
    dictionary.insert("ExitTimeOut".into(), Value::Integer(20.into()));
    // launchd creates StandardOutPath with this umask: 0666 & !0027 = 0640.
    dictionary.insert("Umask".into(), Value::Integer(0o027.into()));
    dictionary.insert(
        "EnvironmentVariables".into(),
        Value::Dictionary(environment),
    );
    dictionary.insert("StandardOutPath".into(), Value::String(LOG_FILE.into()));
    dictionary.insert("StandardErrorPath".into(), Value::String(LOG_FILE.into()));
    Value::Dictionary(dictionary)
}

fn service_target() -> String {
    format!("system/{SERVICE_LABEL}")
}

fn launchctl_output(args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Command::new(LAUNCHCTL)
        .args(args)
        .output()
        .map_err(|error| format!("Cannot run {LAUNCHCTL}: {error}").into())
}

fn launchctl(args: &[&str], ignore_failure: bool) -> Result<(), Box<dyn Error>> {
    let output = launchctl_output(args)?;
    if !output.status.success() && !ignore_failure {
        return Err(format!(
            "launchctl {} failed ({}): {}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    Ok(())
}

fn service_is_loaded() -> bool {
    launchctl_output(&["print", &service_target()])
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// `program = /usr/local/libexec/bluevein` from `launchctl print`.
fn parse_service_program(text: &str) -> Option<&str> {
    text.lines().find_map(|line| {
        line.trim()
            .strip_prefix("program = ")
            .map(str::trim)
            .filter(|value| !value.is_empty())
    })
}

/// The binary of the currently loaded job, if `launchctl print` exposes it.
fn loaded_service_program() -> Option<String> {
    let output = launchctl_output(&["print", &service_target()]).ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_service_program(&text).map(str::to_string)
}

fn is_not_loaded(stderr: &str, code: Option<i32>) -> bool {
    let stderr = stderr.to_ascii_lowercase();
    matches!(code, Some(3) | Some(113))
        || stderr.contains("could not find service")
        || stderr.contains("no such process")
        || stderr.contains("not loaded")
}

/// `bootout` is asynchronous: bootstrap may briefly return "already loaded"
/// (5) or "operation already in progress" (37). Those are retried.
fn is_bootstrap_race(stderr: &str, code: Option<i32>) -> bool {
    let stderr = stderr.to_ascii_lowercase();
    matches!(code, Some(5) | Some(37))
        || stderr.contains("already")
        || stderr.contains("in progress")
        || stderr.contains("input/output error")
}

/// Wait until launchd really drops the job. `bootout` is asynchronous; a
/// fixed short sleep can let `bootstrap` race the still-unloading old job.
fn wait_until_unloaded() -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if !service_is_loaded() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "Service {} is still loaded 15 seconds after bootout; run `sudo launchctl bootout {}` manually or reboot, then retry",
                SERVICE_LABEL,
                service_target()
            )
            .into());
        }
        thread::sleep(Duration::from_millis(200));
    }
}

fn bootstrap_service() -> Result<(), Box<dyn Error>> {
    let target = service_target();
    let mut last_error = String::new();
    for _ in 0..8 {
        match launchctl_output(&["bootstrap", "system", LAUNCHD_PLIST]) {
            Ok(output) if output.status.success() => return Ok(()),
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let code = output.status.code();
                if is_bootstrap_race(&stderr, code) {
                    // "Already loaded" is only success when the loaded job is
                    // ours and points at the binary installed above. A stale
                    // job with the same label must be unloaded and retried.
                    match loaded_service_program() {
                        Some(program) if program == DAEMON_BINARY => {
                            // Make sure launchd actually runs the freshly
                            // copied binary (kickstart also starts a waiting job).
                            if let Err(error) =
                                launchctl(&["kickstart", &target], true)
                            {
                                log!(
                                    "[BlueVein] Service {} is already loaded but could not be kickstarted: {}",
                                    SERVICE_LABEL,
                                    error
                                );
                            }
                            log!(
                                "[BlueVein] Service {} is already loaded with {}",
                                SERVICE_LABEL,
                                DAEMON_BINARY
                            );
                            return Ok(());
                        }
                        Some(program) => {
                            log!(
                                "[BlueVein] Service {} is loaded with {} instead of {}; booting it out before retrying",
                                SERVICE_LABEL,
                                program,
                                DAEMON_BINARY
                            );
                            let _ = launchctl_output(&["bootout", &target]);
                            wait_until_unloaded()?;
                        }
                        None => {
                            // The job is loaded but its program cannot be
                            // verified; never report success for it.
                            let _ = launchctl_output(&["bootout", &target]);
                            wait_until_unloaded()?;
                        }
                    }
                    last_error = format!(
                        "launchctl bootstrap system {LAUNCHD_PLIST} failed ({}): {}",
                        output.status, stderr
                    );
                    thread::sleep(Duration::from_millis(300));
                    continue;
                }
                return Err(format!(
                    "launchctl bootstrap system {LAUNCHD_PLIST} failed ({}): {}",
                    output.status, stderr
                )
                .into());
            }
            Err(error) => return Err(error),
        }
    }
    Err(format!(
        "launchctl bootstrap system {LAUNCHD_PLIST} did not become ready: {last_error}"
    )
    .into())
}

fn remove_quarantine(path: &Path) {
    // `xattr -d` fails when the attribute is absent; that is fine, but its
    // "No such xattr" complaint must not pollute install output. The command
    // plan keeps the exact argv and the output suppression testable.
    let _ = quarantine_removal(path).command().status();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StdioMode {
    Null,
}

/// The `xattr -d com.apple.quarantine <path>` invocation. Both streams are
/// discarded: the attribute is usually absent and its absence is not an error.
#[derive(Debug, PartialEq, Eq)]
struct CommandPlan {
    program: &'static str,
    arguments: Vec<std::ffi::OsString>,
    stdin: StdioMode,
    stdout: StdioMode,
    stderr: StdioMode,
}

impl CommandPlan {
    fn command(&self) -> Command {
        let mut command = Command::new(self.program);
        command.args(&self.arguments);
        let quiet = |mode: StdioMode| match mode {
            StdioMode::Null => Stdio::null(),
        };
        command
            .stdin(quiet(self.stdin))
            .stdout(quiet(self.stdout))
            .stderr(quiet(self.stderr));
        command
    }
}

fn quarantine_removal(path: &Path) -> CommandPlan {
    CommandPlan {
        program: XATTR,
        arguments: vec![
            "-d".into(),
            "com.apple.quarantine".into(),
            path.as_os_str().to_owned(),
        ],
        stdin: StdioMode::Null,
        stdout: StdioMode::Null,
        stderr: StdioMode::Null,
    }
}

/// Pre-create the service log with 0640 root:wheel. launchd's `Umask=0027`
/// handles a fresh file, but an existing file keeps its old mode; this also
/// gives the daemon a writable log before it starts.
fn ensure_log_file() -> Result<(), Box<dyn Error>> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o640);
    }
    let file = options
        .open(LOG_FILE)
        .map_err(|error| format!("Cannot create {LOG_FILE}: {error}"))?;
    drop(file);
    set_mode(Path::new(LOG_FILE), 0o640)?;
    set_root_owner(Path::new(LOG_FILE))
}

fn copy_binary(source: &Path, destination: &Path) -> Result<(), Box<dyn Error>> {
    if source == destination {
        return Ok(());
    }
    if let (Ok(source), Ok(destination)) = (fs::canonicalize(source), fs::canonicalize(destination)) {
        if source == destination {
            return Ok(());
        }
    }
    fs::copy(source, destination).map_err(|error| {
        format!(
            "Cannot copy {} to {}: {error}",
            source.display(),
            destination.display()
        )
    })?;
    set_mode(destination, 0o755)?;
    set_root_owner(destination)?;
    Ok(())
}

fn launchd_plist_xml() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Vec::new();
    launchd_plist()
        .to_writer_xml(&mut bytes)
        .map_err(|error| format!("Cannot serialize launchd job: {error}"))?;
    Ok(bytes)
}

/// Write the job atomically with root:wheel 0644. A partially written plist in
/// /Library/LaunchDaemons would be rejected by launchd (code 122).
fn write_launchd_plist() -> Result<(), Box<dyn Error>> {
    let bytes = launchd_plist_xml()?;
    let directory = Path::new(LAUNCHD_PLIST)
        .parent()
        .ok_or("launchd plist has no parent directory")?;
    fs::create_dir_all(directory)?;
    let temporary = directory.join(format!(
        ".{SERVICE_LABEL}.plist.{}.tmp",
        std::process::id()
    ));
    let _ = fs::remove_file(&temporary);
    let result = (|| -> Result<(), Box<dyn Error>> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o644);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|error| format!("Cannot create {}: {error}", temporary.display()))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, LAUNCHD_PLIST)?;
        set_mode(Path::new(LAUNCHD_PLIST), 0o644)?;
        set_root_owner(Path::new(LAUNCHD_PLIST))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub fn install_service() -> Result<(), Box<dyn Error>> {
    require_root()?;
    let current = std::env::current_exe()
        .map_err(|error| format!("Cannot locate the running executable: {error}"))?;

    let target = service_target();
    // Stop an old daemon before replacing its executable. A previous
    // installation may still be loaded; bootout makes bootstrap deterministic
    // and launchd finishes unloading asynchronously.
    launchctl(&["bootout", &target], true)?;
    wait_until_unloaded()?;

    fs::create_dir_all(DATA_DIR)
        .map_err(|error| format!("Cannot create {DATA_DIR}: {error}"))?;
    set_mode(Path::new(DATA_DIR), 0o755)?;
    set_root_owner(Path::new(DATA_DIR))?;
    for directory in ["/usr/local/libexec", "/usr/local/bin", LOG_DIR] {
        fs::create_dir_all(directory)
            .map_err(|error| format!("Cannot create {directory}: {error}"))?;
    }
    set_mode(Path::new(LOG_DIR), 0o755)?;
    set_root_owner(Path::new(LOG_DIR))?;
    ensure_log_file()?;

    copy_binary(&current, Path::new(DAEMON_BINARY))?;
    copy_binary(&current, Path::new(CLI_BINARY))?;
    write_launchd_plist()?;

    for path in [DAEMON_BINARY, CLI_BINARY, LAUNCHD_PLIST] {
        remove_quarantine(Path::new(path));
    }

    launchctl(&["enable", &target], false)?;
    bootstrap_service()?;
    log!(
        "[BlueVein] Installed launchd service {} ({})",
        SERVICE_LABEL,
        LAUNCHD_PLIST
    );
    log!(
        "[BlueVein] The service runs as root; data stays in {} and logs in {}",
        DATA_DIR,
        LOG_FILE
    );
    Ok(())
}

pub fn uninstall_service() -> Result<(), Box<dyn Error>> {
    require_root()?;
    let target = service_target();
    let output = launchctl_output(&["bootout", &target])?;
    if output.status.success() {
        wait_until_unloaded()?;
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !is_not_loaded(&stderr, output.status.code()) {
            return Err(format!(
                "launchctl bootout {target} failed: {}",
                stderr.trim()
            )
            .into());
        }
    }
    for path in [LAUNCHD_PLIST, DAEMON_BINARY, CLI_BINARY] {
        match fs::remove_file(path) {
            Ok(()) => log!("[BlueVein] Removed {}", path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("Cannot remove {path}: {error}").into());
            }
        }
    }
    log!(
        "[BlueVein] Uninstalled launchd service {}. Data in {} and logs in {} were kept",
        SERVICE_LABEL,
        DATA_DIR,
        LOG_DIR
    );
    Ok(())
}

pub fn start_service() -> Result<(), Box<dyn Error>> {
    require_root()?;
    if service_is_loaded() {
        launchctl(&["kickstart", &service_target()], false)
    } else {
        bootstrap_service()
    }
}

pub fn stop_service() -> Result<(), Box<dyn Error>> {
    require_root()?;
    let target = service_target();
    let output = launchctl_output(&["bootout", &target])?;
    if output.status.success() {
        wait_until_unloaded()?;
        log!("[BlueVein] Stopped launchd service {}", SERVICE_LABEL);
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if is_not_loaded(&stderr, output.status.code()) {
        log!("[BlueVein] Service {} is not loaded", SERVICE_LABEL);
        return Ok(());
    }
    Err(format!(
        "launchctl bootout {target} failed: {}",
        stderr.trim()
    )
    .into())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceStatus {
    pub state: Option<String>,
    pub pid: Option<u32>,
    pub last_exit_code: Option<String>,
}

/// Parse the human-oriented `launchctl print` output. Only a few stable lines
/// are read; the full output is still shown to the user by `status`.
pub fn parse_service_status(text: &str) -> ServiceStatus {
    let mut status = ServiceStatus::default();
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("state = ") {
            status.state = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("pid = ") {
            status.pid = value.trim().parse::<u32>().ok();
        } else if let Some(value) = line.strip_prefix("last exit code = ") {
            status.last_exit_code = Some(value.trim().to_string());
        }
    }
    status
}

pub fn status_service() -> Result<(), Box<dyn Error>> {
    let target = service_target();
    let output = launchctl_output(&["print", &target])?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        log!("[BlueVein] Service {} is not loaded", SERVICE_LABEL);
        return Err(format!(
            "BlueVein service is not loaded (launchctl print {target} exited with {}){}",
            output.status,
            if stderr.trim().is_empty() {
                String::new()
            } else {
                format!(": {}", stderr.trim())
            }
        )
        .into());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    println!("{}", text.trim_end());
    let status = parse_service_status(&text);
    if let Some(state) = &status.state {
        log!(
            "[BlueVein] Service {} state: {}{}",
            SERVICE_LABEL,
            state,
            status
                .pid
                .map(|pid| format!(" (pid {pid})"))
                .unwrap_or_default()
        );
    }
    Ok(())
}

/// Entry point used by launchd (`--service`). launchd requires a foreground
/// process, so this never daemonizes.
pub fn run_service() -> Result<(), Box<dyn Error>> {
    log!("[BlueVein] Running under launchd ({})", SERVICE_LABEL);
    super::run_sync_loop()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launchd_plist_has_the_required_service_contract() {
        let value = launchd_plist();
        let dictionary = value.as_dictionary().unwrap();
        assert_eq!(
            dictionary.get("Label").and_then(Value::as_string),
            Some(SERVICE_LABEL)
        );
        let arguments = dictionary
            .get("ProgramArguments")
            .and_then(Value::as_array)
            .unwrap();
        assert_eq!(arguments[0].as_string(), Some(DAEMON_BINARY));
        assert_eq!(arguments[1].as_string(), Some("--service"));
        assert_eq!(
            dictionary.get("KeepAlive").and_then(Value::as_boolean),
            Some(true)
        );
        assert_eq!(
            dictionary.get("StandardOutPath").and_then(Value::as_string),
            Some(LOG_FILE)
        );
        assert_eq!(
            dictionary
                .get("StandardErrorPath")
                .and_then(Value::as_string),
            Some(LOG_FILE)
        );
        assert_eq!(
            dictionary.get("Umask").and_then(Value::as_signed_integer),
            Some(0o027)
        );
    }

    #[test]
    fn service_paths_match_the_documented_layout() {
        assert_eq!(
            LAUNCHD_PLIST,
            "/Library/LaunchDaemons/com.bluevein.daemon.plist"
        );
        assert!(LAUNCHD_PLIST.ends_with(&format!("/{SERVICE_LABEL}.plist")));
        assert_eq!(DAEMON_BINARY, "/usr/local/libexec/bluevein");
        assert_eq!(CLI_BINARY, "/usr/local/bin/bluevein");
        assert_eq!(DATA_DIR, "/Library/Application Support/BlueVein");
        assert_eq!(LOG_FILE, "/Library/Logs/BlueVein/bluevein.log");
        assert_eq!(Path::new(LOG_FILE).parent().unwrap(), Path::new(LOG_DIR));
    }

    #[test]
    fn status_parser_reads_state_and_pid_from_launchctl_print() {
        // Real `launchctl print system/<label>` lines (r5-service.md).
        let output = "\
system/com.bluevein.daemon = {
\tactive count = 1
\tpath = /Library/LaunchDaemons/com.bluevein.daemon.plist
\ttype = LaunchDaemon
\tstate = running
\tprogram = /usr/local/libexec/bluevein
\truns = 1
\tpid = 73411
\tlast exit code = (never exited)
}
";
        let status = parse_service_status(output);
        assert_eq!(status.state.as_deref(), Some("running"));
        assert_eq!(status.pid, Some(73411));
        assert_eq!(status.last_exit_code.as_deref(), Some("(never exited)"));
        assert_eq!(
            parse_service_status("state = waiting\nlast exit code = 1\n"),
            ServiceStatus {
                state: Some("waiting".into()),
                pid: None,
                last_exit_code: Some("1".into()),
            }
        );
    }

    #[test]
    fn loaded_job_program_is_parsed_from_launchctl_print() {
        let output = "\
system/com.bluevein.daemon = {
\tactive count = 1
\tpath = /Library/LaunchDaemons/com.bluevein.daemon.plist
\ttype = LaunchDaemon
\tstate = running
\tprogram = /usr/local/libexec/bluevein
\truns = 1
\tpid = 73411
}
";
        assert_eq!(
            parse_service_program(output),
            Some("/usr/local/libexec/bluevein")
        );
        // A job whose program cannot be verified must never be accepted as
        // "already loaded"; the bootstrap path then boots it out again.
        assert_eq!(parse_service_program("state = running\npid = 1\n"), None);
        assert_eq!(parse_service_program("program = \n"), None);
    }

    #[test]
    fn launchctl_error_classification_handles_not_loaded_and_races() {
        assert!(is_not_loaded(
            "Could not find service \"com.bluevein.daemon\" in domain for system",
            Some(113)
        ));
        assert!(is_not_loaded("Boot-out failed: 3: No such process", Some(3)));
        assert!(!is_not_loaded("Path had bad ownership/permissions", Some(122)));

        assert!(is_bootstrap_race("Bootstrap failed: 5: Input/output error", Some(5)));
        assert!(is_bootstrap_race(
            "Bootstrap failed: 37: Operation already in progress",
            Some(37)
        ));
        assert!(!is_bootstrap_race(
            "Path had bad ownership/permissions",
            Some(122)
        ));
    }

    #[test]
    fn user_id_is_parsed_for_the_root_check() {
        assert_eq!(parse_uid("0\n"), Ok(0));
        assert_eq!(parse_uid("501\n"), Ok(501));
        assert!(parse_uid("").is_err());
        assert!(parse_uid("root").is_err());
    }

    #[test]
    fn quarantine_removal_is_silent_and_targets_the_attribute() {
        let plan = quarantine_removal(Path::new("/usr/local/bin/bluevein"));
        assert_eq!(plan.program, XATTR);
        let arguments: Vec<String> = plan
            .arguments
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            arguments,
            ["-d", "com.apple.quarantine", "/usr/local/bin/bluevein"]
        );
        // An absent attribute is not an error, and xattr's complaint must not
        // reach the install output.
        assert_eq!(plan.stdin, StdioMode::Null);
        assert_eq!(plan.stdout, StdioMode::Null);
        assert_eq!(plan.stderr, StdioMode::Null);
    }
}
