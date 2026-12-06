//! `bluevein selftest` — one program a community member runs on a real Mac.
//!
//! The report is written to `/tmp/bluevein-selftest-<timestamp>.md` (or
//! `--report <path>`) and the path plus a short summary are printed. Safe
//! checks never change the system: macOS version/architecture, SIP, the
//! storage selection, System keychain items (attributes and field *names*
//! only), Bluetooth controllers/devices, ESP partitions, the launchd service
//! and the log file.
//!
//! Two opt-in tests are reversible:
//! * `--classic-import-test` writes a `MobileBluetooth` item for the fake
//!   device `02:00:00:00:00:01`, restarts bluetoothd and checks
//!   `system_profiler`; the item is then removed.
//! * `--le-import-test` is experimental: it backs up
//!   `/Library/Bluetooth/com.apple.MobileBluetooth.ledevices.paired.db`
//!   (and its WAL/SHM), inserts one fake `PairedDevices` row, creates a
//!   `BluetoothLE` keychain item, restarts bluetoothd and checks
//!   `system_profiler`. The row and item are removed afterwards; on any error
//!   the database is restored from the backup.
//!
//! Key material is generated in memory and is never written to the report.
//! Keychain secrets are parsed only to list field names and sizes; values
//! (LinkKey, IRK, LTK, CSRK) are dropped immediately. Log tails are
//! additionally redacted for long hex runs.
//!
//! Exit status: 0 when the report was written (even if a test is FAIL),
//! 1 on a fatal error (not macOS, bad options, report cannot be written).

use super::keychain::{KeychainStore, SECURITY, SYSTEM_KEYCHAIN};
use super::service::{LAUNCHD_PLIST, LOG_FILE, SERVICE_LABEL};
use super::store::{storage_kind_for_version, KeyStore, StorageKind};
use super::system::{self, AdapterInfo, EfiPartition, RestartOutcome, SipStatus};
use crate::bluetooth::{BluetoothDevice, ClassicKeys, LeKeys, LeLongTermKey};
use plist::Value;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SW_VERS: &str = "/usr/bin/sw_vers";
const UNAME: &str = "/usr/bin/uname";
const CSRUTIL: &str = "/usr/bin/csrutil";
const SYSTEM_PROFILER: &str = "/usr/sbin/system_profiler";
const DISKUTIL: &str = "/usr/sbin/diskutil";
const PGREP: &str = "/usr/bin/pgrep";
const LAUNCHCTL: &str = "/bin/launchctl";
const SQLITE3: &str = "/usr/bin/sqlite3";

const DEFAULT_SYSTEM_KEYCHAIN: &str = SYSTEM_KEYCHAIN;
const LEGACY_PLIST: &str = "/private/var/root/Library/Preferences/com.apple.bluetoothd.plist";
const PAIRED_DB: &str = "/Library/Bluetooth/com.apple.MobileBluetooth.ledevices.paired.db";
const CLASSIC_SERVICE: &str = "MobileBluetooth";
const LE_SERVICE: &str = "BluetoothLE";

/// Fixed fake addresses from the selftest protocol.
const TEST_CLASSIC_ADDRESS: &str = "02:00:00:00:00:01";
const TEST_LE_ADDRESS: &str = "02:00:00:00:00:02";
const TEST_LE_NAME: &str = "BlueVein Test LE";

/// Every external command has a hard deadline.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// Time bluetoothd gets to load the item before `system_profiler` is read.
const RESTART_WAIT: Duration = Duration::from_secs(5);

/// Detailed field names are read for at most this many items per service.
const FIELD_DETAIL_LIMIT: usize = 8;
/// Accounts listed in the report before "... and N more".
const ACCOUNT_LIST_LIMIT: usize = 20;

const LOG_TAIL_LINES: usize = 200;
const LOG_TAIL_BYTES: u64 = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ToolOutput {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl ToolOutput {
    fn success(&self) -> bool {
        self.code == Some(0)
    }

    fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).to_string()
    }

    fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).trim().to_string()
    }

    /// One line for the report: newlines become "; " so a section stays
    /// readable and a helper's multi-line usage text cannot break Markdown.
    fn error_text(&self) -> String {
        let text = self.stderr_text();
        let text = if text.is_empty() {
            format!("exited with {}", self.code.map_or_else(|| "a signal".to_string(), |code| code.to_string()))
        } else {
            text
        };
        text.replace(['\n', '\r'], "; ")
    }
}

/// Everything the selftest does to the outside world goes through this trait,
/// so Linux `cargo test` substitutes deterministic helpers and never touches
/// `security`, `system_profiler`, `sqlite3`, bluetoothd or `/dev/urandom`.
trait SelfTestSystem: Send {
    fn run(&self, program: &str, arguments: &[&str]) -> Result<ToolOutput, String>;
    fn restart_bluetoothd(&self) -> RestartOutcome;
    fn sleep(&self, duration: Duration);
    fn random_bytes(&self, buffer: &mut [u8]) -> Result<(), String>;
}

struct HostSystem;

impl SelfTestSystem for HostSystem {
    fn run(&self, program: &str, arguments: &[&str]) -> Result<ToolOutput, String> {
        let output = system::run_with_timeout(program, arguments, COMMAND_TIMEOUT)?;
        Ok(ToolOutput {
            code: output.status.code(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }

    fn restart_bluetoothd(&self) -> RestartOutcome {
        system::restart_bluetoothd()
    }

    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }

    fn random_bytes(&self, buffer: &mut [u8]) -> Result<(), String> {
        let mut file = fs::File::open("/dev/urandom")
            .map_err(|error| format!("cannot open /dev/urandom: {error}"))?;
        file.read_exact(buffer)
            .map_err(|error| format!("cannot read /dev/urandom: {error}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Options {
    report: Option<PathBuf>,
    classic_import_test: bool,
    le_import_test: bool,
    include_logs: bool,
    help: bool,
}

fn parse_options(arguments: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        match argument.as_str() {
            "--classic-import-test" => options.classic_import_test = true,
            "--le-import-test" => options.le_import_test = true,
            "--include-logs" => options.include_logs = true,
            "--help" | "-h" => options.help = true,
            "--report" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| "--report requires a path".to_string())?;
                if value.is_empty() || value.starts_with('-') {
                    return Err("--report requires a path".into());
                }
                options.report = Some(PathBuf::from(value));
            }
            other if other.starts_with("--report=") => {
                let value = &other["--report=".len()..];
                if value.is_empty() {
                    return Err("--report requires a non-empty path".into());
                }
                options.report = Some(PathBuf::from(value));
            }
            other => return Err(format!("unknown selftest option: {other}")),
        }
        index += 1;
    }
    Ok(options)
}

fn print_usage() {
    println!("Usage: bluevein selftest [--report <path>] [--classic-import-test] [--le-import-test] [--include-logs]");
    println!();
    println!("  --report <path>        Write the Markdown report to <path>");
    println!("  --classic-import-test  Reversibly test a Classic (MobileBluetooth) import");
    println!("  --le-import-test       EXPERIMENTAL: test an LE import with a paired.db backup");
    println!("  --include-logs         Append the last {LOG_TAIL_LINES} log lines to the report");
    println!();
    println!("Run as root to execute the import tests; safe checks always work.");
}

/// Paths used by the checks. Tests point them at a temporary directory.
#[derive(Debug, Clone)]
struct Paths {
    system_keychain: PathBuf,
    paired_db: PathBuf,
    log_file: PathBuf,
    launchd_plist: PathBuf,
    /// Parent directory for `bluevein-selftest-<timestamp>/` backups.
    backup_root: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            system_keychain: PathBuf::from(DEFAULT_SYSTEM_KEYCHAIN),
            paired_db: PathBuf::from(PAIRED_DB),
            log_file: PathBuf::from(LOG_FILE),
            launchd_plist: PathBuf::from(LAUNCHD_PLIST),
            backup_root: PathBuf::from("/tmp"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileState {
    mode: u32,
    size: u64,
    writable: bool,
}

fn file_state(path: &Path) -> Option<FileState> {
    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o777
    };
    #[cfg(not(unix))]
    let mode = 0o644;
    Some(FileState {
        mode,
        size: metadata.len(),
        writable: !metadata.permissions().readonly(),
    })
}

fn file_line(label: &str, path: &Path, file: Option<FileState>) -> String {
    match file {
        Some(file) => format!(
            "{label}: {} (mode {:04o}, {} bytes{})",
            path.display(),
            file.mode,
            file.size,
            if file.writable { "" } else { ", read-only" }
        ),
        None => format!("{label}: {} (missing)", path.display()),
    }
}

fn effective_uid() -> Option<u32> {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        Some(unsafe { libc::geteuid() })
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[derive(Debug, Clone)]
struct EnvironmentSection {
    version: Result<(u32, u32), String>,
    build: Option<String>,
    arch: String,
    uid: Option<u32>,
}

#[derive(Debug, Clone)]
struct SipSection {
    status: SipStatus,
    raw: String,
    error: Option<String>,
}

#[derive(Debug, Clone)]
struct StorageSection {
    kind: Result<StorageKind, String>,
    path: PathBuf,
    file: Option<FileState>,
}

#[derive(Debug, Clone)]
struct FieldSummary {
    account: String,
    fields: Result<Vec<String>, String>,
}

#[derive(Debug, Clone)]
struct ServiceItems {
    service: &'static str,
    accounts: Result<Vec<String>, String>,
    fields: Vec<FieldSummary>,
}

#[derive(Debug, Clone)]
struct KeychainSection {
    path: PathBuf,
    file: Option<FileState>,
    access: Result<(), String>,
    classic: ServiceItems,
    le: ServiceItems,
}

#[derive(Debug, Clone)]
struct BluetoothSection {
    report: Result<Vec<AdapterInfo>, String>,
    bluetoothd: Result<bool, String>,
}

#[derive(Debug, Clone)]
struct ConfigSummary {
    path: PathBuf,
    bytes: u64,
    adapters: usize,
    devices: usize,
    parse_error: Option<String>,
}

#[derive(Debug, Clone)]
struct EspSection {
    env_device: Option<String>,
    partitions: Result<Vec<EfiPartition>, String>,
    config: Option<ConfigSummary>,
}

#[derive(Debug, Clone)]
struct ServiceSection {
    plist_exists: bool,
    loaded: Result<bool, String>,
    log_path: PathBuf,
    log_file: Option<FileState>,
    log_tail: Option<Result<Vec<String>, String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TestResult {
    Pass,
    Fail,
    NotVerified,
}

impl TestResult {
    fn label(self) -> &'static str {
        match self {
            TestResult::Pass => "PASS",
            TestResult::Fail => "FAIL",
            TestResult::NotVerified => "NOT_VERIFIED",
        }
    }
}

#[derive(Debug, Clone)]
struct TestSection {
    result: TestResult,
    steps: Vec<String>,
    errors: Vec<String>,
    notes: Vec<String>,
    backup_dir: Option<PathBuf>,
    /// The test inserted the fake LE row (and may have changed the database).
    database_touched: bool,
}

impl TestSection {
    fn new() -> Self {
        Self {
            result: TestResult::NotVerified,
            steps: Vec::new(),
            errors: Vec::new(),
            notes: Vec::new(),
            backup_dir: None,
            database_touched: false,
        }
    }
}

#[derive(Debug, Clone)]
struct ReportData {
    timestamp: u64,
    environment: EnvironmentSection,
    sip: SipSection,
    storage: StorageSection,
    keychain: KeychainSection,
    bluetooth: BluetoothSection,
    esp: EspSection,
    service: ServiceSection,
    classic: Option<TestSection>,
    le: Option<TestSection>,
    recommendations: Vec<String>,
    version: &'static str,
}

pub(crate) fn run_selftest(arguments: &[String]) -> Result<(), Box<dyn Error>> {
    if !cfg!(target_os = "macos") {
        return Err("bluevein selftest runs on macOS only".into());
    }
    let options = parse_options(arguments)?;
    if options.help {
        print_usage();
        return Ok(());
    }

    let timestamp = unix_timestamp();
    let report_path = options.report.clone().unwrap_or_else(|| {
        PathBuf::from(format!("/tmp/bluevein-selftest-{timestamp}.md"))
    });
    let paths = Paths::default();
    let env_device = std::env::var("BLUEVEIN_EFI_DEVICE").ok();
    let system = HostSystem;
    let mut store = KeychainStore::new();
    let data = collect_selftest(
        &system,
        &mut store,
        &paths,
        effective_uid(),
        &options,
        timestamp,
        env_device.as_deref(),
    );

    write_report_file(&report_path, data.render_markdown().as_bytes())?;
    println!("Selftest report: {}", report_path.display());
    println!("Summary: {}", data.summary_line());
    Ok(())
}

/// Write the report without following a symlink. The selftest normally runs as
/// root and the default path under `/tmp` is predictable, so a planted symlink
/// must not let the run truncate another file.
fn write_report_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path).map_err(|error| {
        format!(
            "Cannot write the selftest report to {}: {error}",
            path.display()
        )
    })?;
    file.write_all(contents).map_err(|error| {
        format!(
            "Cannot write the selftest report to {}: {error}",
            path.display()
        )
    })
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn collect_selftest(
    system: &dyn SelfTestSystem,
    store: &mut KeychainStore,
    paths: &Paths,
    uid: Option<u32>,
    options: &Options,
    timestamp: u64,
    env_device: Option<&str>,
) -> ReportData {
    let environment = collect_environment(system, uid);
    let sip = collect_sip(system);
    let storage = collect_storage(&environment);
    let keychain = collect_keychain(system, paths);
    let bluetooth = collect_bluetooth(system);
    let esp = collect_esp(system, env_device);
    let log_tail = options
        .include_logs
        .then(|| log_tail(&paths.log_file, LOG_TAIL_LINES));
    let service = collect_service(system, paths, log_tail);

    let classic = options
        .classic_import_test
        .then(|| run_classic_import_test(system, store, uid, RESTART_WAIT));
    let le = options
        .le_import_test
        .then(|| run_le_import_test(system, store, uid, paths, timestamp, RESTART_WAIT));

    let mut data = ReportData {
        timestamp,
        environment,
        sip,
        storage,
        keychain,
        bluetooth,
        esp,
        service,
        classic,
        le,
        recommendations: Vec::new(),
        version: env!("CARGO_PKG_VERSION"),
    };
    data.recommendations = build_recommendations(&data);
    data
}

fn collect_environment(system: &dyn SelfTestSystem, uid: Option<u32>) -> EnvironmentSection {
    let version = match system.run(SW_VERS, &["-productVersion"]) {
        Ok(output) if output.success() => system::parse_product_version(&output.stdout_text())
            .map_err(|error| error.to_string()),
        Ok(output) => Err(format!("sw_vers failed: {}", output.error_text())),
        Err(error) => Err(error),
    };
    let build = system
        .run(SW_VERS, &["-buildVersion"])
        .ok()
        .filter(ToolOutput::success)
        .map(|output| output.stdout_text().trim().to_string())
        .filter(|build| !build.is_empty());
    let arch = system
        .run(UNAME, &["-m"])
        .ok()
        .filter(ToolOutput::success)
        .map(|output| output.stdout_text().trim().to_string())
        .filter(|arch| !arch.is_empty())
        .unwrap_or_else(|| std::env::consts::ARCH.to_string());
    EnvironmentSection {
        version,
        build,
        arch,
        uid,
    }
}

fn collect_sip(system: &dyn SelfTestSystem) -> SipSection {
    match system.run(CSRUTIL, &["status"]) {
        Ok(output) => {
            let text = output.stdout_text();
            let raw = text
                .lines()
                .find(|line| line.trim_start().starts_with("System Integrity Protection status:"))
                .or_else(|| text.lines().next())
                .unwrap_or("")
                .trim()
                .to_string();
            SipSection {
                status: system::parse_sip_status(&text),
                raw,
                error: (!output.success()).then(|| output.error_text()),
            }
        }
        Err(error) => SipSection {
            status: SipStatus::Unknown,
            raw: String::new(),
            error: Some(error),
        },
    }
}

fn collect_storage(environment: &EnvironmentSection) -> StorageSection {
    let kind = match &environment.version {
        Ok(version) => storage_kind_for_version(*version),
        Err(error) => Err(error.clone()),
    };
    let path = match &kind {
        Ok(StorageKind::Plist) => PathBuf::from(LEGACY_PLIST),
        _ => PathBuf::from(DEFAULT_SYSTEM_KEYCHAIN),
    };
    let file = file_state(&path);
    StorageSection { kind, path, file }
}

fn collect_keychain(system: &dyn SelfTestSystem, paths: &Paths) -> KeychainSection {
    let path = paths.system_keychain.to_string_lossy().to_string();
    let dump = system.run(SECURITY, &["dump-keychain", &path]);
    let (dump_text, access) = match dump {
        Ok(output) if output.success() => (Some(output.stdout_text()), Ok(())),
        Ok(output) => (
            None,
            Err(format!("security dump-keychain failed: {}", output.error_text())),
        ),
        Err(error) => (None, Err(error)),
    };
    let access_error = access.as_ref().err().cloned().unwrap_or_default();
    let classic = collect_service_items(system, &path, CLASSIC_SERVICE, dump_text.as_deref(), &access_error);
    let le = collect_service_items(system, &path, LE_SERVICE, dump_text.as_deref(), &access_error);
    KeychainSection {
        path: paths.system_keychain.clone(),
        file: file_state(&paths.system_keychain),
        access,
        classic,
        le,
    }
}

fn collect_service_items(
    system: &dyn SelfTestSystem,
    keychain_path: &str,
    service: &'static str,
    dump_text: Option<&str>,
    access_error: &str,
) -> ServiceItems {
    let Some(text) = dump_text else {
        return ServiceItems {
            service,
            accounts: Err(access_error.to_string()),
            fields: Vec::new(),
        };
    };
    let mut accounts = super::keychain::parse_dump_keychain_accounts(text, service);
    accounts.sort();
    accounts.dedup();
    let fields = accounts
        .iter()
        .take(FIELD_DETAIL_LIMIT)
        .map(|account| FieldSummary {
            account: account.clone(),
            fields: read_secret_fields(system, keychain_path, service, account),
        })
        .collect();
    ServiceItems {
        service,
        accounts: Ok(accounts),
        fields,
    }
}

/// Read one item only to list its plist field *names*. Values never leave this
/// function: the report receives `Ok(names)` or a short error, never `stdout`.
fn read_secret_fields(
    system: &dyn SelfTestSystem,
    keychain_path: &str,
    service: &str,
    account: &str,
) -> Result<Vec<String>, String> {
    let output = system.run(
        SECURITY,
        &[
            "find-generic-password",
            "-a",
            account,
            "-s",
            service,
            "-w",
            keychain_path,
        ],
    )?;
    if output.success() && !output.stdout.is_empty() {
        return secret_field_names(&output.stdout);
    }
    let stderr = output.stderr_text().to_ascii_lowercase();
    if output.code == Some(44)
        || stderr.contains("could not be found")
        || stderr.contains("item not found")
    {
        return Err("item not found (it disappeared after the enumeration)".into());
    }
    Err(format!(
        "security find-generic-password failed: {}",
        output.error_text()
    ))
}

/// Top-level plist fields with their sizes/types; nested dictionaries are
/// expanded in brackets. Only names and sizes are returned: every value
/// (including key data) is discarded before the report is rendered.
fn secret_field_names(stdout: &[u8]) -> Result<Vec<String>, String> {
    let text = std::str::from_utf8(stdout)
        .map_err(|_| "the secret is not UTF-8 text".to_string())?;
    let bytes = super::keychain::decode_secret_output(text).map_err(|error| error.to_string())?;
    let value = super::keychain::parse_secret_bytes(&bytes).map_err(|error| error.to_string())?;
    let Some(dictionary) = value.as_dictionary() else {
        return Err("the secret is not a plist dictionary".into());
    };
    let mut names: Vec<String> = dictionary
        .iter()
        .map(|(key, value)| describe_secret_field(key, value))
        .collect();
    names.sort();
    Ok(names)
}

/// `LinkKey: present (string, 47 bytes)` / `Remote IRK: present (16 bytes)`.
/// The value itself is never formatted.
fn describe_secret_field(key: &str, value: &Value) -> String {
    if let Some(nested) = value.as_dictionary() {
        let mut inner: Vec<String> = nested
            .iter()
            .map(|(nested_key, nested_value)| describe_secret_field(nested_key, nested_value))
            .collect();
        inner.sort();
        return format!("{key}[{}]", inner.join(", "));
    }
    let description = if let Some(data) = value.as_data() {
        format!("present ({} bytes)", data.len())
    } else if let Some(text) = value.as_string() {
        format!("present (string, {} bytes)", text.len())
    } else if value.as_boolean().is_some() {
        "present (boolean)".to_string()
    } else if value.as_signed_integer().is_some() || value.as_unsigned_integer().is_some() {
        "present (integer)".to_string()
    } else if let Some(array) = value.as_array() {
        format!("present (array, {} item(s))", array.len())
    } else {
        "present".to_string()
    };
    format!("{key}: {description}")
}

fn collect_bluetooth(system: &dyn SelfTestSystem) -> BluetoothSection {
    let report = system
        .run(
            SYSTEM_PROFILER,
            &["-xml", "-detailLevel", "full", "SPBluetoothDataType"],
        )
        .and_then(|output| {
            if !output.success() {
                return Err(format!("system_profiler failed: {}", output.error_text()));
            }
            system::parse_bluetooth_report(&output.stdout)
        });
    let bluetoothd = system
        .run(PGREP, &["-x", "bluetoothd"])
        .map(|output| output.success());
    BluetoothSection { report, bluetoothd }
}

fn collect_esp(system: &dyn SelfTestSystem, env_device: Option<&str>) -> EspSection {
    let partitions = system
        .run(DISKUTIL, &["list", "-plist"])
        .and_then(|output| {
            if !output.success() {
                return Err(format!("diskutil list -plist failed: {}", output.error_text()));
            }
            let value = Value::from_reader(Cursor::new(output.stdout))
                .map_err(|error| format!("cannot parse diskutil list -plist: {error}"))?;
            Ok(system::parse_efi_partitions(&value))
        });
    let mounted = partitions.as_deref().unwrap_or(&[]);
    let config = find_bluevein_json(env_device, mounted).map(|path| {
        let bytes = fs::metadata(&path).map(|metadata| metadata.len()).unwrap_or(0);
        match fs::read(&path) {
            Ok(data) => match crate::config::BlueVeinConfig::from_json(
                &String::from_utf8_lossy(&data),
            ) {
                Ok(config) => ConfigSummary {
                    path,
                    bytes,
                    adapters: config.adapters.len(),
                    devices: config
                        .adapters
                        .values()
                        .map(|adapter| adapter.devices.len())
                        .sum(),
                    parse_error: None,
                },
                Err(error) => ConfigSummary {
                    path,
                    bytes,
                    adapters: 0,
                    devices: 0,
                    parse_error: Some(error.to_string()),
                },
            },
            Err(error) => ConfigSummary {
                path,
                bytes,
                adapters: 0,
                devices: 0,
                parse_error: Some(format!("cannot read bluevein.json: {error}")),
            },
        }
    });
    EspSection {
        env_device: env_device.map(str::to_string),
        partitions,
        config,
    }
}

fn find_bluevein_json(
    env_device: Option<&str>,
    partitions: &[EfiPartition],
) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(value) = env_device {
        let path = Path::new(value);
        if path.is_dir() {
            candidates.push(path.join("bluevein.json"));
        }
    }
    for partition in partitions {
        if let Some(mount_point) = &partition.mount_point {
            candidates.push(mount_point.join("bluevein.json"));
        }
    }
    candidates.into_iter().find(|candidate| candidate.is_file())
}

fn collect_service(
    system: &dyn SelfTestSystem,
    paths: &Paths,
    log_tail: Option<Result<Vec<String>, String>>,
) -> ServiceSection {
    let target = format!("system/{SERVICE_LABEL}");
    let loaded = system
        .run(LAUNCHCTL, &["print", &target])
        .map(|output| output.success());
    ServiceSection {
        plist_exists: paths.launchd_plist.is_file(),
        loaded,
        log_path: paths.log_file.clone(),
        log_file: file_state(&paths.log_file),
        log_tail,
    }
}

// ---------------------------------------------------------------------------
// Adapter pre-check shared by both import tests
// ---------------------------------------------------------------------------

/// Find an adapter that is safe to test against and record the reason when
/// there is none. Both import tests must return `NOT_VERIFIED` without
/// touching the keychain or `paired.db` in that case.
///
/// The reason strings are deliberately identical for the classic and LE tests:
/// `skipped: no adapter: ...` when `system_profiler` fails (Bluetooth off or no
/// controller) and `skipped: no adapter (...)` when the report has no usable
/// controller.
fn usable_adapter(
    system: &dyn SelfTestSystem,
    section: &mut TestSection,
) -> Option<String> {
    let adapters = match read_profiler(system) {
        Ok(adapters) => adapters,
        Err(error) => {
            section
                .steps
                .push(format!("skipped: no adapter: {error}"));
            return None;
        }
    };
    let adapter = match adapters
        .iter()
        .find(|adapter| adapter.address.is_some() && adapter.state.as_deref() != Some("attrib_off"))
    {
        Some(adapter) => adapter,
        None => {
            let detail = adapters
                .first()
                .map(|adapter| {
                    format!(
                        "controller_state={}, controller_address={}",
                        adapter.state.as_deref().unwrap_or("not reported"),
                        adapter.address.as_deref().unwrap_or("not reported")
                    )
                })
                .unwrap_or_else(|| "system_profiler reported no controller".to_string());
            section.steps.push(format!("skipped: no adapter ({detail})"));
            return None;
        }
    };
    let adapter_address = match adapter.address.clone() {
        Some(address) => address,
        None => {
            section
                .steps
                .push("skipped: no adapter (controller_address is missing)".to_string());
            return None;
        }
    };
    section.steps.push(format!(
        "adapter {adapter_address}: Bluetooth is usable (controller_state={})",
        adapter.state.as_deref().unwrap_or("not reported")
    ));
    Some(adapter_address)
}

// ---------------------------------------------------------------------------
// Classic import test
// ---------------------------------------------------------------------------

fn run_classic_import_test(
    system: &dyn SelfTestSystem,
    store: &mut dyn KeyStore,
    uid: Option<u32>,
    wait: Duration,
) -> TestSection {
    let mut section = TestSection::new();
    if uid != Some(0) {
        section
            .steps
            .push("skipped: requires root".to_string());
        return section;
    }
    if store.storage_kind() != StorageKind::Keychain {
        section.steps.push(
            "skipped: the classic test requires macOS 12+ System keychain storage (the legacy plist needs SIP off and a reboot)"
                .to_string(),
        );
        return section;
    }

    let adapter_address = match usable_adapter(system, &mut section) {
        Some(address) => address,
        None => return section,
    };

    // Never overwrite a real bond that happens to use the test address.
    match store.read_device(TEST_CLASSIC_ADDRESS) {
        Ok(None) => {}
        Ok(Some(_)) => {
            section.steps.push(format!(
                "skipped: a pairing record already exists for {TEST_CLASSIC_ADDRESS}; refusing to overwrite it"
            ));
            return section;
        }
        Err(error) => {
            section.result = TestResult::Fail;
            section.errors.push(format!(
                "cannot read the existing record for {TEST_CLASSIC_ADDRESS}: {error}"
            ));
            return section;
        }
    }

    let link_key = match random_hex(system) {
        Ok(key) => key,
        Err(error) => {
            section.steps.push(format!("skipped: {error}"));
            return section;
        }
    };
    let device = BluetoothDevice {
        mac_address: TEST_CLASSIC_ADDRESS.to_string(),
        name: Some("BlueVein Test Classic".to_string()),
        pending_deletion: None,
        classic: Some(ClassicKeys {
            link_key,
            key_type: 5, // Authenticated
            pin_length: 0,
        }),
        le: None,
    };
    if let Err(error) = store.write_device(&adapter_address, &device) {
        section.result = TestResult::Fail;
        section
            .errors
            .push(format!("keychain write failed: {error}"));
        remove_classic_item(store, &adapter_address, &mut section);
        return section;
    }
    section.steps.push(format!(
        "wrote a MobileBluetooth keychain item for {TEST_CLASSIC_ADDRESS} (Authenticated link key, 16 bytes; the value is not recorded)"
    ));

    match system.restart_bluetoothd() {
        RestartOutcome::Restarted => section
            .steps
            .push("restarted bluetoothd with pkill".to_string()),
        RestartOutcome::RebootRequired => {
            section.steps.push(
                "bluetoothd restart was refused (pkill); imported keys would be applied only after a reboot"
                    .to_string(),
            );
            section.errors.push(
                "cannot verify the import in-process: bluetoothd did not restart (on macOS 26/27 this happens with SIP enabled)"
                    .to_string(),
            );
            remove_classic_item(store, &adapter_address, &mut section);
            let _ = system.restart_bluetoothd();
            section.result = TestResult::NotVerified;
            return section;
        }
    }

    system.sleep(wait);
    let appeared = match find_reported_device(system, TEST_CLASSIC_ADDRESS) {
        Ok(Some(name)) => {
            section.steps.push(format!(
                "device appeared in system_profiler after {} s (name: {name})",
                wait.as_secs()
            ));
            true
        }
        Ok(None) => {
            section.steps.push(format!(
                "device did not appear in system_profiler after {} s",
                wait.as_secs()
            ));
            false
        }
        Err(error) => {
            section
                .steps
                .push("system_profiler could not be read after the restart".to_string());
            section.errors.push(error);
            false
        }
    };

    let cleanup_ok = cleanup_classic(system, store, &adapter_address, wait, &mut section);
    if appeared && cleanup_ok {
        section.result = TestResult::Pass;
    } else {
        section.result = TestResult::Fail;
        if !appeared {
            section.errors.push(format!(
                "classic import was not confirmed: {TEST_CLASSIC_ADDRESS} was not listed by system_profiler after the keychain write and bluetoothd restart"
            ));
        }
    }
    section
}

fn cleanup_classic(
    system: &dyn SelfTestSystem,
    store: &mut dyn KeyStore,
    adapter: &str,
    wait: Duration,
    section: &mut TestSection,
) -> bool {
    let mut ok = true;
    match store.delete_device(adapter, TEST_CLASSIC_ADDRESS) {
        Ok(()) => section.steps.push(format!(
            "removed the MobileBluetooth item for {TEST_CLASSIC_ADDRESS}"
        )),
        Err(error) => {
            ok = false;
            section
                .errors
                .push(format!("cannot remove the test keychain item: {error}"));
        }
    }
    match store.read_device(TEST_CLASSIC_ADDRESS) {
        Ok(None) => section
            .steps
            .push("verified the test keychain item is gone".to_string()),
        Ok(Some(_)) => {
            ok = false;
            section
                .errors
                .push("the test keychain item is still present after deletion".to_string());
        }
        Err(error) => section.errors.push(format!(
            "cannot verify that the test keychain item is gone: {error}"
        )),
    }
    match system.restart_bluetoothd() {
        RestartOutcome::Restarted => {
            system.sleep(wait);
            match find_reported_device(system, TEST_CLASSIC_ADDRESS) {
                Ok(None) => section.steps.push(format!(
                    "device disappeared from system_profiler after the cleanup restart (reversible)"
                )),
                Ok(Some(name)) => section.steps.push(format!(
                    "device is still listed after cleanup (name: {name}); macOS remembered the entry, but no key material remains"
                )),
                Err(error) => section.errors.push(format!(
                    "cannot verify the removal with system_profiler: {error}"
                )),
            }
        }
        RestartOutcome::RebootRequired => section.steps.push(
            "cleanup restart was refused; the device entry may stay listed until the next reboot, but the keychain item is removed"
                .to_string(),
        ),
    }
    ok
}

fn remove_classic_item(
    store: &mut dyn KeyStore,
    adapter: &str,
    section: &mut TestSection,
) {
    match store.delete_device(adapter, TEST_CLASSIC_ADDRESS) {
        Ok(()) => section
            .steps
            .push("removed the test keychain item".to_string()),
        Err(error) => section
            .errors
            .push(format!("cannot remove the test keychain item: {error}")),
    }
}

// ---------------------------------------------------------------------------
// LE import test (experimental)
// ---------------------------------------------------------------------------

fn run_le_import_test(
    system: &dyn SelfTestSystem,
    store: &mut KeychainStore,
    uid: Option<u32>,
    paths: &Paths,
    timestamp: u64,
    wait: Duration,
) -> TestSection {
    let mut section = TestSection::new();
    if uid != Some(0) {
        section.steps.push("skipped: requires root".to_string());
        return section;
    }
    if store.storage_kind() != StorageKind::Keychain {
        section.steps.push(
            "skipped: the LE test requires macOS 12+ System keychain storage".to_string(),
        );
        return section;
    }
    // No adapter or Bluetooth off: system_profiler can never confirm the
    // import, so report the same reason as the classic test. This check runs
    // before paired.db and keychain access, so no backup or row is created.
    if usable_adapter(system, &mut section).is_none() {
        return section;
    }
    if !paths.paired_db.is_file() {
        section.steps.push(format!(
            "skipped: {} does not exist (Bluetooth was never used on this Mac?)",
            paths.paired_db.display()
        ));
        return section;
    }
    match store.read_device(TEST_LE_ADDRESS) {
        Ok(None) => {}
        Ok(Some(_)) => {
            section.steps.push(format!(
                "skipped: a pairing record already exists for {TEST_LE_ADDRESS}; refusing to overwrite it"
            ));
            return section;
        }
        Err(error) => {
            section.result = TestResult::Fail;
            section.errors.push(format!(
                "cannot read the existing record for {TEST_LE_ADDRESS}: {error}"
            ));
            return section;
        }
    }

    let backup_dir = paths
        .backup_root
        .join(format!("bluevein-selftest-{timestamp}"));
    let backup = match backup_database(&paths.paired_db, &backup_dir) {
        Ok(backup) => {
            section.backup_dir = Some(backup_dir.clone());
            section.steps.push(format!(
                "backed up {} (and WAL/SHM if present) to {} and verified the copy with SHA-256",
                paths.paired_db.display(),
                backup_dir.display()
            ));
            backup
        }
        Err(error) => {
            section.result = TestResult::NotVerified;
            section.steps.push(
                "skipped: the backup failed, so the pairing database was not modified".to_string(),
            );
            section.errors.push(format!("backup failed: {error}"));
            return section;
        }
    };

    let database = paths.paired_db.to_string_lossy().to_string();
    let columns = match system.run(SQLITE3, &[&database, "PRAGMA table_info(PairedDevices);"]) {
        Ok(output) if output.success() => parse_table_info(&output.stdout_text()),
        Ok(output) => {
            section.result = TestResult::NotVerified;
            section.steps.push(format!(
                "skipped: cannot read the PairedDevices schema ({})",
                output.error_text()
            ));
            return section;
        }
        Err(error) => {
            section.result = TestResult::NotVerified;
            section.steps.push(format!("skipped: cannot run sqlite3: {error}"));
            return section;
        }
    };
    if columns.is_empty() {
        section.result = TestResult::NotVerified;
        section.steps.push(format!(
            "skipped: the PairedDevices table is missing from {}",
            paths.paired_db.display()
        ));
        return section;
    }

    let uuid = match random_uuid_v4(system) {
        Ok(uuid) => uuid,
        Err(error) => {
            section.result = TestResult::NotVerified;
            section.steps.push(format!("skipped: {error}"));
            return section;
        }
    };
    let (ltk, local_ltk, irk) = match (random_hex(system), random_hex(system), random_hex(system)) {
        (Ok(ltk), Ok(local_ltk), Ok(irk)) => (ltk, local_ltk, irk),
        (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => {
            section.result = TestResult::NotVerified;
            section.steps.push(format!("skipped: {error}"));
            return section;
        }
    };
    let address_value = format!("Public {TEST_LE_ADDRESS}");
    let insert = match build_insert(&columns, &uuid, TEST_LE_NAME, &address_value) {
        Ok(insert) => insert,
        Err(error) => {
            section.result = TestResult::Fail;
            section.errors.push(error);
            return section;
        }
    };
    let insert_sql = format!("PRAGMA busy_timeout=5000;\n{insert}");
    match system.run(SQLITE3, &[&database, &insert_sql]) {
        Ok(output) if output.success() => {
            section.database_touched = true;
            section.steps.push(format!(
                "inserted one PairedDevices row (Uuid, Name=\"{TEST_LE_NAME}\", Address=\"{address_value}\"; remaining columns 0 or NULL)"
            ));
        }
        Ok(output) => {
            section.result = TestResult::Fail;
            section
                .errors
                .push(format!("sqlite3 INSERT failed: {}", output.error_text()));
            restore_database_section(&backup, &mut section);
            return section;
        }
        Err(error) => {
            section.result = TestResult::Fail;
            section.errors.push(format!("sqlite3 INSERT failed: {error}"));
            restore_database_section(&backup, &mut section);
            return section;
        }
    }

    let device = BluetoothDevice {
        mac_address: TEST_LE_ADDRESS.to_string(),
        name: Some(TEST_LE_NAME.to_string()),
        pending_deletion: None,
        classic: None,
        le: Some(LeKeys {
            ltk: Some(legacy_ltk(&ltk)),
            peripheral_ltk: Some(legacy_ltk(&local_ltk)),
            irk: Some(irk),
            irk_encoding: Some("windows".to_string()),
            csrk_local: None,
            csrk_remote: None,
            address_type: Some("public".to_string()),
        }),
    };
    if let Err(error) = store.write_le_with_label(&device, &uuid) {
        section.result = TestResult::Fail;
        section
            .errors
            .push(format!("BluetoothLE keychain write failed: {error}"));
        remove_le_item(store, &mut section);
        restore_database_section(&backup, &mut section);
        return section;
    }
    section.steps.push(
        "created a BluetoothLE keychain item (Remote/Local Encryption, LTK/IRK/EDIV/RAND, type 0, label = the test UUID; key values are not recorded)"
            .to_string(),
    );

    match system.restart_bluetoothd() {
        RestartOutcome::Restarted => section
            .steps
            .push("restarted bluetoothd with pkill".to_string()),
        RestartOutcome::RebootRequired => {
            section.steps.push(
                "bluetoothd restart was refused (pkill); the LE row would be read only after a reboot"
                    .to_string(),
            );
            section.errors.push(
                "cannot verify the LE import in-process: bluetoothd did not restart (on macOS 26/27 this happens with SIP enabled)"
                    .to_string(),
            );
            let cleanup_ok = cleanup_le(system, store, &backup, &database, &uuid, wait, &mut section);
            if !cleanup_ok {
                section.errors.push(
                    "cleanup had errors; the database backup was restored where needed".to_string(),
                );
            }
            section.result = TestResult::NotVerified;
            return section;
        }
    }

    system.sleep(wait);
    let appeared = match find_reported_device(system, TEST_LE_ADDRESS) {
        Ok(Some(name)) => {
            section.steps.push(format!(
                "device appeared in system_profiler after {} s (name: {name})",
                wait.as_secs()
            ));
            true
        }
        Ok(None) => {
            section.steps.push(format!(
                "device did not appear in system_profiler after {} s",
                wait.as_secs()
            ));
            false
        }
        Err(error) => {
            section
                .steps
                .push("system_profiler could not be read after the restart".to_string());
            section.errors.push(error);
            false
        }
    };

    let cleanup_ok = cleanup_le(system, store, &backup, &database, &uuid, wait, &mut section);
    if appeared && cleanup_ok {
        section.result = TestResult::Pass;
    } else {
        section.result = TestResult::Fail;
        if !appeared {
            section.errors.push(format!(
                "LE import was not confirmed: {TEST_LE_ADDRESS} was not listed by system_profiler after the paired.db row, keychain item and bluetoothd restart"
            ));
        }
    }
    section
}

fn legacy_ltk(key: &str) -> LeLongTermKey {
    LeLongTermKey {
        key: key.to_string(),
        authenticated: Some(0),
        enc_size: Some(16),
        ediv: Some(0),
        rand: Some(0),
    }
}

fn cleanup_le(
    system: &dyn SelfTestSystem,
    store: &mut dyn KeyStore,
    backup: &DatabaseBackup,
    database: &str,
    uuid: &str,
    wait: Duration,
    section: &mut TestSection,
) -> bool {
    let mut ok = true;
    match store.delete_device("", TEST_LE_ADDRESS) {
        Ok(()) => section.steps.push(format!(
            "removed the BluetoothLE item for {TEST_LE_ADDRESS}"
        )),
        Err(error) => {
            ok = false;
            section
                .errors
                .push(format!("cannot remove the test keychain item: {error}"));
        }
    }
    match store.read_device(TEST_LE_ADDRESS) {
        Ok(None) => section
            .steps
            .push("verified the test keychain item is gone".to_string()),
        Ok(Some(_)) => {
            ok = false;
            section
                .errors
                .push("the test keychain item is still present after deletion".to_string());
        }
        Err(error) => section.errors.push(format!(
            "cannot verify that the test keychain item is gone: {error}"
        )),
    }

    let address_value = format!("Public {TEST_LE_ADDRESS}");
    let delete_sql = format!(
        "DELETE FROM PairedDevices WHERE Uuid = {} OR Address = {} OR ResolvedAddress = {};",
        sql_string_literal(uuid),
        sql_string_literal(&address_value),
        sql_string_literal(&address_value)
    );
    match system.run(SQLITE3, &[database, &delete_sql]) {
        Ok(output) if output.success() => section.steps.push(
            "deleted the test row from PairedDevices".to_string(),
        ),
        Ok(output) => {
            ok = false;
            section
                .errors
                .push(format!("sqlite3 DELETE failed: {}", output.error_text()));
            restore_database_section(backup, section);
        }
        Err(error) => {
            ok = false;
            section
                .errors
                .push(format!("sqlite3 DELETE failed: {error}"));
            restore_database_section(backup, section);
        }
    }

    let count_sql = format!(
        "SELECT COUNT(*) FROM PairedDevices WHERE Uuid = {} OR Address = {} OR ResolvedAddress = {};",
        sql_string_literal(uuid),
        sql_string_literal(&address_value),
        sql_string_literal(&address_value)
    );
    match system.run(SQLITE3, &[database, &count_sql]) {
        Ok(output) if output.success() && output.stdout_text().trim() == "0" => section
            .steps
            .push("verified the test row is gone from PairedDevices".to_string()),
        Ok(output) => {
            ok = false;
            section.errors.push(format!(
                "the test row was not removed (SELECT COUNT returned {:?}); restoring the backup",
                output.stdout_text().trim()
            ));
            restore_database_section(backup, section);
        }
        Err(error) => {
            ok = false;
            section.errors.push(format!(
                "cannot verify that the test row is gone: {error}; restoring the backup"
            ));
            restore_database_section(backup, section);
        }
    }

    match system.restart_bluetoothd() {
        RestartOutcome::Restarted => {
            system.sleep(wait);
            match find_reported_device(system, TEST_LE_ADDRESS) {
                Ok(None) => section.steps.push(
                    "device disappeared from system_profiler after the cleanup restart (reversible)"
                        .to_string(),
                ),
                Ok(Some(name)) => section.steps.push(format!(
                    "device is still listed after cleanup (name: {name}); macOS remembered the entry, but no test row or key material remains"
                )),
                Err(error) => section.errors.push(format!(
                    "cannot verify the removal with system_profiler: {error}"
                )),
            }
        }
        RestartOutcome::RebootRequired => section.steps.push(
            "cleanup restart was refused; the device entry may stay listed until the next reboot, but the row and keychain item are removed"
                .to_string(),
        ),
    }
    ok
}

fn remove_le_item(store: &mut dyn KeyStore, section: &mut TestSection) {
    match store.delete_device("", TEST_LE_ADDRESS) {
        Ok(()) => section
            .steps
            .push("removed the test keychain item".to_string()),
        Err(error) => section
            .errors
            .push(format!("cannot remove the test keychain item: {error}")),
    }
}

fn read_profiler(system: &dyn SelfTestSystem) -> Result<Vec<AdapterInfo>, String> {
    let output = system.run(
        SYSTEM_PROFILER,
        &["-xml", "-detailLevel", "full", "SPBluetoothDataType"],
    )?;
    if !output.success() {
        return Err(format!("system_profiler failed: {}", output.error_text()));
    }
    system::parse_bluetooth_report(&output.stdout)
        .map_err(|error| format!("cannot parse system_profiler: {error}"))
}

fn find_reported_device(
    system: &dyn SelfTestSystem,
    address: &str,
) -> Result<Option<String>, String> {
    let normalized = crate::bluetooth::normalize_mac(address);
    let adapters = read_profiler(system)?;
    for adapter in adapters {
        for device in adapter.devices {
            if device
                .address
                .as_deref()
                .map(crate::bluetooth::normalize_mac)
                .is_some_and(|reported| reported == normalized)
            {
                return Ok(Some(
                    device.name.unwrap_or_else(|| "name not reported".to_string()),
                ));
            }
        }
    }
    Ok(None)
}

fn random_hex(system: &dyn SelfTestSystem) -> Result<String, String> {
    let mut bytes = [0u8; 16];
    system.random_bytes(&mut bytes)?;
    Ok(hex::encode_upper(bytes))
}

fn random_uuid_v4(system: &dyn SelfTestSystem) -> Result<String, String> {
    let mut bytes = [0u8; 16];
    system.random_bytes(&mut bytes)?;
    Ok(format_uuid_v4(bytes))
}

fn format_uuid_v4(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode_upper(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

// ---------------------------------------------------------------------------
// paired.db backup / restore
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct BackupFile {
    original: PathBuf,
    backup: PathBuf,
    digest: String,
}

#[derive(Debug, Clone)]
struct DatabaseBackup {
    original: PathBuf,
    backup: PathBuf,
    digest: String,
    wal: Option<BackupFile>,
    shm: Option<BackupFile>,
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let data = fs::read(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    Ok(hex::encode(Sha256::digest(&data)))
}

fn prepare_backup_directory(directory: &Path) -> Result<(), String> {
    if let Some(parent) = directory.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| {
                format!("cannot create {}: {error}", parent.display())
            })?;
        }
    }
    match fs::create_dir(directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(format!("cannot create {}: {error}", directory.display()))
        }
    }
    let metadata = fs::symlink_metadata(directory)
        .map_err(|error| format!("cannot stat {}: {error}", directory.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "{} is a symbolic link; refusing to write the pairing-database backup through it",
            directory.display()
        ));
    }
    if !metadata.is_dir() {
        return Err(format!("{} is not a directory", directory.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // The selftest backs up the pairing database as root. A directory
        // planted by another local user must not receive root-written data.
        // SAFETY: geteuid has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        if metadata.uid() != uid {
            return Err(format!(
                "{} is owned by uid {}, not by the current user (uid {uid}); refusing to use it",
                directory.display(),
                metadata.uid()
            ));
        }
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).map_err(|error| {
            format!(
                "cannot restrict the backup directory {}: {error}",
                directory.display()
            )
        })?;
    }
    Ok(())
}

fn backup_database(database: &Path, directory: &Path) -> Result<DatabaseBackup, String> {
    let metadata = fs::metadata(database)
        .map_err(|error| format!("cannot read {}: {error}", database.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", database.display()));
    }
    prepare_backup_directory(directory)?;

    let target = directory.join("paired.db");
    let digest = sha256_file(database)?;
    fs::copy(database, &target)
        .map_err(|error| format!("cannot copy {}: {error}", database.display()))?;
    let copied = sha256_file(&target)?;
    if copied != digest {
        return Err(format!(
            "the backup copy does not match {} (SHA-256 {copied} != {digest})",
            database.display()
        ));
    }

    let mut wal = None;
    let mut shm = None;
    for (suffix, slot) in [("-wal", &mut wal), ("-shm", &mut shm)] {
        let original = with_suffix(database, suffix);
        if !original.is_file() {
            continue;
        }
        let target = with_suffix(&target, suffix);
        let digest = sha256_file(&original)?;
        fs::copy(&original, &target).map_err(|error| {
            format!("cannot copy {}: {error}", original.display())
        })?;
        let copied = sha256_file(&target)?;
        if copied != digest {
            return Err(format!(
                "the backup copy of {} does not match the original (SHA-256 mismatch)",
                original.display()
            ));
        }
        *slot = Some(BackupFile {
            original,
            backup: target,
            digest,
        });
    }

    Ok(DatabaseBackup {
        original: database.to_path_buf(),
        backup: target,
        digest,
        wal,
        shm,
    })
}

fn restore_database(backup: &DatabaseBackup) -> Result<(), String> {
    // A WAL/SHM that appeared during the test belongs to the newer state and
    // must be removed first; otherwise SQLite could replay the test row after
    // the old database file has been copied back.
    for suffix in ["-wal", "-shm"] {
        let current = with_suffix(&backup.original, suffix);
        match fs::remove_file(&current) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("cannot remove {}: {error}", current.display()))
            }
        }
    }
    fs::copy(&backup.backup, &backup.original).map_err(|error| {
        format!(
            "cannot restore {} from {}: {error}",
            backup.original.display(),
            backup.backup.display()
        )
    })?;
    let digest = sha256_file(&backup.original)?;
    if digest != backup.digest {
        return Err(format!(
            "the restored database does not match the backup (SHA-256 {digest} != {})",
            backup.digest
        ));
    }
    for file in [&backup.wal, &backup.shm].into_iter().flatten() {
        fs::copy(&file.backup, &file.original).map_err(|error| {
            format!(
                "cannot restore {} from {}: {error}",
                file.original.display(),
                file.backup.display()
            )
        })?;
        let digest = sha256_file(&file.original)?;
        if digest != file.digest {
            return Err(format!(
                "the restored copy of {} does not match the backup",
                file.original.display()
            ));
        }
    }
    Ok(())
}

fn restore_database_section(backup: &DatabaseBackup, section: &mut TestSection) {
    match restore_database(backup) {
        Ok(()) => section.steps.push(format!(
            "restored {} from the backup",
            backup.original.display()
        )),
        Err(error) => section
            .errors
            .push(format!("RESTORING THE PAIRING DATABASE FAILED: {error}")),
    }
}

// ---------------------------------------------------------------------------
// SQLite helpers
// ---------------------------------------------------------------------------

/// SQLite string literal: `'` is doubled and nothing is interpolated into the
/// process command line. The SQL is passed as one argv element to sqlite3.
fn sql_string_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn parse_table_info(text: &str) -> Vec<String> {
    let mut columns = Vec::new();
    for line in text.lines() {
        let mut fields = line.split('|');
        let _index = fields.next();
        if let Some(name) = fields.next().map(str::trim).filter(|name| !name.is_empty()) {
            columns.push(name.to_string());
        }
    }
    columns
}

/// Build a column-aware INSERT: macOS 12-15 may carry an older `PairedDevices`
/// layout, so only the columns reported by `PRAGMA table_info` are written.
fn build_insert(
    columns: &[String],
    uuid: &str,
    name: &str,
    address: &str,
) -> Result<String, String> {
    let available: std::collections::HashSet<&str> =
        columns.iter().map(String::as_str).collect();
    for required in ["Uuid", "Name", "Address"] {
        if !available.contains(required) {
            return Err(format!(
                "PairedDevices has no {required} column (columns: {})",
                columns.join(", ")
            ));
        }
    }
    let mut names = vec!["Uuid", "Name", "Address"];
    let mut values = vec![
        sql_string_literal(uuid),
        sql_string_literal(name),
        sql_string_literal(address),
    ];
    let optional: [(&str, String); 7] = [
        ("ResolvedAddress", sql_string_literal(address)),
        ("NameOrigin", "2".to_string()),
        ("LastSeenTime", "0".to_string()),
        ("LastConnectionTime", "0".to_string()),
        ("GATTServiceChangeConfig", "0".to_string()),
        ("Tags", "NULL".to_string()),
        ("iCloudIdentifier", "NULL".to_string()),
    ];
    for (column, value) in optional {
        if available.contains(column) {
            names.push(column);
            values.push(value);
        }
    }
    Ok(format!(
        "INSERT INTO PairedDevices ({}) VALUES ({});",
        names.join(", "),
        values.join(", ")
    ))
}

// ---------------------------------------------------------------------------
// Log tail
// ---------------------------------------------------------------------------

fn log_tail(path: &Path, max_lines: usize) -> Result<Vec<String>, String> {
    let mut file = fs::File::open(path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    let length = file
        .metadata()
        .map_err(|error| format!("cannot stat {}: {error}", path.display()))?
        .len();
    let truncated = length > LOG_TAIL_BYTES;
    if truncated {
        file.seek(SeekFrom::End(-(LOG_TAIL_BYTES as i64)))
            .map_err(|error| format!("cannot seek {}: {error}", path.display()))?;
    }
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let text = String::from_utf8_lossy(&data);
    let mut lines: Vec<String> = text
        .lines()
        .map(redact_key_material)
        .collect();
    if truncated && !lines.is_empty() {
        // The first line is probably a fragment of a longer line.
        lines.remove(0);
    }
    if lines.len() > max_lines {
        lines = lines.split_off(lines.len() - max_lines);
    }
    Ok(lines)
}

/// Replace runs of hex digits (optionally separated by `-`/`:`) that contain at
/// least 32 hex digits. A 16-byte key is 32 hex digits; MAC addresses (12) and
/// ordinary words are left alone.
fn redact_key_material(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut token = String::new();
    let mut hex_digits = 0usize;
    let flush = |output: &mut String, token: &mut String, hex_digits: usize| {
        if hex_digits >= 32 {
            output.push_str("[redacted key material]");
        } else {
            output.push_str(token);
        }
        token.clear();
    };
    for character in text.chars() {
        if character.is_ascii_hexdigit() || character == '-' || character == ':' {
            token.push(character);
            if character.is_ascii_hexdigit() {
                hex_digits += 1;
            }
        } else {
            flush(&mut output, &mut token, hex_digits);
            hex_digits = 0;
            output.push(character);
        }
    }
    flush(&mut output, &mut token, hex_digits);
    output
}

// ---------------------------------------------------------------------------
// Report rendering
// ---------------------------------------------------------------------------

fn sip_label(status: SipStatus) -> &'static str {
    match status {
        SipStatus::Enabled => "enabled",
        SipStatus::Disabled => "disabled",
        SipStatus::Custom => "custom configuration",
        SipStatus::Unknown => "unknown",
    }
}

fn storage_label(kind: &Result<StorageKind, String>) -> String {
    match kind {
        Ok(StorageKind::Keychain) => "System keychain (macOS 12+)".to_string(),
        Ok(StorageKind::Plist) => "legacy bluetoothd plist (macOS 10.13-11)".to_string(),
        Err(error) => format!("unavailable ({error})"),
    }
}

fn render_service_items(output: &mut String, items: &ServiceItems) {
    match &items.accounts {
        Err(error) => output.push_str(&format!(
            "- {}: unavailable ({error})\n",
            items.service
        )),
        Ok(accounts) => {
            output.push_str(&format!("- {}: {} item(s)\n", items.service, accounts.len()));
            for account in accounts.iter().take(ACCOUNT_LIST_LIMIT) {
                output.push_str(&format!("  - account: {account}\n"));
            }
            if accounts.len() > ACCOUNT_LIST_LIMIT {
                output.push_str(&format!(
                    "  - ... and {} more account(s)\n",
                    accounts.len() - ACCOUNT_LIST_LIMIT
                ));
            }
            if !accounts.is_empty() {
                output.push_str(&format!(
                    "- {} fields (names and sizes only; values are never recorded):\n",
                    items.service
                ));
                for field in &items.fields {
                    match &field.fields {
                        Ok(fields) if fields.is_empty() => output.push_str(&format!(
                            "  - {}: no fields\n",
                            field.account
                        )),
                        Ok(fields) => output.push_str(&format!(
                            "  - {}: {}\n",
                            field.account,
                            fields.join(", ")
                        )),
                        Err(error) => output.push_str(&format!(
                            "  - {}: unavailable ({error})\n",
                            field.account
                        )),
                    }
                }
                if accounts.len() > FIELD_DETAIL_LIMIT {
                    output.push_str(&format!(
                        "  - ... fields were read for the first {} of {} item(s)\n",
                        FIELD_DETAIL_LIMIT,
                        accounts.len()
                    ));
                }
            }
        }
    }
}

fn render_test(output: &mut String, heading: &str, key: &str, section: &TestSection, warning: Option<String>) {
    output.push_str(&format!("## {heading}\n\n"));
    if let Some(warning) = warning {
        output.push_str(&format!("> Warning: {warning}\n\n"));
    }
    output.push_str(&format!("{key}: {}\n\n", section.result.label()));
    if !section.steps.is_empty() {
        output.push_str("Steps:\n");
        for step in &section.steps {
            output.push_str(&format!("- {step}\n"));
        }
        output.push('\n');
    }
    if !section.errors.is_empty() {
        output.push_str("Errors:\n");
        for error in &section.errors {
            output.push_str(&format!("- {error}\n"));
        }
        output.push('\n');
    }
    if !section.notes.is_empty() {
        output.push_str("Notes:\n");
        for note in &section.notes {
            output.push_str(&format!("- {note}\n"));
        }
        output.push('\n');
    }
}

impl ReportData {
    fn summary_line(&self) -> String {
        let mut parts = Vec::new();
        match &self.environment.version {
            Ok((major, minor)) => {
                parts.push(format!("macOS {major}.{minor} ({})", self.environment.arch))
            }
            Err(_) => parts.push(format!("macOS unknown ({})", self.environment.arch)),
        }
        parts.push(format!("SIP {}", sip_label(self.sip.status)));
        parts.push(format!("storage {}", storage_label(&self.storage.kind)));
        let classic = match &self.keychain.classic.accounts {
            Ok(accounts) => accounts.len().to_string(),
            Err(_) => "?".to_string(),
        };
        let le = match &self.keychain.le.accounts {
            Ok(accounts) => accounts.len().to_string(),
            Err(_) => "?".to_string(),
        };
        parts.push(format!("keychain {classic} classic/{le} LE item(s)"));
        let devices = self
            .bluetooth
            .report
            .as_ref()
            .map(|adapters| adapters.iter().map(|adapter| adapter.devices.len()).sum::<usize>())
            .unwrap_or(0);
        parts.push(format!("{devices} Bluetooth device(s)"));
        if let Some(classic) = &self.classic {
            parts.push(format!("classic_import: {}", classic.result.label()));
        }
        if let Some(le) = &self.le {
            parts.push(format!("le_import: {}", le.result.label()));
        }
        parts.join(", ")
    }

    fn render_markdown(&self) -> String {
        let mut output = String::new();
        output.push_str("# BlueVein selftest report\n\n");
        output.push_str(&format!(
            "Generated: {} (Unix timestamp {})\n\n",
            format_utc(self.timestamp),
            self.timestamp
        ));

        output.push_str("## Environment\n\n");
        match &self.environment.version {
            Ok((major, minor)) => {
                let build = self
                    .environment
                    .build
                    .as_deref()
                    .map(|build| format!(", build {build}"))
                    .unwrap_or_default();
                output.push_str(&format!("- macOS: {major}.{minor}{build}\n"));
            }
            Err(error) => output.push_str(&format!("- macOS: unknown ({error})\n")),
        }
        output.push_str(&format!(
            "- Architecture: {}\n",
            self.environment.arch
        ));
        output.push_str(&format!(
            "- Running as: {}\n",
            match self.environment.uid {
                Some(0) => "root".to_string(),
                Some(uid) => format!("ordinary user (uid {uid})"),
                None => "unknown user".to_string(),
            }
        ));
        output.push_str(&format!("- BlueVein: {}\n\n", self.version));

        output.push_str("## SIP\n\n");
        output.push_str(&format!("- Status: {}\n", sip_label(self.sip.status)));
        if !self.sip.raw.is_empty() {
            output.push_str(&format!("- `csrutil status`: {}\n", self.sip.raw));
        }
        if let Some(error) = &self.sip.error {
            output.push_str(&format!("- Error: {error}\n"));
        }
        output.push_str(
            "- Note: reading and writing System keychain items works with SIP on; restarting bluetoothd may be refused on macOS 26/27 with SIP enabled.\n\n",
        );

        output.push_str("## Storage\n\n");
        output.push_str(&format!(
            "- Selected: {}\n",
            storage_label(&self.storage.kind)
        ));
        output.push_str(&format!(
            "- {}\n\n",
            file_line("Path", &self.storage.path, self.storage.file)
        ));

        output.push_str("## Keychain\n\n");
        output.push_str(&format!(
            "- System keychain: {}\n",
            match self.keychain.file {
                Some(file) => format!(
                    "{} (mode {:04o}, {} bytes)",
                    self.keychain.path.display(),
                    file.mode,
                    file.size
                ),
                None => format!("{} (missing or unreadable)", self.keychain.path.display()),
            }
        ));
        match &self.keychain.access {
            Ok(()) => output.push_str(
                "- Access: ok (`security dump-keychain` read item attributes only)\n",
            ),
            Err(error) => output.push_str(&format!("- Access: error: {error}\n")),
        }
        render_service_items(&mut output, &self.keychain.classic);
        render_service_items(&mut output, &self.keychain.le);
        output.push_str(
            "- Privacy: Keychain secrets were parsed only to list field names and sizes; LinkKey, IRK, LTK and CSRK values are never written to this report.\n",
        );
        output.push_str(
            "- Reading field names uses `security find-generic-password -w`; macOS may ask for keychain approval. A refused or timed-out read is reported as unavailable and its output is discarded.\n\n",
        );

        output.push_str("## Bluetooth\n\n");
        match &self.bluetooth.report {
            Err(error) => output.push_str(&format!("- system_profiler: failed: {error}\n")),
            Ok(adapters) => {
                output.push_str("- system_profiler: ok\n");
                for (index, adapter) in adapters.iter().enumerate() {
                    output.push_str(&format!(
                        "- Controller {}: address {}, state {}, devices {}\n",
                        index + 1,
                        adapter.address.as_deref().unwrap_or("not reported"),
                        adapter.state.as_deref().unwrap_or("not reported"),
                        adapter.devices.len()
                    ));
                }
            }
        }
        match &self.bluetooth.bluetoothd {
            Ok(true) => output.push_str("- bluetoothd: running\n\n"),
            Ok(false) => output.push_str("- bluetoothd: not running\n\n"),
            Err(error) => output.push_str(&format!("- bluetoothd: unknown ({error})\n\n")),
        }

        output.push_str("## ESP\n\n");
        output.push_str(&format!(
            "- BLUEVEIN_EFI_DEVICE: {}\n",
            self.esp.env_device.as_deref().unwrap_or("not set (auto-detect)")
        ));
        match &self.esp.partitions {
            Err(error) => output.push_str(&format!("- diskutil: {error}\n")),
            Ok(partitions) if partitions.is_empty() => {
                output.push_str("- diskutil: no EFI partition found\n")
            }
            Ok(partitions) => {
                for partition in partitions {
                    let mount = match &partition.mount_point {
                        Some(path) => format!("mounted at {}", path.display()),
                        None => "not mounted".to_string(),
                    };
                    output.push_str(&format!(
                        "- {} on {}: {mount}\n",
                        partition.identifier, partition.disk
                    ));
                }
            }
        }
        match &self.esp.config {
            Some(config) => match &config.parse_error {
                Some(error) => output.push_str(&format!(
                    "- bluevein.json: {} ({} bytes; cannot parse: {error})\n\n",
                    config.path.display(),
                    config.bytes
                )),
                None => output.push_str(&format!(
                    "- bluevein.json: {} ({} bytes; {} adapter(s), {} device(s))\n\n",
                    config.path.display(),
                    config.bytes,
                    config.adapters,
                    config.devices
                )),
            },
            None => output.push_str("- bluevein.json: not found on the mounted ESP/volume\n\n"),
        }

        output.push_str("## Service\n\n");
        output.push_str(&format!(
            "- LaunchDaemon {}: {}\n",
            LAUNCHD_PLIST,
            if self.service.plist_exists {
                "present"
            } else {
                "not installed"
            }
        ));
        match &self.service.loaded {
            Ok(true) => output.push_str(&format!("- launchctl: {SERVICE_LABEL} is loaded\n")),
            Ok(false) => output.push_str(&format!(
                "- launchctl: {SERVICE_LABEL} is not loaded\n"
            )),
            Err(error) => output.push_str(&format!("- launchctl: unknown ({error})\n")),
        }
        output.push_str(&format!(
            "- {}\n",
            file_line("Log", &self.service.log_path, self.service.log_file)
        ));
        if let Some(tail) = &self.service.log_tail {
            match tail {
                Ok(lines) if lines.is_empty() => {
                    output.push_str("- Log tail: the log is empty\n\n")
                }
                Ok(lines) => {
                    output.push_str(&format!(
                        "- Log tail (last {} line(s), long hex runs redacted):\n\n",
                        lines.len()
                    ));
                    // Indented text instead of a code fence: a log line can
                    // never close the block.
                    for line in lines {
                        output.push_str("    ");
                        output.push_str(line);
                        output.push('\n');
                    }
                    output.push('\n');
                }
                Err(error) => output.push_str(&format!("- Log tail: unavailable ({error})\n\n")),
            }
        } else {
            output.push('\n');
        }

        if let Some(classic) = &self.classic {
            render_test(
                &mut output,
                "Classic import test",
                "classic_import",
                classic,
                None,
            );
        }
        if let Some(le) = &self.le {
            let warning = match (&le.backup_dir, le.database_touched) {
                (Some(directory), true) => format!(
                    "this test is experimental and modified the system pairing database ({PAIRED_DB}). A backup was written to {}. The test row and keychain item are removed afterwards; any error restores the database from the backup.",
                    directory.display()
                ),
                (Some(directory), false) => format!(
                    "this test is experimental. It took a backup of the system pairing database ({PAIRED_DB}) at {}, but did not modify the database in this run.",
                    directory.display()
                ),
                (None, _) => format!(
                    "this test is experimental and, when it runs, modifies the system pairing database ({PAIRED_DB}) after taking a backup. This run did not modify the database."
                ),
            };
            render_test(
                &mut output,
                "LE import test",
                "le_import",
                le,
                Some(warning),
            );
        }

        output.push_str("## Recommendations\n\n");
        for recommendation in &self.recommendations {
            output.push_str(&format!("- {recommendation}\n"));
        }
        output.push('\n');

        output.push_str("## BlueVein version\n\n");
        output.push_str(&format!("- bluevein {}\n", self.version));
        output
    }
}

fn build_recommendations(data: &ReportData) -> Vec<String> {
    let mut recommendations = Vec::new();
    let tests_requested = data.classic.is_some() || data.le.is_some();
    if data.environment.uid != Some(0) && tests_requested {
        recommendations.push(
            "Run `sudo bluevein selftest --classic-import-test --le-import-test` to execute the reversible import tests as root."
                .to_string(),
        );
    }
    if let Some(classic) = &data.classic {
        if classic.result == TestResult::NotVerified
            && classic
                .steps
                .iter()
                .any(|step| step.contains("skipped: no adapter"))
        {
            recommendations.push(
                "Turn Bluetooth on in Control Center, make sure `system_profiler SPBluetoothDataType` reports a controller_address, then re-run the classic test."
                    .to_string(),
            );
        }
        if classic.result == TestResult::Fail {
            recommendations.push(
                "The classic import was not confirmed on this Mac. Attach this report to the BlueVein issue; the failure text above is the diagnostic data."
                    .to_string(),
            );
        }
    }
    if let Some(le) = &data.le {
        if le.result == TestResult::Fail {
            recommendations.push(
                "The experimental LE import was not confirmed (or cleanup failed). Attach this report to the BlueVein issue and keep the paired.db backup if one was written."
                    .to_string(),
            );
        }
        if le.result == TestResult::NotVerified
            && le
                .steps
                .iter()
                .any(|step| step.contains("bluetoothd did not restart"))
        {
            recommendations.push(
                "On macOS 26/27 with SIP enabled `pkill bluetoothd` may be refused. Disable SIP in Recovery (`csrutil disable`) and reboot if imported keys must be applied without another reboot."
                    .to_string(),
            );
        }
    }
    if matches!(data.storage.kind, Ok(StorageKind::Plist)) {
        recommendations.push(
            "macOS 10.13-11 stores keys in the legacy bluetoothd plist; writing them needs SIP disabled and a reboot. The selftest import tests are not available for this storage."
                .to_string(),
        );
    }
    let keychain_access_error = data.keychain.access.as_ref().err().map(String::as_str).unwrap_or("");
    if keychain_access_error.contains("-25308")
        || keychain_access_error.to_ascii_lowercase().contains("interaction")
    {
        recommendations.push(
            "The System keychain ACL requires interactive approval. Run BlueVein once from a logged-in session and choose \"Always Allow\" for /usr/bin/security."
                .to_string(),
        );
    }
    if recommendations.is_empty() {
        recommendations.push("No action required.".to_string());
    }
    recommendations
}

fn format_utc(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let remainder = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        remainder / 3600,
        (remainder % 3600) / 60,
        remainder % 60
    )
}

/// Howard Hinnant's days-to-civil conversion (proleptic Gregorian).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macos::keychain::KeychainBackend;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    type Handler = Box<dyn Fn(&str, &[&str]) -> Result<ToolOutput, String> + Send + Sync>;

    struct FakeSystem {
        handler: Handler,
        restart: RestartOutcome,
        restarts: Mutex<usize>,
        waits: Mutex<Vec<Duration>>,
        fill: u8,
    }

    impl FakeSystem {
        fn new(handler: Handler) -> Self {
            Self::restarting(handler, RestartOutcome::Restarted)
        }

        fn restarting(handler: Handler, restart: RestartOutcome) -> Self {
            Self {
                handler,
                restart,
                restarts: Mutex::new(0),
                waits: Mutex::new(Vec::new()),
                fill: 0xA5,
            }
        }

        fn restart_count(&self) -> usize {
            *self.restarts.lock().unwrap()
        }

        fn wait_count(&self) -> usize {
            self.waits.lock().unwrap().len()
        }
    }

    impl SelfTestSystem for FakeSystem {
        fn run(&self, program: &str, arguments: &[&str]) -> Result<ToolOutput, String> {
            (self.handler)(program, arguments)
        }

        fn restart_bluetoothd(&self) -> RestartOutcome {
            *self.restarts.lock().unwrap() += 1;
            self.restart
        }

        fn sleep(&self, duration: Duration) {
            self.waits.lock().unwrap().push(duration);
        }

        fn random_bytes(&self, buffer: &mut [u8]) -> Result<(), String> {
            for byte in buffer {
                *byte = self.fill;
            }
            Ok(())
        }
    }

    fn output(code: i32, stdout: &str) -> ToolOutput {
        ToolOutput {
            code: Some(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    }

    fn failure(code: i32, stderr: &str) -> ToolOutput {
        ToolOutput {
            code: Some(code),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[derive(Default)]
    struct BackendState {
        secrets: HashMap<(String, String), Vec<u8>>,
        adds: Vec<(String, String, Vec<u8>)>,
        deletes: Vec<(String, String)>,
    }

    #[derive(Clone, Default)]
    struct FakeBackend {
        state: Arc<Mutex<BackendState>>,
    }

    impl FakeBackend {
        fn key(service: &str, account: &str) -> (String, String) {
            (service.to_string(), account.to_string())
        }

        fn stored(&self, service: &str, account: &str) -> Option<Vec<u8>> {
            self.state
                .lock()
                .unwrap()
                .secrets
                .get(&Self::key(service, account))
                .cloned()
        }

        fn adds(&self) -> Vec<(String, String, Vec<u8>)> {
            self.state.lock().unwrap().adds.clone()
        }
    }

    impl KeychainBackend for FakeBackend {
        fn read_secret(
            &self,
            service: &str,
            account: &str,
        ) -> Result<Option<Vec<u8>>, Box<dyn Error>> {
            Ok(self.stored(service, account))
        }

        fn read_label(&self, _service: &str, _account: &str) -> Option<String> {
            None
        }

        fn list_accounts(&self, service: &str) -> Result<Vec<String>, Box<dyn Error>> {
            let mut accounts: Vec<String> = self
                .state
                .lock()
                .unwrap()
                .secrets
                .keys()
                .filter(|(stored_service, _)| stored_service == service)
                .map(|(_, account)| account.clone())
                .collect();
            accounts.sort();
            Ok(accounts)
        }

        fn delete_item(&self, service: &str, account: &str) -> Result<(), Box<dyn Error>> {
            let mut state = self.state.lock().unwrap();
            state
                .deletes
                .push((service.to_string(), account.to_string()));
            state.secrets.remove(&Self::key(service, account));
            Ok(())
        }

        fn add_item(
            &self,
            service: &str,
            account: &str,
            secret: &[u8],
            _label: Option<&str>,
        ) -> Result<(), Box<dyn Error>> {
            let mut state = self.state.lock().unwrap();
            state.secrets.insert(
                Self::key(service, account),
                secret.to_vec(),
            );
            state
                .adds
                .push((service.to_string(), account.to_string(), secret.to_vec()));
            Ok(())
        }
    }

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "bluevein-selftest-{}-{}-{}",
            std::process::id(),
            tag,
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    fn profiler_xml(extra: &[(&str, &str)]) -> String {
        let mut entries = String::new();
        for (name, address) in extra {
            entries.push_str(&format!(
                "<dict><key>{name}</key><dict><key>device_address</key><string>{address}</string></dict></dict>"
            ));
        }
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><dict><key>_items</key><array><dict>
<key>controller_properties</key><dict>
<key>controller_address</key><string>AC:BC:32:94:DF:34</string>
<key>controller_state</key><string>attrib_on</string>
</dict>
<key>device_not_connected</key><array>
<dict><key>Keyboard</key><dict><key>device_address</key><string>34:88:5D:C6:B2:9C</string></dict></dict>
{entries}
</array></dict></array></dict></array></plist>"#
        )
    }

    fn profiler_off_xml() -> String {
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><dict><key>_items</key><array><dict>
<key>controller_properties</key><dict>
<key>controller_address</key><string>NULL</string>
<key>controller_state</key><string>attrib_off</string>
</dict>
</dict></array></dict></array></plist>"#
            .to_string()
    }

    const DUMP_KEYCHAIN: &str = r#"keychain: "/Library/Keychains/System.keychain"
class: 0x00000010
    "svce"<blob>="MobileBluetooth"
    "acct"<blob>="AA:BB:CC:DD:EE:FF"
keychain: "/Library/Keychains/System.keychain"
class: 0x00000010
    "svce"<blob>="BluetoothLE"
    "acct"<blob>="Public 11:22:33:44:55:66"
"#;

    const CLASSIC_SECRET_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>LinkKey</key><string>SECRET-LINK-KEY-SENTINEL</string>
<key>LinkKeyType</key><string>Authenticated</string>
<key>LocalAddress</key><string>AC:BC:32:94:DF:34</string>
</dict></plist>
"#;

    const LE_SECRET_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Remote Encryption</key><dict>
<key>Long-term Key</key><data>U0VDUkVULUxFLUtFWQ==</data>
<key>Long-term Key Length</key><data>EA==</data>
<key>Long-term Key Type</key><data>AA==</data>
<key>Encrypted Diversifier</key><data>AAA=</data>
<key>Random Number</key><data>AAAAAAAAAAA=</data>
</dict>
<key>Local Encryption</key><dict>
<key>Long-term Key</key><data>U0VDUkVULUxFLUtFWQ==</data>
<key>Long-term Key Length</key><data>EA==</data>
<key>Long-term Key Type</key><data>AA==</data>
</dict>
<key>Remote IRK</key><data>U0VDUkVULUlSSw==</data>
</dict></plist>
"#;

    const PAIRED_COLUMNS: &str = "0|Uuid|TEXT|0||0
1|Name|TEXT|0||0
2|NameOrigin|INT|0||0
3|Address|TEXT|0||0
4|ResolvedAddress|TEXT|0||0
5|LastSeenTime|INT|0||0
6|LastConnectionTime|INT|0||0
7|GATTServiceChangeConfig|INT|0||0
8|Tags|TEXT|0||0
9|iCloudIdentifier|TEXT|0||0
";

    fn diskutil_xml(mount: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>AllDisksAndPartitions</key><array><dict>
<key>DeviceIdentifier</key><string>disk0</string>
<key>Internal</key><true/>
<key>Partitions</key><array><dict>
<key>Content</key><string>EFI</string>
<key>DeviceIdentifier</key><string>disk0s1</string>
<key>MountPoint</key><string>{mount}</string>
</dict></array></dict></array></dict></plist>"#
        )
    }

    fn handle_security(arguments: &[&str]) -> Result<ToolOutput, String> {
        match arguments.first().copied() {
            Some("dump-keychain") => Ok(output(0, DUMP_KEYCHAIN)),
            Some("find-generic-password") => {
                let service = arguments
                    .windows(2)
                    .find(|window| window[0] == "-s")
                    .map(|window| window[1])
                    .unwrap_or("");
                if service == CLASSIC_SERVICE {
                    Ok(output(0, CLASSIC_SECRET_XML))
                } else {
                    Ok(output(0, LE_SECRET_XML))
                }
            }
            other => Err(format!("unexpected security invocation: {other:?}")),
        }
    }

    fn full_test_system(
        profile_calls: Arc<Mutex<usize>>,
        sql: Arc<Mutex<Vec<String>>>,
        esp: String,
    ) -> FakeSystem {
        let handler: Handler = Box::new(move |program: &str, arguments: &[&str]| {
            match program {
                SW_VERS => match arguments {
                    ["-productVersion"] => Ok(output(0, "15.8.3\n")),
                    ["-buildVersion"] => Ok(output(0, "24H241\n")),
                    _ => Err(format!("unexpected sw_vers arguments: {arguments:?}")),
                },
                UNAME => Ok(output(0, "x86_64\n")),
                CSRUTIL => Ok(output(
                    0,
                    "System Integrity Protection status: enabled.\n",
                )),
                SECURITY => handle_security(arguments),
                SYSTEM_PROFILER => {
                    let mut count = profile_calls.lock().unwrap();
                    let index = *count;
                    *count += 1;
                    let xml = match index {
                        2 => profiler_xml(&[("BlueVein Test Classic", TEST_CLASSIC_ADDRESS)]),
                        5 => profiler_xml(&[("BlueVein Test LE", TEST_LE_ADDRESS)]),
                        _ => profiler_xml(&[]),
                    };
                    Ok(output(0, &xml))
                }
                PGREP => Ok(output(0, "")),
                LAUNCHCTL => Ok(output(0, "")),
                DISKUTIL => Ok(output(0, &diskutil_xml(&esp))),
                SQLITE3 => {
                    let statement = arguments.get(1).copied().unwrap_or("");
                    sql.lock().unwrap().push(statement.to_string());
                    if statement.contains("PRAGMA table_info") {
                        Ok(output(0, PAIRED_COLUMNS))
                    } else if statement.contains("SELECT COUNT(*)") {
                        Ok(output(0, "0\n"))
                    } else {
                        Ok(output(0, ""))
                    }
                }
                other => Err(format!("unexpected command {other}")),
            }
        });
        FakeSystem::new(handler)
    }

    #[test]
    fn selftest_options_are_parsed() {
        assert_eq!(parse_options(&args(&[])).unwrap(), Options::default());

        let all = parse_options(&args(&[
            "--classic-import-test",
            "--le-import-test",
            "--include-logs",
            "--report",
            "/tmp/report.md",
        ]))
        .unwrap();
        assert!(all.classic_import_test);
        assert!(all.le_import_test);
        assert!(all.include_logs);
        assert_eq!(all.report, Some(PathBuf::from("/tmp/report.md")));
        assert!(!all.help);

        let equals = parse_options(&args(&["--report=/tmp/other.md"])).unwrap();
        assert_eq!(equals.report, Some(PathBuf::from("/tmp/other.md")));

        assert!(parse_options(&args(&["--report"])).is_err());
        assert!(parse_options(&args(&["--report="])).is_err());
        assert!(parse_options(&args(&["--report", "--classic-import-test"])).is_err());
        assert!(parse_options(&args(&["--unknown"])).is_err());
        assert!(parse_options(&args(&["--help"])).unwrap().help);
    }

    #[test]
    fn sql_literals_are_escaped_and_the_insert_is_column_aware() {
        assert_eq!(sql_string_literal("O'Brien"), "'O''Brien'");
        assert_eq!(
            sql_string_literal("x'); DROP TABLE t; --"),
            "'x''); DROP TABLE t; --'"
        );

        let columns = parse_table_info(PAIRED_COLUMNS);
        assert_eq!(columns.len(), 10);
        assert_eq!(columns[0], "Uuid");
        assert_eq!(columns[9], "iCloudIdentifier");

        let insert = build_insert(
            &columns,
            "UUID",
            "Blue'Vein",
            "Public 02:00:00:00:00:02",
        )
        .unwrap();
        assert!(insert.starts_with(
            "INSERT INTO PairedDevices (Uuid, Name, Address, ResolvedAddress, NameOrigin, LastSeenTime, LastConnectionTime, GATTServiceChangeConfig, Tags, iCloudIdentifier) VALUES ("
        ));
        assert!(insert.contains("'Blue''Vein'"), "{insert}");
        assert!(insert.contains("NULL"), "{insert}");
        assert!(insert.contains("'Public 02:00:00:00:00:02'"), "{insert}");
        assert!(insert.ends_with(";"));

        let short = vec![
            "Uuid".to_string(),
            "Name".to_string(),
            "Address".to_string(),
        ];
        let insert = build_insert(&short, "U", "N", "A").unwrap();
        assert!(!insert.contains("ResolvedAddress"), "{insert}");
        assert!(build_insert(&["Uuid".to_string()], "U", "N", "A").is_err());
    }

    #[test]
    fn the_test_uuid_is_uppercase_v4() {
        let uuid = format_uuid_v4([0x11; 16]);
        assert_eq!(uuid.len(), 36);
        assert_eq!(uuid, uuid.to_ascii_uppercase());
        let parts: Vec<&str> = uuid.split('-').collect();
        assert_eq!(
            parts.iter().map(|part| part.len()).collect::<Vec<_>>(),
            vec![8, 4, 4, 4, 12]
        );
        assert!(parts[2].starts_with('4'), "{uuid}");
        assert!(
            matches!(&parts[3][..1], "8" | "9" | "A" | "B"),
            "{uuid}"
        );
    }

    #[test]
    fn utc_timestamps_are_formatted_without_dependencies() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14 22:13:20 UTC");
    }

    #[test]
    fn paired_db_backup_and_restore_round_trip() {
        let root = unique_temp_dir("backup");
        let database = root.join("paired.db");
        let wal = with_suffix(&database, "-wal");
        fs::write(&database, b"original database").unwrap();
        fs::write(&wal, b"original wal").unwrap();

        let backup_dir = root.join("backup");
        let backup = backup_database(&database, &backup_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&backup_dir).unwrap().permissions().mode() & 0o777,
                0o700,
                "the backup directory must not be readable by other local users"
            );
        }
        assert!(backup.wal.is_some());
        assert!(backup.shm.is_none());
        assert_eq!(fs::read(backup_dir.join("paired.db")).unwrap(), b"original database");
        assert_eq!(
            fs::read(with_suffix(&backup_dir.join("paired.db"), "-wal")).unwrap(),
            b"original wal"
        );

        fs::write(&database, b"modified database").unwrap();
        fs::write(&wal, b"modified wal").unwrap();
        let stale_shm = with_suffix(&database, "-shm");
        fs::write(&stale_shm, b"stale shm").unwrap();

        restore_database(&backup).unwrap();
        assert_eq!(fs::read(&database).unwrap(), b"original database");
        assert_eq!(fs::read(&wal).unwrap(), b"original wal");
        assert!(
            !stale_shm.exists(),
            "a SHM file created by the test must not survive a restore"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn planted_symlinks_are_not_followed_by_the_report_or_the_backup() {
        use std::os::unix::fs::symlink;

        let root = unique_temp_dir("symlink");
        let target = root.join("target.txt");
        fs::write(&target, b"do not touch").unwrap();
        let report = root.join("report.md");
        symlink(&target, &report).unwrap();
        let error = write_report_file(&report, b"report").unwrap_err();
        assert!(error.contains("Cannot write"), "{error}");
        assert_eq!(fs::read(&target).unwrap(), b"do not touch");

        let database = root.join("paired.db");
        fs::write(&database, b"database").unwrap();
        let real_backup = root.join("real-backup");
        fs::create_dir_all(&real_backup).unwrap();
        let backup_link = root.join("backup-link");
        symlink(&real_backup, &backup_link).unwrap();
        let error = backup_database(&database, &backup_link).unwrap_err();
        assert!(error.contains("symbolic link"), "{error}");
        assert!(
            fs::read_dir(&real_backup).unwrap().next().is_none(),
            "nothing may be written through the symlink"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_corrupt_backup_copy_is_detected_before_restoring() {        let root = unique_temp_dir("corrupt");
        let database = root.join("paired.db");
        fs::write(&database, b"original database").unwrap();
        let backup = backup_database(&database, &root.join("backup")).unwrap();
        fs::write(&backup.backup, b"corrupted copy").unwrap();

        let error = restore_database(&backup).unwrap_err();
        assert!(error.contains("SHA-256"), "{error}");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_log_tail_is_limited_and_key_material_is_redacted() {
        let root = unique_temp_dir("log");
        let path = root.join("bluevein.log");
        let mut text = String::new();
        for index in 0..300 {
            text.push_str(&format!("line {index}\n"));
        }
        text.push_str("key 00112233445566778899AABBCCDDEEFF\n");
        text.push_str("mac 02:00:00:00:00:01\n");
        fs::write(&path, text).unwrap();

        let lines = log_tail(&path, 200).unwrap();
        assert_eq!(lines.len(), 200);
        assert_eq!(lines.last().unwrap(), "mac 02:00:00:00:00:01");
        let tail = lines.join("\n");
        assert!(!tail.contains("00112233445566778899AABBCCDDEEFF"), "{tail}");
        assert!(tail.contains("[redacted key material]"), "{tail}");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn redaction_keeps_macs_and_short_hex_runs() {
        assert_eq!(
            redact_key_material("address 02:00:00:00:00:01"),
            "address 02:00:00:00:00:01"
        );
        assert_eq!(
            redact_key_material("key 00112233445566778899AABBCCDDEEFF"),
            "key [redacted key material]"
        );
        assert_eq!(
            redact_key_material("dashed 00-11-22-33-44-55-66-77-88-99-AA-BB-CC-DD-EE-FF"),
            "dashed [redacted key material]"
        );
    }

    #[test]
    fn import_tests_skip_without_root() {
        let handler: Handler = Box::new(|program: &str, _| {
            Err(format!("no command may run without root: {program}"))
        });
        let system = FakeSystem::new(handler);
        let mut store = KeychainStore::with_backend(Box::new(FakeBackend::default()));

        let classic = run_classic_import_test(&system, &mut store, Some(501), Duration::ZERO);
        assert_eq!(classic.result, TestResult::NotVerified);
        assert!(classic
            .steps
            .iter()
            .any(|step| step == "skipped: requires root"));

        let paths = Paths {
            paired_db: PathBuf::from("/definitely/not/here/paired.db"),
            ..Paths::default()
        };
        let le = run_le_import_test(
            &system,
            &mut store,
            Some(501),
            &paths,
            1,
            Duration::ZERO,
        );
        assert_eq!(le.result, TestResult::NotVerified);
        assert!(le.steps.iter().any(|step| step == "skipped: requires root"));
        assert_eq!(system.restart_count(), 0);
    }

    #[test]
    fn classic_test_skips_without_an_adapter_and_writes_nothing() {
        let handler: Handler = Box::new(|program: &str, _| match program {
            SYSTEM_PROFILER => Ok(output(0, &profiler_off_xml())),
            other => Err(format!("unexpected command {other}")),
        });
        let system = FakeSystem::new(handler);
        let backend = FakeBackend::default();
        let mut store = KeychainStore::with_backend(Box::new(backend.clone()));

        let section = run_classic_import_test(&system, &mut store, Some(0), Duration::ZERO);
        assert_eq!(section.result, TestResult::NotVerified);
        assert!(
            section
                .steps
                .iter()
                .any(|step| step.contains("skipped: no adapter")),
            "{:?}",
            section.steps
        );
        assert!(backend.adds().is_empty());
        assert_eq!(system.restart_count(), 0);
    }

    #[test]
    fn a_refused_bluetoothd_restart_is_not_verified_and_the_item_is_removed() {
        let handler: Handler = Box::new(|program: &str, _| match program {
            SYSTEM_PROFILER => Ok(output(0, &profiler_xml(&[]))),
            other => Err(format!("unexpected command {other}")),
        });
        let system = FakeSystem::restarting(handler, RestartOutcome::RebootRequired);
        let backend = FakeBackend::default();
        let mut store = KeychainStore::with_backend(Box::new(backend.clone()));

        let section = run_classic_import_test(&system, &mut store, Some(0), Duration::ZERO);
        assert_eq!(section.result, TestResult::NotVerified);
        assert!(
            section
                .errors
                .iter()
                .any(|error| error.contains("did not restart")),
            "{:?}",
            section.errors
        );
        assert!(
            backend.stored(CLASSIC_SERVICE, TEST_CLASSIC_ADDRESS).is_none(),
            "the test keychain item must be removed when the restart is refused"
        );
        assert!(system.restart_count() >= 2);
    }

    #[test]
    fn classic_import_fails_when_the_device_never_appears() {
        let handler: Handler = Box::new(|program: &str, _| match program {
            SYSTEM_PROFILER => Ok(output(0, &profiler_xml(&[]))),
            other => Err(format!("unexpected command {other}")),
        });
        let system = FakeSystem::new(handler);
        let backend = FakeBackend::default();
        let mut store = KeychainStore::with_backend(Box::new(backend.clone()));

        let section = run_classic_import_test(&system, &mut store, Some(0), Duration::ZERO);
        assert_eq!(section.result, TestResult::Fail);
        assert!(
            section
                .steps
                .iter()
                .any(|step| step.contains("did not appear")),
            "{:?}",
            section.steps
        );
        assert!(
            section
                .errors
                .iter()
                .any(|error| error.contains("was not listed")),
            "{:?}",
            section.errors
        );
        assert!(
            backend.stored(CLASSIC_SERVICE, TEST_CLASSIC_ADDRESS).is_none(),
            "cleanup must remove the test item"
        );
        assert!(system.restart_count() >= 2);
        assert!(system.wait_count() >= 1);
    }

    #[test]
    fn le_test_skips_when_the_database_is_missing() {
        let handler: Handler = Box::new(|program: &str, _| match program {
            SYSTEM_PROFILER => Ok(output(0, &profiler_xml(&[]))),
            other => Err(format!("unexpected command {other}")),
        });
        let system = FakeSystem::new(handler);
        let backend = FakeBackend::default();
        let mut store = KeychainStore::with_backend(Box::new(backend.clone()));
        let root = unique_temp_dir("missing-db");
        let paths = Paths {
            paired_db: root.join("missing.db"),
            ..Paths::default()
        };

        let section = run_le_import_test(&system, &mut store, Some(0), &paths, 1, Duration::ZERO);
        assert_eq!(section.result, TestResult::NotVerified);
        assert!(
            section.steps.iter().any(|step| step.contains("Bluetooth is usable")),
            "{:?}",
            section.steps
        );
        assert!(
            section.steps.iter().any(|step| step.contains("does not exist")),
            "{:?}",
            section.steps
        );
        assert!(backend.adds().is_empty());
        assert_eq!(system.restart_count(), 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn le_test_skips_without_an_adapter_and_never_touches_the_database_or_keychain() {
        let root = unique_temp_dir("le-no-adapter");
        let database = root.join("paired.db");
        let original = b"untouched database";
        fs::write(&database, original).unwrap();
        let paths = Paths {
            paired_db: database.clone(),
            backup_root: root.join("backups"),
            ..Paths::default()
        };
        let calls = Arc::new(Mutex::new(Vec::new()));
        let calls_for_handler = calls.clone();
        let handler: Handler = Box::new(move |program: &str, _| {
            calls_for_handler
                .lock()
                .unwrap()
                .push(program.to_string());
            match program {
                SYSTEM_PROFILER => Ok(output(0, &profiler_off_xml())),
                other => Err(format!("unexpected command {other}")),
            }
        });
        let system = FakeSystem::new(handler);
        let backend = FakeBackend::default();
        let mut store = KeychainStore::with_backend(Box::new(backend.clone()));

        let section = run_le_import_test(&system, &mut store, Some(0), &paths, 7, Duration::ZERO);
        assert_eq!(section.result, TestResult::NotVerified);
        assert!(
            section
                .steps
                .iter()
                .any(|step| step.contains("skipped: no adapter")),
            "{:?}",
            section.steps
        );
        assert!(section.backup_dir.is_none(), "{:?}", section.backup_dir);
        assert!(!section.database_touched);
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            [SYSTEM_PROFILER.to_string()],
            "only system_profiler may run before the adapter check fails"
        );
        assert!(backend.adds().is_empty(), "no keychain writes");
        assert_eq!(system.restart_count(), 0);
        assert_eq!(fs::read(&database).unwrap(), original);
        assert!(!root.join("backups").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_failed_le_insert_restores_the_database_from_the_backup() {
        let root = unique_temp_dir("failed-insert");
        let database = root.join("paired.db");
        fs::write(&database, b"original database").unwrap();
        let paths = Paths {
            paired_db: database.clone(),
            backup_root: root.join("backups"),
            ..Paths::default()
        };
        let handler: Handler = Box::new(|program: &str, arguments: &[&str]| match program {
            SYSTEM_PROFILER => Ok(output(0, &profiler_xml(&[]))),
            SQLITE3 => {
                let statement = arguments.get(1).copied().unwrap_or("");
                if statement.contains("PRAGMA table_info") {
                    Ok(output(0, PAIRED_COLUMNS))
                } else if statement.contains("INSERT INTO PairedDevices") {
                    Ok(failure(1, "disk I/O error"))
                } else {
                    Err(format!("unexpected sqlite3 statement: {statement}"))
                }
            }
            other => Err(format!("unexpected command {other}")),
        });
        let system = FakeSystem::new(handler);
        let backend = FakeBackend::default();
        let mut store = KeychainStore::with_backend(Box::new(backend.clone()));

        let section = run_le_import_test(&system, &mut store, Some(0), &paths, 42, Duration::ZERO);
        assert_eq!(section.result, TestResult::Fail);
        assert!(
            section
                .steps
                .iter()
                .any(|step| step.contains("Bluetooth is usable")),
            "the adapter pre-check must not stop the normal LE path: {:?}",
            section.steps
        );
        assert!(
            section
                .errors
                .iter()
                .any(|error| error.contains("INSERT failed")),
            "{:?}",
            section.errors
        );
        assert!(
            section
                .steps
                .iter()
                .any(|step| step.contains("restored") && step.contains("backup")),
            "{:?}",
            section.steps
        );
        assert_eq!(fs::read(&database).unwrap(), b"original database");
        assert_eq!(
            section.backup_dir,
            Some(root.join("backups").join("bluevein-selftest-42"))
        );
        assert!(backend.adds().is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn keychain_field_summaries_never_include_values() {
        let classic = secret_field_names(CLASSIC_SECRET_XML.as_bytes())
            .unwrap()
            .join(", ");
        assert!(classic.contains("LinkKey: present (string"), "{classic}");
        assert!(classic.contains("LocalAddress: present (string"), "{classic}");
        assert!(!classic.contains("SECRET-LINK-KEY-SENTINEL"), "{classic}");

        let le = secret_field_names(LE_SECRET_XML.as_bytes())
            .unwrap()
            .join(", ");
        assert!(le.contains("Remote Encryption["), "{le}");
        assert!(le.contains("Remote IRK: present ("), "{le}");
        assert!(!le.contains("SECRET-LE-KEY"), "{le}");
        assert!(!le.contains("U0VDUkVU"), "{le}");
    }

    #[test]
    fn a_non_root_report_marks_both_import_tests_as_skipped_requires_root() {
        let root = unique_temp_dir("nonroot-report");
        let esp = root.join("esp");
        fs::create_dir_all(&esp).unwrap();
        let paths = Paths {
            system_keychain: root.join("System.keychain"),
            paired_db: root.join("paired.db"),
            log_file: root.join("bluevein.log"),
            launchd_plist: root.join("com.bluevein.daemon.plist"),
            backup_root: root.join("backups"),
        };
        fs::write(&paths.system_keychain, b"keychain").unwrap();
        fs::write(&paths.paired_db, b"database").unwrap();

        let profile_calls = Arc::new(Mutex::new(0usize));
        let sql = Arc::new(Mutex::new(Vec::new()));
        let system = full_test_system(
            profile_calls.clone(),
            sql.clone(),
            esp.to_string_lossy().to_string(),
        );
        let backend = FakeBackend::default();
        let mut store = KeychainStore::with_backend(Box::new(backend.clone()));
        let options = Options {
            classic_import_test: true,
            le_import_test: true,
            ..Options::default()
        };

        let data = collect_selftest(
            &system,
            &mut store,
            &paths,
            Some(501),
            &options,
            5,
            None,
        );
        let report = data.render_markdown();
        assert_eq!(*profile_calls.lock().unwrap(), 1);
        assert_eq!(system.restart_count(), 0);
        assert!(backend.adds().is_empty());
        assert!(sql.lock().unwrap().is_empty());
        assert!(
            report.matches("skipped: requires root").count() >= 2,
            "{report}"
        );
        assert!(report.contains("classic_import: NOT_VERIFIED"), "{report}");
        assert!(report.contains("le_import: NOT_VERIFIED"), "{report}");
        assert!(report.contains("## Recommendations"), "{report}");
        assert!(
            data.recommendations
                .iter()
                .any(|recommendation| recommendation.contains("sudo bluevein selftest")),
            "{:?}",
            data.recommendations
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn full_report_covers_every_section_and_never_leaks_secrets() {
        let root = unique_temp_dir("full-report");
        let esp = root.join("esp");
        fs::create_dir_all(&esp).unwrap();
        fs::write(
            esp.join("bluevein.json"),
            br#"{"AC:BC:32:94:DF:34":{"devices":{"AA:BB:CC:DD:EE:FF":{"mac_address":"AA:BB:CC:DD:EE:FF","classic":{"link_key":"00112233445566778899AABBCCDDEEFF"}}}}}"#,
        )
        .unwrap();
        let paths = Paths {
            system_keychain: root.join("System.keychain"),
            paired_db: root.join("paired.db"),
            log_file: root.join("bluevein.log"),
            launchd_plist: root.join("com.bluevein.daemon.plist"),
            backup_root: root.join("backups"),
        };
        fs::write(&paths.paired_db, b"fake paired db").unwrap();
        fs::write(&paths.system_keychain, b"fake keychain").unwrap();
        fs::write(&paths.launchd_plist, b"fake plist").unwrap();
        fs::write(
            &paths.log_file,
            b"line 1\nkey 00112233445566778899AABBCCDDEEFF\n",
        )
        .unwrap();

        let profile_calls = Arc::new(Mutex::new(0usize));
        let sql = Arc::new(Mutex::new(Vec::new()));
        let system = full_test_system(
            profile_calls.clone(),
            sql.clone(),
            esp.to_string_lossy().to_string(),
        );
        let backend = FakeBackend::default();
        let mut store = KeychainStore::with_backend(Box::new(backend.clone()));
        let options = Options {
            classic_import_test: true,
            le_import_test: true,
            include_logs: true,
            ..Options::default()
        };

        let data = collect_selftest(
            &system,
            &mut store,
            &paths,
            Some(0),
            &options,
            1_700_000_000,
            Some(esp.to_str().unwrap()),
        );
        assert_eq!(*profile_calls.lock().unwrap(), 7);
        let report = data.render_markdown();

        let headings = [
            "## Environment",
            "## SIP",
            "## Storage",
            "## Keychain",
            "## Bluetooth",
            "## ESP",
            "## Service",
            "## Classic import test",
            "## LE import test",
            "## Recommendations",
            "## BlueVein version",
        ];
        let mut cursor = 0;
        for heading in headings {
            let found = report[cursor..]
                .find(heading)
                .unwrap_or_else(|| panic!("missing section {heading}:\n{report}"));
            cursor += found;
        }

        assert!(report.contains("classic_import: PASS"), "{report}");
        assert!(report.contains("le_import: PASS"), "{report}");
        assert!(report.contains("LinkKey"), "{report}");
        assert!(report.contains("LinkKey: present (string"), "{report}");
        assert!(report.contains("Remote Encryption["), "{report}");
        assert!(report.contains("Remote IRK: present ("), "{report}");
        assert!(report.contains("experimental"), "{report}");
        assert!(report.contains("backup"), "{report}");
        assert!(report.contains("bluevein.json"), "{report}");
        assert!(report.contains("1 adapter(s), 1 device(s)"), "{report}");
        assert!(
            data.summary_line().contains("classic_import: PASS"),
            "{}",
            data.summary_line()
        );
        assert!(data.summary_line().contains("le_import: PASS"));

        let generated_key = hex::encode_upper([0xA5u8; 16]);
        for secret in [
            "SECRET-LINK-KEY-SENTINEL",
            "SECRET-LE-KEY",
            "SECRET-IRK",
            "U0VDUkVULUxFLUtFWQ==",
            "00112233445566778899AABBCCDDEEFF",
            generated_key.as_str(),
        ] {
            assert!(
                !report.contains(secret),
                "the report leaked secret material {secret}:\n{report}"
            );
        }

        let statements = sql.lock().unwrap();
        assert!(
            statements
                .iter()
                .any(|statement| statement.contains("INSERT INTO PairedDevices")),
            "{statements:?}"
        );
        assert!(
            statements
                .iter()
                .any(|statement| statement.contains("'BlueVein Test LE'")),
            "{statements:?}"
        );

        let adds = backend.adds();
        let classic = adds
            .iter()
            .find(|(service, _, _)| service == CLASSIC_SERVICE)
            .expect("the classic item was written");
        assert_eq!(classic.1, TEST_CLASSIC_ADDRESS);
        let classic_secret = super::super::keychain::parse_secret_bytes(&classic.2).unwrap();
        let classic_dict = classic_secret.as_dictionary().unwrap();
        assert!(classic_dict.contains_key("LinkKey"));
        assert_eq!(
            classic_dict.get("LinkKeyType").and_then(Value::as_string),
            Some("Authenticated")
        );
        assert_eq!(
            classic_dict.get("LocalAddress").and_then(Value::as_string),
            Some("AC:BC:32:94:DF:34")
        );

        let le = adds
            .iter()
            .find(|(service, _, _)| service == LE_SERVICE)
            .expect("the LE item was written");
        assert_eq!(le.1, format!("Public {TEST_LE_ADDRESS}"));
        let le_secret = super::super::keychain::parse_secret_bytes(&le.2).unwrap();
        let le_dict = le_secret.as_dictionary().unwrap();
        for key in ["Remote Encryption", "Local Encryption", "Remote IRK"] {
            assert!(le_dict.contains_key(key), "missing {key}");
        }
        let remote = le_dict
            .get("Remote Encryption")
            .and_then(Value::as_dictionary)
            .unwrap();
        for key in [
            "Long-term Key",
            "Long-term Key Length",
            "Long-term Key Type",
            "Encrypted Diversifier",
            "Random Number",
        ] {
            assert!(remote.contains_key(key), "missing Remote Encryption/{key}");
        }
        assert_eq!(
            remote
                .get("Long-term Key Type")
                .and_then(Value::as_data)
                .map(|data| data.to_vec()),
            Some(vec![0])
        );

        fs::remove_dir_all(root).unwrap();
    }
}
