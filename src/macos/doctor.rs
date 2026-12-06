//! `bluevein doctor` — read-only macOS diagnostics.
//!
//! Every check is independent: a failing helper or an unreadable file turns
//! into a `!`/`✖` line with a hint instead of aborting the report. Doctor never
//! writes to the system, never mounts a volume and never prints key secrets
//! (the keychain is queried without `-w`). It runs as an ordinary user; checks
//! that need root are marked as limited with a hint to re-run with `sudo`.
//!
//! Exit status: 0 when no critical (`✖`) problem was found, 1 otherwise.

use super::service::{LAUNCHD_PLIST, LOG_FILE, SERVICE_LABEL};
use super::store::{storage_kind_for_version, StorageKind};
use super::system;
use plist::Value;
use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::time::Duration;

const SW_VERS: &str = "/usr/bin/sw_vers";
const UNAME: &str = "/usr/bin/uname";
const CSRUTIL: &str = "/usr/bin/csrutil";
const SYSTEM_PROFILER: &str = "/usr/sbin/system_profiler";
const DISKUTIL: &str = "/usr/sbin/diskutil";
const SECURITY: &str = "/usr/bin/security";
const PGREP: &str = "/usr/bin/pgrep";
const LAUNCHCTL: &str = "/bin/launchctl";

const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";
const LEGACY_PLIST: &str = "/private/var/root/Library/Preferences/com.apple.bluetoothd.plist";
const CLASSIC_SERVICE: &str = "MobileBluetooth";

/// Hard deadline for every helper. A hung `system_profiler` or `diskutil`
/// must not stall the report.
const DOCTOR_TIMEOUT: Duration = Duration::from_secs(10);

/// Run the doctor and print the report. Critical findings become an error so
/// the process exits 1; warnings alone exit 0.
pub fn run_doctor() -> Result<(), Box<dyn Error>> {
    let report = collect_report();
    for line in report.render().lines() {
        println!("{line}");
    }
    if report.has_critical_problem() {
        return Err("doctor found critical problems (see the checks marked ✖ above)".into());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Ok,
    Warn,
    Fail,
}

impl Level {
    fn symbol(self) -> &'static str {
        match self {
            Level::Ok => "✔",
            Level::Warn => "!",
            Level::Fail => "✖",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Check {
    title: String,
    level: Level,
    details: Vec<String>,
    hint: Option<String>,
}

impl Check {
    fn new(title: impl Into<String>, level: Level, details: Vec<String>) -> Self {
        Self {
            title: title.into(),
            level,
            details,
            hint: None,
        }
    }

    fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    fn ok(title: impl Into<String>, details: Vec<String>) -> Self {
        Self::new(title, Level::Ok, details)
    }

    fn warn(title: impl Into<String>, details: Vec<String>, hint: impl Into<String>) -> Self {
        Self::new(title, Level::Warn, details).with_hint(hint)
    }

    fn fail(title: impl Into<String>, details: Vec<String>, hint: impl Into<String>) -> Self {
        Self::new(title, Level::Fail, details).with_hint(hint)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Report {
    checks: Vec<Check>,
}

impl Report {
    fn new(checks: Vec<Check>) -> Self {
        Self { checks }
    }

    fn has_critical_problem(&self) -> bool {
        self.checks.iter().any(|check| check.level == Level::Fail)
    }

    fn render(&self) -> String {
        let mut output = String::new();
        output.push_str("BlueVein doctor — macOS diagnostics\n");
        output.push_str("===================================\n");
        for check in &self.checks {
            output.push_str(&format!("{} {}\n", check.level.symbol(), check.title));
            for detail in &check.details {
                output.push_str(&format!("    {detail}\n"));
            }
            if let Some(hint) = &check.hint {
                output.push_str(&format!("    → {hint}\n"));
            }
        }

        output.push_str("\nNext steps:\n");
        let mut seen = HashSet::new();
        let mut steps = Vec::new();
        for check in &self.checks {
            if check.level == Level::Ok {
                continue;
            }
            if let Some(hint) = &check.hint {
                if seen.insert(hint.clone()) {
                    steps.push(hint.clone());
                }
            }
        }
        if steps.is_empty() {
            output.push_str("  Nothing to do — all critical checks passed.\n");
        } else {
            for (index, step) in steps.iter().enumerate() {
                output.push_str(&format!("  {}. {step}\n", index + 1));
            }
        }
        output
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CommandOutput {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl CommandOutput {
    fn success(&self) -> bool {
        self.code == Some(0)
    }

    fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).to_string()
    }

    fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).trim().to_string()
    }
}

fn run(program: &str, arguments: &[&str]) -> Result<CommandOutput, String> {
    system::run_with_timeout(program, arguments, DOCTOR_TIMEOUT).map(|output| CommandOutput {
        code: output.status.code(),
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sip {
    Enabled,
    Disabled,
    Custom,
    Unknown,
}

/// SIP is classified from the text of `csrutil status`; the exit code is not
/// trusted (`csrutil` returns 0 for both enabled and disabled).
fn parse_sip_status(text: &str) -> Sip {
    let Some(line) = text
        .lines()
        .find(|line| line.trim_start().starts_with("System Integrity Protection status:"))
    else {
        return Sip::Unknown;
    };
    let value = line
        .split_once(':')
        .map(|(_, value)| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if value.starts_with("disabled") {
        Sip::Disabled
    } else if value.starts_with("enabled") {
        if value.contains("custom configuration")
            || text.lines().any(|line| line.trim_end().ends_with(": disabled"))
        {
            Sip::Custom
        } else {
            Sip::Enabled
        }
    } else if value.starts_with("unknown") {
        Sip::Custom
    } else {
        Sip::Unknown
    }
}

fn version_check(version: &Result<(u32, u32), String>, arch: &str) -> Check {
    let (major, minor) = match version {
        Ok(version) => *version,
        Err(error) => {
            return Check::fail(
                "Cannot determine the macOS version",
                vec![error.clone()],
                "Run `sw_vers -productVersion` manually and check that /usr/bin/sw_vers exists.",
            )
        }
    };
    match storage_kind_for_version((major, minor)) {
        Ok(StorageKind::Keychain) => Check::ok(
            format!("macOS {major}.{minor} ({arch}): System keychain storage"),
            vec![
                "Pairing keys are read from and written to /Library/Keychains/System.keychain."
                    .to_string(),
                "Intel and Apple Silicon use the same code path on macOS 12+.".to_string(),
            ],
        ),
        Ok(StorageKind::Plist) => Check::ok(
            format!("macOS {major}.{minor} ({arch}): legacy bluetoothd plist storage"),
            vec![
                format!("Pairing keys live in {LEGACY_PLIST}."),
                "Writing them requires SIP to be disabled and a reboot before Bluetooth is enabled again."
                    .to_string(),
            ],
        ),
        Err(error) => Check::fail(
            format!("Unsupported macOS version {major}.{minor}"),
            vec![error],
            "BlueVein supports macOS 10.13 and newer.",
        ),
    }
}

fn sip_check(version: &Result<(u32, u32), String>, sip: Sip) -> Check {
    let modern = version
        .as_ref()
        .map(|&(major, _)| major >= 12)
        .unwrap_or(true);
    match sip {
        Sip::Disabled => Check::ok(
            "System Integrity Protection is disabled",
            vec!["Writing keys and restarting bluetoothd are allowed.".to_string()],
        ),
        Sip::Unknown => Check::warn(
            "Cannot determine System Integrity Protection status",
            vec!["`csrutil status` returned no recognizable status line.".to_string()],
            "Run `csrutil status` manually. If it fails, BlueVein assumes SIP is enabled.",
        ),
        Sip::Enabled | Sip::Custom => {
            let partial = sip == Sip::Custom;
            let title = if partial {
                "System Integrity Protection is partially disabled (custom configuration)"
            } else {
                "System Integrity Protection is enabled"
            };
            if modern {
                Check::warn(
                    title,
                    vec![
                        "Reading, writing and exporting keys through the System keychain works with SIP on."
                            .to_string(),
                        "On macOS 14.4–15.x `launchctl kickstart -k` is refused; BlueVein restarts bluetoothd with `pkill`, which works with SIP on. On macOS 26/27 with SIP on `pkill` is refused too, so imported keys are applied after a reboot."
                            .to_string(),
                    ],
                    "On macOS 26/27, disable SIP in Recovery (`csrutil disable`) and reboot to let BlueVein restart bluetoothd and apply imported keys without another reboot.",
                )
            } else {
                Check::warn(
                    title,
                    vec![
                        "Writing pairing keys to the legacy bluetoothd plist requires SIP to be disabled."
                            .to_string(),
                        "With SIP on, BlueVein works in read-only/export-only mode on macOS 10.13–11."
                            .to_string(),
                    ],
                    "Disable SIP in Recovery (`csrutil disable`) and reboot before expecting key writes.",
                )
            }
        }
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

fn root_check(uid: Option<u32>) -> Check {
    match uid {
        Some(0) => Check::ok(
            "Running as root",
            vec![
                "System keychain ACL probing, ESP inspection and service checks are fully available."
                    .to_string(),
            ],
        ),
        Some(_) => Check::warn(
            "Running as an ordinary user",
            vec![
                "Keychain ACL results and launchd service details may be limited.".to_string(),
                "ESP volumes are listed but doctor never mounts them.".to_string(),
                "Installing or starting the service is not checked.".to_string(),
            ],
            "Re-run `sudo bluevein doctor` to check the System keychain ACL, the ESP contents and the service installation.",
        ),
        None => Check::warn(
            "Cannot determine the effective user id",
            vec!["This platform lacks geteuid; root-only findings are unknown.".to_string()],
            "Re-run the command from a terminal on macOS.",
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StorageFile {
    mode: u32,
    writable: bool,
}

fn file_state(path: &Path) -> Option<StorageFile> {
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
    Some(StorageFile {
        mode,
        writable: !metadata.permissions().readonly(),
    })
}

fn file_line(label: &str, path: &str, file: StorageFile) -> String {
    format!(
        "{label}: {path} (mode {:04o}{})",
        file.mode,
        if file.writable { "" } else { ", read-only" }
    )
}

/// `BLUEVEIN_EFI_DEVICE` or the auto-detected ESP list, without mounting.
fn esp_check(
    arch: &str,
    env_device: Option<&str>,
    partitions: Result<Vec<system::EfiPartition>, String>,
) -> Check {
    if let Some(value) = env_device.map(str::trim).filter(|value| !value.is_empty()) {
        let path = Path::new(value);
        if path.is_dir() {
            let config = path.join("bluevein.json");
            let details = vec![format!("Shared volume: {value}")];
            if config.is_file() {
                return Check::ok("EFI shared volume: bluevein.json found", details);
            }
            return Check::warn(
                "EFI shared volume: bluevein.json is not present",
                details,
                "Start BlueVein once (`sudo bluevein sync-once`) to create or read bluevein.json.",
            );
        }
        if path.is_file() {
            return Check::ok(
                "EFI image: BLUEVEIN_EFI_DEVICE points to a file",
                vec![format!("FAT32 image: {value}")],
            );
        }
        return Check::fail(
            "BLUEVEIN_EFI_DEVICE points to a missing path",
            vec![format!("{value} does not exist")],
            "Mount the FAT32/exFAT volume and pass its mount point (`/Volumes/<name>`), or pass an existing .img file.",
        );
    }

    match partitions {
        Err(error) => esp_missing(arch, vec![error]),
        Ok(partitions) if partitions.is_empty() => {
            esp_missing(arch, vec!["diskutil reports no partition with Content == EFI".to_string()])
        }
        Ok(partitions) => {
            let mut details = Vec::new();
            let mut has_config = false;
            let mut any_mounted = false;
            for partition in &partitions {
                match &partition.mount_point {
                    Some(mount_point) => {
                        any_mounted = true;
                        let has_file = mount_point.join("bluevein.json").is_file();
                        has_config |= has_file;
                        details.push(format!(
                            "{} on {}: mounted at {}{}",
                            partition.identifier,
                            partition.disk,
                            mount_point.display(),
                            if has_file { ", bluevein.json found" } else { ", bluevein.json absent" }
                        ));
                    }
                    None => details.push(format!(
                        "{} on {}: not mounted (doctor does not mount volumes)",
                        partition.identifier, partition.disk
                    )),
                }
            }
            if has_config {
                Check::ok("EFI System Partition with bluevein.json found", details)
            } else {
                Check::warn(
                    "EFI System Partition(s) found, shared state not verified",
                    details,
                    if any_mounted {
                        "Start BlueVein once (`sudo bluevein sync-once`) so it creates or reads bluevein.json on the ESP."
                    } else {
                        "Run `sudo bluevein sync-once`; BlueVein mounts the ESP itself. Use BLUEVEIN_EFI_DEVICE=/Volumes/<name> if the wrong partition is chosen."
                    },
                )
            }
        }
    }
}

fn esp_missing(arch: &str, details: Vec<String>) -> Check {
    if arch == "arm64" || arch == "aarch64" {
        Check::warn(
            "No EFI System Partition (expected on Apple Silicon)",
            details,
            "Install Asahi Linux (its installer creates a FAT32 ESP), connect a FAT32/exFAT volume and set BLUEVEIN_EFI_DEVICE=/Volumes/<volume>, or point BLUEVEIN_EFI_DEVICE at a FAT32 image (.img).",
        )
    } else {
        Check::fail(
            "No EFI System Partition found",
            details,
            "Mount the ESP and pass BLUEVEIN_EFI_DEVICE=/Volumes/<name>, /dev/diskXsY or an image; on Intel Macs the ESP is normally created by macOS.",
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeychainProbe {
    Found,
    NoItems,
    AclDenied,
    Other,
}

fn classify_keychain_probe(code: Option<i32>, stderr: &str) -> KeychainProbe {
    let text = stderr.to_ascii_lowercase();
    if text.contains("could not be found") || text.contains("item not found") {
        KeychainProbe::NoItems
    } else if code == Some(0) {
        KeychainProbe::Found
    } else if code == Some(44) {
        KeychainProbe::NoItems
    } else if text.contains("-25308")
        || text.contains("errsecinteractionnotallowed")
        || text.contains("interaction is not allowed")
    {
        KeychainProbe::AclDenied
    } else {
        KeychainProbe::Other
    }
}

fn keychain_check(
    version: &Result<(u32, u32), String>,
    system_keychain: Option<StorageFile>,
    legacy_plist: Option<StorageFile>,
    probe: Result<KeychainProbe, String>,
) -> Check {
    let modern = version
        .as_ref()
        .map(|&(major, _)| major >= 12)
        .unwrap_or(true);
    if !modern {
        return match legacy_plist {
            Some(file) => Check::ok(
                "Legacy bluetoothd preferences are present",
                vec![
                    file_line("Pairing store", LEGACY_PLIST, file),
                    "Keys are written only when SIP is disabled; the daemon must be stopped and the Mac rebooted."
                        .to_string(),
                ],
            ),
            None => Check::warn(
                "Legacy bluetoothd preferences not found",
                vec![format!("{LEGACY_PLIST} does not exist or is not readable.")],
                "Start Bluetooth and pair a device in macOS; bluetoothd creates the file. Root is required to read it.",
            ),
        };
    }

    let Some(file) = system_keychain else {
        return Check::fail(
            "System keychain is missing",
            vec![format!("{SYSTEM_KEYCHAIN} does not exist or is not a file.")],
            "macOS creates this keychain automatically. Check `security list-keychains` and `/Library/Keychains`.",
        );
    };
    let details = vec![
        file_line("System keychain", SYSTEM_KEYCHAIN, file),
        "The keychain is queried without `-w`; doctor never prints key secrets.".to_string(),
    ];
    match probe {
        Ok(KeychainProbe::Found) => {
            Check::ok("System keychain is readable and contains MobileBluetooth items", details)
        }
        Ok(KeychainProbe::NoItems) => Check::warn(
            "System keychain has no classic (MobileBluetooth) items",
            details,
            "Pair the device in macOS, or import a Classic bond from bluevein.json (BlueVein creates the MobileBluetooth item). LE bonds must already be paired on this Mac: LE import requires paired.db integration.",
        ),
        Ok(KeychainProbe::AclDenied) => Check::warn(
            "System keychain ACL requires interactive approval",
            {
                let mut details = details;
                details.push(
                    "`security find-generic-password` was denied (-25308) without reading any secret."
                        .to_string(),
                );
                details
            },
            "Run BlueVein once from a logged-in session and choose \"Always Allow\" for /usr/bin/security, or export the item from Keychain Access (Show password).",
        ),
        Ok(KeychainProbe::Other) => Check::warn(
            "Could not query the System keychain",
            details,
            "Check the `security` error above; re-run with `sudo bluevein doctor`.",
        ),
        Err(error) => Check::warn(
            "Could not query the System keychain",
            vec![details.join("; "), error],
            "Re-run with `sudo bluevein doctor` and check that /usr/bin/security works.",
        ),
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct BluetoothSummary {
    controllers: usize,
    addresses: Vec<String>,
    state: Option<String>,
    connected: usize,
    not_connected: usize,
}

/// Count entries of `device_connected`/`device_not_connected`/`devices_list`.
/// Each entry is either `{ "device_address": ... }` or `{ "Name": { "device_*": ... } }`.
fn count_devices(value: &Value) -> usize {
    let Some(entries) = value.as_array() else {
        return 0;
    };
    entries
        .iter()
        .filter(|entry| {
            let Some(dictionary) = entry.as_dictionary() else {
                return false;
            };
            dictionary.contains_key("device_address")
                || dictionary.contains_key("device_name")
                || dictionary.values().any(|nested| {
                    nested.as_dictionary().is_some_and(|nested| {
                        nested
                            .get("device_address")
                            .is_some()
                            || nested.keys().any(|key| key.starts_with("device_"))
                    })
                })
        })
        .count()
}

fn collect_bluetooth_summary(value: &Value, summary: &mut BluetoothSummary) {
    if let Some(dictionary) = value.as_dictionary() {
        if dictionary.contains_key("controller_properties") {
            summary.controllers += 1;
            if let Some(properties) = dictionary
                .get("controller_properties")
                .and_then(Value::as_dictionary)
            {
                if let Some(address) = properties
                    .get("controller_address")
                    .and_then(Value::as_string)
                {
                    let address = address.trim().to_string();
                    if !address.is_empty() && !summary.addresses.contains(&address) {
                        summary.addresses.push(address);
                    }
                }
                if let Some(state) = properties.get("controller_state").and_then(Value::as_string) {
                    summary.state = Some(state.to_string());
                }
            }
            if let Some(connected) = dictionary.get("device_connected") {
                summary.connected += count_devices(connected);
            }
            if let Some(not_connected) = dictionary.get("device_not_connected") {
                summary.not_connected += count_devices(not_connected);
            }
            if let Some(legacy) = dictionary.get("devices_list") {
                summary.not_connected += count_devices(legacy);
            }
            return;
        }
        for nested in dictionary.values() {
            collect_bluetooth_summary(nested, summary);
        }
    } else if let Some(array) = value.as_array() {
        for nested in array {
            collect_bluetooth_summary(nested, summary);
        }
    }
}

fn parse_bluetooth_summary(data: &[u8]) -> Result<BluetoothSummary, String> {
    let value = Value::from_reader(Cursor::new(data))
        .map_err(|error| format!("Cannot parse system_profiler plist: {error}"))?;
    let mut summary = BluetoothSummary::default();
    collect_bluetooth_summary(&value, &mut summary);
    if summary.controllers == 0 {
        return Err("system_profiler reported no Bluetooth controller".to_string());
    }
    Ok(summary)
}

fn bluetooth_check(summary: Result<BluetoothSummary, String>) -> Check {
    let summary = match summary {
        Ok(summary) => summary,
        Err(error) => {
            return Check::fail(
                "Cannot read the Bluetooth report",
                vec![error],
                "Run `system_profiler -xml -detailLevel full SPBluetoothDataType` manually and check that Bluetooth is available.",
            )
        }
    };
    let devices = format!(
        "Devices: {} connected, {} not connected",
        summary.connected, summary.not_connected
    );
    if summary.state.as_deref() == Some("attrib_off") {
        return Check::warn(
            "Bluetooth is turned off",
            vec![devices],
            "Turn Bluetooth on in Control Center, pair the device in macOS, then run `bluevein doctor` again.",
        );
    }
    if summary.addresses.is_empty() {
        return Check::warn(
            "Bluetooth controller has no reported address",
            vec![devices],
            "BlueVein can recover the adapter address from the classic keychain item; if sync still fails, re-run as root.",
        );
    }
    if summary.state.is_none() && summary.connected + summary.not_connected == 0 {
        return Check::warn(
            "Bluetooth state is unknown and no devices are listed",
            vec![devices],
            "Turn Bluetooth on and pair the device in macOS before using BlueVein.",
        );
    }
    Check::ok(
        "Bluetooth controller is visible",
        vec![
            format!("Address: {}", summary.addresses.join(", ")),
            format!(
                "Power state: {}",
                summary.state.as_deref().unwrap_or("not reported")
            ),
            devices,
        ],
    )
}

fn bluetoothd_check(running: Result<bool, String>, version: &Result<(u32, u32), String>) -> Check {
    let legacy = version
        .as_ref()
        .map(|&(major, _)| major < 12)
        .unwrap_or(false);
    let storage = if legacy {
        format!("Legacy key file: {LEGACY_PLIST}")
    } else {
        format!("Key storage: {SYSTEM_KEYCHAIN}")
    };
    match running {
        Ok(true) => Check::ok(
            "bluetoothd is running",
            vec![storage, "macOS restarts bluetoothd automatically after a kill.".to_string()],
        ),
        Ok(false) => Check::warn(
            "bluetoothd is not running",
            vec![storage],
            "Turn Bluetooth on; macOS starts bluetoothd automatically. If it stays down, reboot the Mac.",
        ),
        Err(error) => Check::warn(
            "Cannot determine whether bluetoothd is running",
            vec![storage, error],
            "Check Activity Monitor or run `pgrep -x bluetoothd` manually.",
        ),
    }
}

fn service_check(plist_exists: bool, loaded: Result<bool, String>, log_exists: bool) -> Check {
    if !plist_exists {
        return Check::warn(
            "launchd service is not installed",
            vec![format!("{LAUNCHD_PLIST} does not exist")],
            "Install it with `sudo bluevein install` (it copies the binary and loads the LaunchDaemon).",
        );
    }
    let log = if log_exists {
        format!("Log: {LOG_FILE} exists")
    } else {
        format!("Log: {LOG_FILE} does not exist yet (created on first start)")
    };
    match loaded {
        Ok(true) => Check::ok(
            format!("launchd service {SERVICE_LABEL} is loaded"),
            vec![
                format!("Plist: {LAUNCHD_PLIST}"),
                log,
                "Manage it with `sudo bluevein start|stop|status`.".to_string(),
            ],
        ),
        Ok(false) => Check::warn(
            format!("launchd service {SERVICE_LABEL} is installed but not loaded"),
            vec![format!("Plist: {LAUNCHD_PLIST}"), log],
            "Start it with `sudo bluevein start`; check `sudo bluevein status` if loading fails.",
        ),
        Err(error) => Check::warn(
            "Cannot read the launchd service state",
            vec![format!("Plist: {LAUNCHD_PLIST}"), log, error],
            "Run `sudo launchctl print system/com.bluevein.daemon` manually.",
        ),
    }
}

fn collect_report() -> Report {
    let version = match run(SW_VERS, &["-productVersion"]) {
        Ok(output) if output.success() => {
            system::parse_product_version(&output.stdout_text()).map_err(|error| error.to_string())
        }
        Ok(output) => Err(format!("sw_vers failed: {}", output.stderr_text())),
        Err(error) => Err(error),
    };
    let arch = run(UNAME, &["-m"])
        .ok()
        .filter(CommandOutput::success)
        .map(|output| output.stdout_text().trim().to_string())
        .filter(|arch| !arch.is_empty())
        .unwrap_or_else(|| std::env::consts::ARCH.to_string());
    let sip = run(CSRUTIL, &["status"])
        .map(|output| parse_sip_status(&output.stdout_text()))
        .unwrap_or(Sip::Unknown);

    let mut checks = vec![
        version_check(&version, &arch),
        sip_check(&version, sip),
        root_check(effective_uid()),
    ];

    let partitions = run(DISKUTIL, &["list", "-plist"]).and_then(|output| {
        if !output.success() {
            return Err(format!(
                "diskutil list -plist failed: {}",
                output.stderr_text()
            ));
        }
        let value = Value::from_reader(Cursor::new(output.stdout))
            .map_err(|error| format!("Cannot parse diskutil list -plist: {error}"))?;
        Ok(system::parse_efi_partitions(&value))
    });
    let env_device = std::env::var("BLUEVEIN_EFI_DEVICE").ok();
    checks.push(esp_check(&arch, env_device.as_deref(), partitions));

    let system_keychain = file_state(Path::new(SYSTEM_KEYCHAIN));
    let legacy_plist = file_state(Path::new(LEGACY_PLIST));
    let probe = if version
        .as_ref()
        .map(|&(major, _)| major >= 12)
        .unwrap_or(false)
    {
        run(
            SECURITY,
            &[
                "find-generic-password",
                "-s",
                CLASSIC_SERVICE,
                SYSTEM_KEYCHAIN,
            ],
        )
        .map(|output| classify_keychain_probe(output.code, &output.stderr_text()))
    } else {
        Ok(KeychainProbe::NoItems)
    };
    checks.push(keychain_check(
        &version,
        system_keychain,
        legacy_plist,
        probe,
    ));

    let summary = run(
        SYSTEM_PROFILER,
        &["-xml", "-detailLevel", "full", "SPBluetoothDataType"],
    )
    .and_then(|output| {
        if !output.success() {
            return Err(format!(
                "system_profiler failed: {}",
                output.stderr_text()
            ));
        }
        parse_bluetooth_summary(&output.stdout)
    });
    checks.push(bluetooth_check(summary));

    let running = run(PGREP, &["-x", "bluetoothd"]).map(|output| output.success());
    checks.push(bluetoothd_check(running, &version));

    let loaded = {
        let target = format!("system/{SERVICE_LABEL}");
        run(LAUNCHCTL, &["print", &target]).map(|output| output.success())
    };
    checks.push(service_check(
        Path::new(LAUNCHD_PLIST).is_file(),
        loaded,
        Path::new(LOG_FILE).is_file(),
    ));

    Report::new(checks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrutil_text_variants_are_classified() {
        assert_eq!(
            parse_sip_status("System Integrity Protection status: enabled.\n"),
            Sip::Enabled
        );
        assert_eq!(
            parse_sip_status("System Integrity Protection status: disabled.\n"),
            Sip::Disabled
        );
        assert_eq!(
            parse_sip_status(
                "System Integrity Protection status: unknown (Custom Configuration).\nConfiguration:\n\tKext Signing: disabled\n"
            ),
            Sip::Custom
        );
        assert_eq!(
            parse_sip_status("System Integrity Protection status: enabled (Custom Configuration).\n"),
            Sip::Custom
        );
        assert_eq!(parse_sip_status("csrutil: failed to read\n"), Sip::Unknown);
        assert_eq!(parse_sip_status(""), Sip::Unknown);
    }

    #[test]
    fn sip_advice_depends_on_the_macos_generation() {
        let modern = sip_check(&Ok((15, 7)), Sip::Enabled);
        assert_eq!(modern.level, Level::Warn);
        assert!(modern.details.iter().any(|detail| detail.contains("14.4")));
        assert!(modern.details.iter().any(|detail| detail.contains("26/27")));
        assert!(modern.hint.unwrap().contains("csrutil disable"));

        let legacy = sip_check(&Ok((11, 7)), Sip::Enabled);
        assert_eq!(legacy.level, Level::Warn);
        assert!(legacy
            .details
            .iter()
            .any(|detail| detail.contains("read-only/export-only")));

        assert_eq!(sip_check(&Ok((15, 7)), Sip::Disabled).level, Level::Ok);
        assert_eq!(sip_check(&Ok((15, 7)), Sip::Unknown).level, Level::Warn);
    }

    #[test]
    fn version_selects_the_documented_storage() {
        let modern = version_check(&Ok((12, 0)), "arm64");
        assert_eq!(modern.level, Level::Ok);
        assert!(modern.title.contains("System keychain"));

        let legacy = version_check(&Ok((11, 7)), "x86_64");
        assert!(legacy.title.contains("bluetoothd plist"));

        let unsupported = version_check(&Ok((10, 12)), "x86_64");
        assert_eq!(unsupported.level, Level::Fail);

        let unknown = version_check(&Err("sw_vers failed".into()), "x86_64");
        assert_eq!(unknown.level, Level::Fail);
    }

    #[test]
    fn diskutil_plist_efi_partitions_feed_the_esp_check() {
        let list = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>AllDisksAndPartitions</key>
  <array>
    <dict>
      <key>DeviceIdentifier</key><string>disk0</string>
      <key>Internal</key><true/>
      <key>Partitions</key>
      <array>
        <dict>
          <key>Content</key><string>EFI</string>
          <key>DeviceIdentifier</key><string>disk0s1</string>
          <key>MountPoint</key><string>/tmp/bluevein-doctor-test-efi</string>
        </dict>
      </array>
    </dict>
  </array>
</dict>
</plist>"#;
        let value = Value::from_reader(Cursor::new(list.as_bytes())).unwrap();
        let partitions = system::parse_efi_partitions(&value);
        assert_eq!(partitions.len(), 1);
        let check = esp_check("x86_64", None, Ok(partitions));
        // The fake mount point does not exist, so no bluevein.json is found.
        assert_eq!(check.level, Level::Warn);
        assert!(check.details[0].contains("disk0s1"));
    }

    #[test]
    fn missing_esp_is_a_warning_on_apple_silicon_and_a_failure_on_intel() {
        let arm = esp_check(
            "arm64",
            None,
            Ok(Vec::new()),
        );
        assert_eq!(arm.level, Level::Warn);
        assert!(arm.hint.unwrap().contains("Asahi"));

        let intel = esp_check("x86_64", None, Err("no ESP".into()));
        assert_eq!(intel.level, Level::Fail);
        assert!(intel.hint.unwrap().contains("BLUEVEIN_EFI_DEVICE"));
    }

    #[test]
    fn efi_device_directory_is_checked_for_bluevein_json() {
        let root = std::env::temp_dir().join(format!(
            "bluevein-doctor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let path = root.to_str().unwrap().to_string();

        let warn = esp_check("x86_64", Some(&path), Ok(Vec::new()));
        assert_eq!(warn.level, Level::Warn);
        assert!(warn.title.contains("bluevein.json is not present"));

        fs::write(root.join("bluevein.json"), b"{}").unwrap();
        let ok = esp_check("x86_64", Some(&path), Ok(Vec::new()));
        assert_eq!(ok.level, Level::Ok);

        let missing = esp_check("x86_64", Some("/definitely/missing/volume"), Ok(Vec::new()));
        assert_eq!(missing.level, Level::Fail);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn keychain_probe_failures_are_classified() {
        assert_eq!(classify_keychain_probe(Some(0), ""), KeychainProbe::Found);
        assert_eq!(classify_keychain_probe(Some(44), ""), KeychainProbe::NoItems);
        assert_eq!(
            classify_keychain_probe(
                Some(0),
                "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain."
            ),
            KeychainProbe::NoItems
        );
        assert_eq!(
            classify_keychain_probe(Some(1), "security: SecKeychainItemCopyContent: -25308"),
            KeychainProbe::AclDenied
        );
        assert_eq!(
            classify_keychain_probe(Some(1), "User interaction is not allowed."),
            KeychainProbe::AclDenied
        );
        assert_eq!(
            classify_keychain_probe(Some(1), "some other failure"),
            KeychainProbe::Other
        );
    }

    #[test]
    fn keychain_check_reports_missing_acl_and_empty_items() {
        let file = StorageFile {
            mode: 0o644,
            writable: false,
        };
        let missing = keychain_check(&Ok((15, 7)), None, None, Ok(KeychainProbe::NoItems));
        assert_eq!(missing.level, Level::Fail);

        let empty = keychain_check(
            &Ok((15, 7)),
            Some(file),
            None,
            Ok(KeychainProbe::NoItems),
        );
        assert_eq!(empty.level, Level::Warn);
        let hint = empty.hint.unwrap();
        assert!(hint.contains("Pair the device"), "{hint}");
        assert!(hint.contains("import a Classic bond"), "{hint}");
        assert!(!hint.contains("only replaces keys"), "{hint}");

        let acl = keychain_check(
            &Ok((15, 7)),
            Some(file),
            None,
            Ok(KeychainProbe::AclDenied),
        );
        assert_eq!(acl.level, Level::Warn);
        assert!(acl.hint.unwrap().contains("Always Allow"));

        let found = keychain_check(&Ok((15, 7)), Some(file), None, Ok(KeychainProbe::Found));
        assert_eq!(found.level, Level::Ok);
    }

    #[test]
    fn legacy_storage_is_reported_on_macos_10_13_to_11() {
        let file = StorageFile {
            mode: 0o600,
            writable: true,
        };
        let present = keychain_check(&Ok((11, 7)), None, Some(file), Ok(KeychainProbe::NoItems));
        assert_eq!(present.level, Level::Ok);
        assert!(present.details[0].contains("bluetoothd.plist"));

        let absent = keychain_check(&Ok((11, 7)), None, None, Ok(KeychainProbe::NoItems));
        assert_eq!(absent.level, Level::Warn);
    }

    #[test]
    fn system_profiler_summary_is_parsed() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<array>
 <dict>
  <key>_items</key>
  <array>
   <dict>
    <key>controller_properties</key>
    <dict>
      <key>controller_address</key><string>34:2E:B6:91:8B:26</string>
      <key>controller_state</key><string>attrib_on</string>
    </dict>
    <key>device_connected</key>
    <array>
      <dict><key>Keyboard</key><dict><key>device_address</key><string>34:88:5D:C6:B2:9C</string></dict></dict>
    </array>
    <key>device_not_connected</key>
    <array>
      <dict><key>Mouse</key><dict><key>device_address</key><string>EB:F4:EC:26:47:0E</string></dict></dict>
      <dict><key>Headset</key><dict><key>device_minorType</key><string>Headset</string></dict></dict>
    </array>
   </dict>
  </array>
 </dict>
</array>
</plist>"#;
        let summary = parse_bluetooth_summary(xml.as_bytes()).unwrap();
        assert_eq!(summary.controllers, 1);
        assert_eq!(summary.addresses, vec!["34:2E:B6:91:8B:26"]);
        assert_eq!(summary.state.as_deref(), Some("attrib_on"));
        assert_eq!(summary.connected, 1);
        assert_eq!(summary.not_connected, 2);

        assert!(parse_bluetooth_summary(b"<plist><array/></plist>").is_err());
    }

    #[test]
    fn bluetooth_off_and_missing_report_are_not_silent_successes() {
        let off = bluetooth_check(Ok(BluetoothSummary {
            controllers: 1,
            state: Some("attrib_off".into()),
            ..BluetoothSummary::default()
        }));
        assert_eq!(off.level, Level::Warn);
        assert!(off.hint.unwrap().contains("Turn Bluetooth on"));

        assert_eq!(
            bluetooth_check(Err("no controller".into())).level,
            Level::Fail
        );
    }

    #[test]
    fn root_check_lists_unavailable_checks() {
        assert_eq!(root_check(Some(0)).level, Level::Ok);
        let user = root_check(Some(501));
        assert_eq!(user.level, Level::Warn);
        assert!(user.details.iter().any(|detail| detail.contains("Keychain ACL")));
        assert!(user.hint.unwrap().contains("sudo"));
    }

    #[test]
    fn service_and_daemon_states_are_classified() {
        assert_eq!(service_check(false, Ok(false), false).level, Level::Warn);
        assert_eq!(service_check(true, Ok(true), true).level, Level::Ok);
        let stopped = service_check(true, Ok(false), false);
        assert_eq!(stopped.level, Level::Warn);
        assert!(stopped.hint.unwrap().contains("bluevein start"));

        let daemon = bluetoothd_check(Ok(false), &Ok((15, 7)));
        assert_eq!(daemon.level, Level::Warn);
        assert!(daemon.details[0].contains("System.keychain"));
        let legacy = bluetoothd_check(Ok(true), &Ok((11, 7)));
        assert!(legacy.details[0].contains("bluetoothd.plist"));
    }

    #[test]
    fn report_renders_symbols_hints_and_next_steps() {
        let report = Report::new(vec![
            Check::ok("Good check", vec!["all fine".into()]),
            Check::warn("Warning check", vec!["not fatal".into()], "Fix the warning"),
            Check::fail(
                "Critical check",
                vec!["broken".into()],
                "Fix the critical problem",
            ),
        ]);
        let text = report.render();
        assert!(text.contains("✔ Good check"));
        assert!(text.contains("! Warning check"));
        assert!(text.contains("✖ Critical check"));
        assert!(text.contains("→ Fix the warning"));
        assert!(text.contains("Next steps:"));
        assert!(text.contains("1. Fix the warning"));
        assert!(text.contains("2. Fix the critical problem"));
        assert!(report.has_critical_problem());
        assert!(!Report::new(vec![Check::ok("Only ok", vec![])]).has_critical_problem());
    }

    #[test]
    fn report_without_findings_says_nothing_to_do() {
        let report = Report::new(vec![Check::ok("Fine", Vec::new())]);
        let text = report.render();
        assert!(text.contains("Nothing to do"));
        assert!(!text.contains("Next steps:\n  1."));
    }
}
