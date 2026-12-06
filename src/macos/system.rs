//! macOS system integration: OS version, SIP, `system_profiler`, `diskutil`
//! and bluetoothd restart. No Objective-C/IOKit bindings are used.

use crate::log;
use once_cell::sync::Lazy;
use plist::Value;
use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

const SW_VERS: &str = "/usr/bin/sw_vers";
const CSRUTIL: &str = "/usr/bin/csrutil";
const SYSTEM_PROFILER: &str = "/usr/sbin/system_profiler";
const DISKUTIL: &str = "/usr/sbin/diskutil";
const PKILL: &str = "/usr/bin/pkill";
const PGREP: &str = "/usr/bin/pgrep";
const LAUNCHCTL: &str = "/bin/launchctl";
const BLUETOOTHD_JOB: &str = "system/com.apple.bluetoothd";

/// Upper bound for `diskutil` and `system_profiler`. A hung helper must not
/// stall the monitor forever; the caller gets a clear timeout error instead.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait for the kernel to publish a freshly mounted volume.
const MOUNT_WAIT: Duration = Duration::from_secs(5);

/// A FAT32 EFI System Partition found in `diskutil list -plist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EfiPartition {
    pub disk: String,
    pub identifier: String,
    pub internal: Option<bool>,
    pub mount_point: Option<PathBuf>,
}

/// Partitions mounted by this process plus the auto-detected selection.
///
/// Only entries in `mounted` may be unmounted on shutdown: a volume that was
/// already mounted before BlueVein started (for example by the user) is never
/// recorded here, so it is left alone. `selection` makes repeated EFI reads and
/// writes in one process reuse the same partition instead of re-probing every
/// candidate and mounting foreign ESPs again.
#[derive(Debug, Default)]
struct MountTracker {
    mounted: BTreeMap<String, PathBuf>,
    selection: Option<(String, PathBuf)>,
}

impl MountTracker {
    /// Record a partition that this process mounted. The mount point may be
    /// unknown yet (empty) when the mount command just succeeded; unmounting
    /// only needs the identifier.
    fn record(&mut self, identifier: &str, mount_point: &Path) {
        self.mounted
            .insert(identifier.to_string(), mount_point.to_path_buf());
    }

    fn select(&mut self, identifier: &str, mount_point: &Path) {
        self.selection = Some((identifier.to_string(), mount_point.to_path_buf()));
    }

    fn selected(&self) -> Option<(String, PathBuf)> {
        self.selection.clone()
    }

    /// Forget a partition after it was unmounted (or disappeared).
    fn forget(&mut self, identifier: &str) {
        self.mounted.remove(identifier);
        if self
            .selection
            .as_ref()
            .is_some_and(|(selected, _)| selected == identifier)
        {
            self.selection = None;
        }
    }

    /// Everything this process is still responsible for; drains the tracker.
    fn release(&mut self) -> Vec<(String, PathBuf)> {
        self.selection = None;
        std::mem::take(&mut self.mounted).into_iter().collect()
    }
}

/// Volumes mounted by this process, so they can be unmounted on shutdown
/// without touching volumes that were already mounted before BlueVein started.
static MOUNTED_BY_US: Lazy<Mutex<MountTracker>> = Lazy::new(|| Mutex::new(MountTracker::default()));

/// One paired/known device as reported by `system_profiler`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub name: Option<String>,
    pub address: Option<String>,
}

/// One Bluetooth controller and its devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterInfo {
    pub address: Option<String>,
    /// `controller_properties.controller_state` from the same report.
    pub state: Option<String>,
    pub devices: Vec<DeviceInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SipStatus {
    Enabled,
    Disabled,
    /// SIP is partially disabled (`unknown (Custom Configuration)`).
    Custom,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartOutcome {
    Restarted,
    RebootRequired,
}

/// `sw_vers -productVersion` -> (major, minor).
pub fn product_version() -> Result<(u32, u32), Box<dyn Error>> {
    let output = Command::new(SW_VERS)
        .arg("-productVersion")
        .output()
        .map_err(|error| format!("Cannot run {SW_VERS}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "sw_vers failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    parse_product_version(&String::from_utf8_lossy(&output.stdout))
}

pub fn parse_product_version(text: &str) -> Result<(u32, u32), Box<dyn Error>> {
    let line = text.lines().next().unwrap_or("").trim();
    let mut parts = line.split('.');
    let major = parts
        .next()
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| format!("Cannot parse macOS product version '{line}'"))?;
    let minor = parts
        .next()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(0);
    Ok((major, minor))
}

/// Read SIP status from the text of `csrutil status`. The exit code is not
/// trusted: a failed or unrecognized read is reported as `Unknown`.
pub fn sip_status() -> SipStatus {
    match Command::new(CSRUTIL).arg("status").output() {
        Ok(output) => parse_sip_status(&String::from_utf8_lossy(&output.stdout)),
        Err(error) => {
            log!("[BlueVein] Cannot read SIP status: {}", error);
            SipStatus::Unknown
        }
    }
}

pub fn parse_sip_status(text: &str) -> SipStatus {
    let Some(line) = text
        .lines()
        .find(|line| line.trim_start().starts_with("System Integrity Protection status:"))
    else {
        return SipStatus::Unknown;
    };
    let status = line
        .split_once(':')
        .map(|(_, value)| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if status.starts_with("disabled") {
        SipStatus::Disabled
    } else if status.starts_with("enabled") {
        if status.contains("custom configuration")
            || text.lines().any(|line| line.trim_end().ends_with(": disabled"))
        {
            SipStatus::Custom
        } else {
            SipStatus::Enabled
        }
    } else if status.starts_with("unknown") {
        SipStatus::Custom
    } else {
        SipStatus::Unknown
    }
}

/// Restart bluetoothd so it reloads keys. On macOS 14.4+ `kickstart -k` is
/// refused for critical daemons and on macOS 26+ with SIP enabled even
/// `pkill` is denied. A failure is not fatal: the imported keys are picked up
/// after the next reboot.
pub fn restart_bluetoothd() -> RestartOutcome {
    match run_with_timeout(PKILL, &["bluetoothd"], COMMAND_TIMEOUT) {
        Ok(output) if output.status.success() => {
            log!("[BlueVein] Restarted bluetoothd to load the imported keys");
            RestartOutcome::Restarted
        }
        Ok(output) => {
            log!(
                "[BlueVein] Could not restart bluetoothd (pkill exited with {}; SIP: {:?}). Imported keys will be applied after the next reboot. On macOS 26+ disabling SIP allows the daemon to be restarted.",
                output.status,
                sip_status()
            );
            RestartOutcome::RebootRequired
        }
        Err(error) => {
            log!(
                "[BlueVein] Could not run /usr/bin/pkill ({}). Imported keys will be applied after the next reboot.",
                error
            );
            RestartOutcome::RebootRequired
        }
    }
}

/// Whether a bluetoothd process is currently running. `pgrep` is used instead
/// of `launchctl print`: the job can stay loaded while the process is gone.
pub fn bluetoothd_running() -> Result<bool, Box<dyn Error>> {
    let status = Command::new(PGREP)
        .args(["-x", "bluetoothd"])
        .status()
        .map_err(|error| format!("Cannot run {PGREP}: {error}"))?;
    Ok(status.success())
}

/// Stop bluetoothd and wait until the process is gone. Used before writing the
/// macOS 10.13-11 legacy preferences: a running daemon (and cfprefsd) would
/// overwrite the file from its in-memory copy.
///
/// `launchctl kill SIGTERM` is preferred; `pkill` is the fallback. launchd's
/// KeepAlive may restart the job after a throttle interval, so callers must
/// write immediately and must not start it again before a reboot.
pub fn stop_bluetoothd() -> Result<(), Box<dyn Error>> {
    if !bluetoothd_running()? {
        return Ok(());
    }
    let mut last_error = String::new();
    match run_with_timeout(
        LAUNCHCTL,
        &["kill", "SIGTERM", BLUETOOTHD_JOB],
        COMMAND_TIMEOUT,
    ) {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            last_error = format!(
                "launchctl kill SIGTERM {BLUETOOTHD_JOB} failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Err(error) => last_error = error,
    }
    if bluetoothd_running()? {
        match run_with_timeout(PKILL, &["-x", "bluetoothd"], COMMAND_TIMEOUT) {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                last_error = format!(
                    "pkill bluetoothd failed ({}): {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
            Err(error) => last_error = error,
        }
    }
    for _ in 0..100 {
        if !bluetoothd_running()? {
            log!("[BlueVein] Stopped bluetoothd before writing the legacy pairing preferences");
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!(
        "bluetoothd is still running after SIGTERM ({}); refusing to write the legacy pairing preferences while it can overwrite them",
        if last_error.is_empty() {
            "no error reported".to_string()
        } else {
            last_error
        }
    )
    .into())
}

/// Run a helper with a hard deadline. `std::process` has no `wait_timeout`, so
/// stdout/stderr are drained by threads while the parent polls `try_wait`;
/// on timeout the child is killed and reaped before the error is returned.
pub fn run_with_timeout(program: &str, args: &[&str], timeout: Duration) -> Result<Output, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Cannot run {program}: {error}"))?;

    let stdout_reader = child.stdout.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut data = Vec::new();
            let _ = pipe.read_to_end(&mut data);
            data
        })
    });
    let stderr_reader = child.stderr.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut data = Vec::new();
            let _ = pipe.read_to_end(&mut data);
            data
        })
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Cannot wait for {program}: {error}"));
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "{program} timed out after {} seconds",
                timeout.as_secs()
            ));
        }
        thread::sleep(Duration::from_millis(20));
    };

    let stdout = stdout_reader
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default();
    let stderr = stderr_reader
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Read the Bluetooth report using `system_profiler -xml`.
pub fn bluetooth_report() -> Result<Vec<AdapterInfo>, Box<dyn Error>> {
    let output = run_with_timeout(
        SYSTEM_PROFILER,
        &["-xml", "-detailLevel", "full", "SPBluetoothDataType"],
        COMMAND_TIMEOUT,
    )
    .map_err(|error| format!("Cannot read the Bluetooth report: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "system_profiler failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    parse_bluetooth_report(&output.stdout).map_err(Into::into)
}

/// Parse the plist XML emitted by `system_profiler -xml SPBluetoothDataType`.
/// Both the modern `device_connected`/`device_not_connected` layout (12.3+)
/// and the older `devices_list` layout are accepted, as are flat device
/// dictionaries without an address.
pub fn parse_bluetooth_report(data: &[u8]) -> Result<Vec<AdapterInfo>, String> {
    let value = Value::from_reader(Cursor::new(data))
        .map_err(|error| format!("Cannot parse system_profiler plist: {error}"))?;
    let mut items = Vec::new();
    collect_report_items(&value, &mut items);
    if items.is_empty() {
        return Err("system_profiler reported no Bluetooth controller".into());
    }

    let mut adapters = Vec::new();
    for item in items {
        let mut devices = Vec::new();
        for key in ["device_connected", "device_not_connected", "devices_list"] {
            if let Some(list) = item.get(key) {
                collect_devices(list, &mut devices);
            }
        }
        let mut seen_addresses = std::collections::HashSet::new();
        let mut seen_names = std::collections::HashSet::new();
        devices.retain(|device| match &device.address {
            Some(address) => seen_addresses.insert(address.to_ascii_uppercase()),
            None => device
                .name
                .as_ref()
                .is_some_and(|name| seen_names.insert(name.clone())),
        });
        let properties = item.get("controller_properties").and_then(Value::as_dictionary);
        let address = properties
            .and_then(|properties| properties.get("controller_address"))
            .and_then(Value::as_string)
            .map(crate::bluetooth::normalize_mac)
            .filter(|address| valid_address(address));
        let state = properties
            .and_then(|properties| properties.get("controller_state"))
            .and_then(Value::as_string)
            .map(str::to_string);
        if address.is_some() || !devices.is_empty() {
            adapters.push(AdapterInfo {
                address,
                state,
                devices,
            });
        }
    }
    if adapters.is_empty() {
        return Err("system_profiler reported no Bluetooth adapter".into());
    }
    Ok(adapters)
}

fn valid_address(address: &str) -> bool {
    crate::bluetooth::is_valid_mac_hex(&address.replace(':', ""))
}

fn collect_report_items<'a>(value: &'a Value, items: &mut Vec<&'a plist::Dictionary>) {
    if let Some(dictionary) = value.as_dictionary() {
        if ["controller_properties", "device_connected", "device_not_connected", "devices_list"]
            .iter()
            .any(|key| dictionary.contains_key(key))
        {
            items.push(dictionary);
            return;
        }
        for nested in dictionary.values() {
            collect_report_items(nested, items);
        }
    } else if let Some(array) = value.as_array() {
        for nested in array {
            collect_report_items(nested, items);
        }
    }
}

fn collect_devices(value: &Value, devices: &mut Vec<DeviceInfo>) {
    if let Some(array) = value.as_array() {
        for entry in array {
            if let Some(dictionary) = entry.as_dictionary() {
                collect_device_dictionary(dictionary, devices);
            }
        }
    } else if let Some(dictionary) = value.as_dictionary() {
        collect_device_dictionary(dictionary, devices);
    }
}

fn collect_device_dictionary(dictionary: &plist::Dictionary, devices: &mut Vec<DeviceInfo>) {
    if dictionary.contains_key("device_address") || dictionary.contains_key("device_name") {
        let name = dictionary
            .get("device_name")
            .and_then(Value::as_string)
            .map(str::to_string);
        let address = dictionary
            .get("device_address")
            .and_then(Value::as_string)
            .map(crate::bluetooth::normalize_mac)
            .filter(|address| valid_address(address));
        devices.push(DeviceInfo { name, address });
        return;
    }
    for (name, properties) in dictionary {
        let Some(properties) = properties.as_dictionary() else {
            continue;
        };
        let address = properties
            .get("device_address")
            .and_then(Value::as_string)
            .map(crate::bluetooth::normalize_mac)
            .filter(|address| valid_address(address));
        let looks_like_device = address.is_some()
            || properties
                .keys()
                .any(|key| key.starts_with("device_"));
        if !looks_like_device {
            continue;
        }
        let useful_name = address
            .as_deref()
            .is_none_or(|address| crate::bluetooth::useful_device_name(name, address))
            .then(|| name.clone());
        devices.push(DeviceInfo {
            name: useful_name,
            address,
        });
    }
}

/// Resolve `BLUEVEIN_EFI_DEVICE` (or auto-detect an ESP) to a mounted
/// directory. `Ok(None)` means the value is a FAT32 image or raw device for
/// the `fat32-raw` backend.
pub fn resolve_efi_mount(device: Option<&str>) -> Result<Option<PathBuf>, String> {
    match device.map(str::trim).filter(|value| !value.is_empty()) {
        None => auto_detect_efi_mount(),
        Some(value) => {
            let path = Path::new(value);
            // Directory backend: a mounted volume or any ordinary directory.
            if path.is_dir() {
                return Ok(Some(path.to_path_buf()));
            }
            // An image (`.img` or any regular file) is opened by fat32-raw.
            if path.is_file() {
                return Ok(None);
            }
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(value)
                .to_ascii_lowercase();
            if is_disk_identifier(&name) {
                let identifier = name.replace("rdisk", "disk");
                return mount_disk(&identifier).map(Some);
            }
            if name.ends_with(".img") {
                return Err(format!("FAT32 image {value} does not exist"));
            }
            if path.is_absolute() {
                return Err(format!(
                    "EFI path {value} does not exist; mount the volume and pass its mount point, or pass a FAT32 image (.img)"
                ));
            }
            // A relative path is handed to the raw FAT32 backend.
            Ok(None)
        }
    }
}

fn auto_detect_efi_mount() -> Result<Option<PathBuf>, String> {
    // Reuse the partition this process already chose: every EFI read/write
    // would otherwise re-probe all candidates and temporarily mount foreign
    // ESPs again. If the volume disappeared, fall through to a fresh detection.
    if let Some((identifier, mount_point)) = remembered_selection() {
        if mount_point.is_dir() {
            log!(
                "[BlueVein] Using EFI system partition {} mounted at {}",
                identifier,
                mount_point.display()
            );
            return Ok(Some(mount_point));
        }
    }

    let output = run_with_timeout(DISKUTIL, &["list", "-plist"], COMMAND_TIMEOUT)
        .map_err(|error| format!("Cannot list disks: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "diskutil list -plist failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let value = Value::from_reader(Cursor::new(output.stdout))
        .map_err(|error| format!("Cannot parse diskutil list -plist: {error}"))?;
    let candidates = parse_efi_partitions(&value);
    if candidates.is_empty() {
        return Err(efi_missing_hint("diskutil reports no EFI (FAT32) partition"));
    }

    let mut mounted = Vec::new();
    let mut errors = Vec::new();
    for candidate in candidates {
        let internal = candidate
            .internal
            .or_else(|| disk_is_internal(&candidate.disk));
        match ensure_mounted(&candidate) {
            Ok((mount_point, we_mounted)) => {
                let score = efi_candidate_score(
                    &mount_point,
                    internal,
                    mount_is_writable(&mount_point),
                );
                mounted.push(MountedCandidate {
                    score,
                    mount_point,
                    identifier: candidate.identifier,
                    we_mounted,
                });
            }
            Err(error) => errors.push(error),
        }
    }
    let Some(selection) = choose_efi_candidate(mounted) else {
        return Err(efi_missing_hint(&errors.join("; ")));
    };
    let chosen = &selection.chosen;
    if !mount_is_writable(&chosen.mount_point) {
        log!(
            "[BlueVein] Warning: EFI partition {} is mounted read-only; writes will fail",
            chosen.mount_point.display()
        );
    }
    for leftover in &selection.leftovers {
        // Do not leave extra volumes in /Volumes just because they were probed.
        if leftover.we_mounted {
            unmount_identifier(&leftover.identifier);
        }
    }
    if let Ok(mut tracker) = MOUNTED_BY_US.lock() {
        tracker.select(&chosen.identifier, &chosen.mount_point);
    }
    log!(
        "[BlueVein] Using EFI system partition {} mounted at {}",
        chosen.identifier,
        chosen.mount_point.display()
    );
    Ok(Some(chosen.mount_point.clone()))
}

/// The auto-detected partition is stable for the lifetime of the process. The
/// cached path is reused only while it still belongs to the same identifier: a
/// different volume mounted at that path must not be read or written.
fn remembered_selection() -> Option<(String, PathBuf)> {
    let (identifier, mount_point) = MOUNTED_BY_US.lock().ok()?.selected()?;
    if !mount_point.is_dir() {
        return None;
    }
    match diskutil_mount_point(&format!("/dev/{identifier}")) {
        Ok(current) if current == mount_point => Some((identifier, mount_point)),
        Ok(_) => None,
        // A failed `diskutil info` keeps the cached selection; the actual file
        // operations fail loudly if the volume is gone.
        Err(_) => Some((identifier, mount_point)),
    }
}

#[derive(Clone)]
struct MountedCandidate {
    score: i32,
    mount_point: PathBuf,
    identifier: String,
    we_mounted: bool,
}

struct EfiSelection {
    chosen: MountedCandidate,
    leftovers: Vec<MountedCandidate>,
}

/// Pick the best candidate; stable ordering keeps the first one on a tie.
fn choose_efi_candidate(mut candidates: Vec<MountedCandidate>) -> Option<EfiSelection> {
    candidates.sort_by(|left, right| right.score.cmp(&left.score));
    if candidates.is_empty() {
        return None;
    }
    let chosen = candidates.remove(0);
    Some(EfiSelection {
        chosen,
        leftovers: candidates,
    })
}

/// Prefer the partition that already carries BlueVein state, then a Windows
/// boot entry, then the internal disk. A read-only volume loses to a writable
/// one with the same content, but remains usable as a last resort.
fn efi_candidate_score(mount_point: &Path, internal: Option<bool>, writable: bool) -> i32 {
    let mut score = 0;
    if mount_point.join("bluevein.json").is_file() {
        score += 4;
    }
    if mount_point.join("EFI").join("Microsoft").is_dir() {
        score += 2;
    }
    if internal == Some(true) {
        score += 1;
    }
    if !writable {
        score -= 8;
    }
    score
}

fn mount_is_writable(mount_point: &Path) -> bool {
    fs::metadata(mount_point)
        .map(|metadata| !metadata.permissions().readonly())
        .unwrap_or(false)
}

/// Mount a partition unless the plist already reported a live mount point.
/// Returns `(mount_point, we_mounted_it)`.
fn ensure_mounted(partition: &EfiPartition) -> Result<(PathBuf, bool), String> {
    let device = format!("/dev/{}", partition.identifier);
    // Ask diskutil which volume this identifier is actually mounted as before
    // trusting the (possibly stale) MountPoint from the list plist: a stale
    // path could otherwise make BlueVein read a different volume.
    match diskutil_mount_point(&device) {
        Ok(existing) if existing.is_dir() => return Ok((existing, false)),
        Ok(_) => {}
        Err(_) => {
            // Not mounted, or `diskutil info` failed transiently. The plist
            // entry is the remaining source; a live directory is good enough.
            if let Some(mount_point) = &partition.mount_point {
                if mount_point.is_dir() {
                    return Ok((mount_point.clone(), false));
                }
            }
        }
    }
    let output = run_with_timeout(DISKUTIL, &["mount", &device], COMMAND_TIMEOUT)?;
    if !output.status.success() {
        return Err(mount_error(
            &device,
            &String::from_utf8_lossy(&output.stderr),
        ));
    }
    // From here the volume is mounted by this process. Record it before any
    // fallible step so a failed mount-point lookup cannot leave it behind.
    remember_mount(&partition.identifier, Path::new(""));
    let mounted = diskutil_mount_point(&device)
        .and_then(|mount_point| wait_for_mount_point(&mount_point).map(|()| mount_point));
    let mount_point = match mounted {
        Ok(mount_point) => mount_point,
        Err(error) => {
            unmount_identifier(&partition.identifier);
            return Err(error);
        }
    };
    remember_mount(&partition.identifier, &mount_point);
    log!(
        "[BlueVein] Mounted EFI partition {} at {}",
        partition.identifier,
        mount_point.display()
    );
    Ok((mount_point, true))
}

fn diskutil_mount_point(device: &str) -> Result<PathBuf, String> {
    let info = run_with_timeout(DISKUTIL, &["info", "-plist", device], COMMAND_TIMEOUT)?;
    if !info.status.success() {
        return Err(format!(
            "diskutil info {device} failed: {}",
            String::from_utf8_lossy(&info.stderr).trim()
        ));
    }
    parse_mount_point(&info.stdout).ok_or_else(|| {
        format!("EFI partition {device} was mounted but no mount point was reported")
    })
}

fn wait_for_mount_point(mount_point: &Path) -> Result<(), String> {
    let deadline = Instant::now() + MOUNT_WAIT;
    loop {
        if mount_point.is_dir() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "EFI partition did not appear at {} within {} seconds",
                mount_point.display(),
                MOUNT_WAIT.as_secs()
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn mount_error(device: &str, stderr: &str) -> String {
    let stderr = stderr.trim();
    let detail = if stderr.is_empty() {
        "diskutil mount failed without an error message"
    } else {
        stderr
    };
    let lower = detail.to_ascii_lowercase();
    let hint = if lower.contains("resource busy") || lower.contains("busy") {
        "The volume is busy; close applications using it or run `diskutil unmount <device>` and retry."
    } else if lower.contains("read-only")
        || lower.contains("read only")
        || lower.contains("write-protected")
    {
        "The volume is read-only; repair it in Disk Utility or mount it read-write."
    } else if lower.contains("not permitted") || lower.contains("permission denied") {
        "Grant Full Disk Access to the BlueVein binary (or run it as root) and retry; removable volumes are protected by macOS privacy controls."
    } else {
        "Run `diskutil mount <device>` as root to see the full error."
    };
    format!("Cannot mount EFI partition {device}: {detail}. {hint}")
}

fn remember_mount(identifier: &str, mount_point: &Path) {
    if let Ok(mut tracker) = MOUNTED_BY_US.lock() {
        tracker.record(identifier, mount_point);
    }
}

fn unmount_identifier(identifier: &str) {
    let unmounted = match run_with_timeout(DISKUTIL, &["unmount", identifier], COMMAND_TIMEOUT) {
        Ok(output) if output.status.success() => {
            log!(
                "[BlueVein] Unmounted EFI partition {} that BlueVein mounted",
                identifier
            );
            true
        }
        Ok(output) => {
            log!(
                "[BlueVein] Could not unmount EFI partition {}: {}",
                identifier,
                String::from_utf8_lossy(&output.stderr).trim()
            );
            false
        }
        Err(error) => {
            log!(
                "[BlueVein] Could not unmount EFI partition {}: {}",
                identifier,
                error
            );
            false
        }
    };
    if unmounted {
        // A probed candidate that was unmounted must not be retried at
        // shutdown; a failed one stays recorded and gets one more attempt.
        if let Ok(mut tracker) = MOUNTED_BY_US.lock() {
            tracker.forget(identifier);
        }
    }
}

/// Unmount only the volumes this process mounted. A volume that was already
/// mounted before BlueVein started stays mounted, as the user expects.
pub fn release_mounted_efi() {
    let mounted = match MOUNTED_BY_US.lock() {
        Ok(mut tracker) => tracker.release(),
        Err(_) => return,
    };
    for (identifier, mount_point) in mounted {
        if mount_point.is_dir() {
            unmount_identifier(&identifier);
        } else if let Ok(mut tracker) = MOUNTED_BY_US.lock() {
            // The user unmounted it (or it was never published); nothing to do.
            tracker.forget(&identifier);
        }
    }
}

fn mount_disk(identifier: &str) -> Result<PathBuf, String> {
    let identifier = identifier
        .trim_start_matches("/dev/")
        .replace("rdisk", "disk");
    if identifier.is_empty() {
        return Err("Empty EFI disk identifier".into());
    }
    let device = format!("/dev/{identifier}");
    // An already mounted partition must not be recorded as ours, otherwise
    // shutdown would unmount a volume the user had mounted before.
    let mount_point = diskutil_mount_point(&device).ok();
    let partition = EfiPartition {
        disk: parent_disk_identifier(&identifier),
        identifier,
        internal: None,
        mount_point,
    };
    ensure_mounted(&partition).map(|(mount_point, _)| mount_point)
}

fn parent_disk_identifier(identifier: &str) -> String {
    identifier
        .split_once('s')
        .map(|(disk, _)| disk.to_string())
        .unwrap_or_else(|| identifier.to_string())
}

/// Accept `diskXsY`/`rdiskXsY` (and a whole `diskN`) but not arbitrary paths
/// that merely start with "disk" such as `disk-image.img`.
fn is_disk_identifier(name: &str) -> bool {
    let name = name.strip_prefix('r').unwrap_or(name);
    let Some(rest) = name.strip_prefix("disk") else {
        return false;
    };
    let (disk, partition) = match rest.split_once('s') {
        Some((disk, partition)) => (disk, Some(partition)),
        None => (rest, None),
    };
    !disk.is_empty()
        && disk.chars().all(|character| character.is_ascii_digit())
        && partition.is_none_or(|partition| {
            !partition.is_empty() && partition.chars().all(|character| character.is_ascii_digit())
        })
}

fn disk_is_internal(disk: &str) -> Option<bool> {
    if disk.is_empty() {
        return None;
    }
    let device = format!("/dev/{disk}");
    let output = run_with_timeout(DISKUTIL, &["info", "-plist", &device], COMMAND_TIMEOUT).ok()?;
    if !output.status.success() {
        return None;
    }
    parse_disk_is_internal(&output.stdout)
}

fn efi_missing_hint(detail: &str) -> String {
    if cfg!(target_arch = "aarch64") {
        format!(
            "No EFI System Partition was found ({detail}). Apple Silicon Macs have no ESP by default: install Asahi Linux (its installer creates a FAT32 ESP) or set BLUEVEIN_EFI_DEVICE to a mounted FAT32/exFAT volume (for example /Volumes/ESP) or to a FAT32 image (.img)."
        )
    } else {
        format!(
            "No EFI System Partition was found ({detail}). Mount the ESP manually or set BLUEVEIN_EFI_DEVICE to /dev/diskXsY, to a mounted volume (for example /Volumes/ESP), or to a FAT32 image."
        )
    }
}

/// Extract ESP partitions from `diskutil list -plist` output. Only the plist is
/// parsed: the human-readable `diskutil list` output is localized.
pub fn parse_efi_partitions(value: &Value) -> Vec<EfiPartition> {
    let mut partitions = Vec::new();
    if let Some(disks) = value
        .as_dictionary()
        .and_then(|dictionary| dictionary.get("AllDisksAndPartitions"))
        .and_then(Value::as_array)
    {
        for disk in disks {
            collect_disk_efi_partitions(disk, &mut partitions);
        }
    }
    if partitions.is_empty() {
        collect_efi_partitions_recursive(value, &mut partitions);
    }
    let mut seen = HashSet::new();
    partitions.retain(|partition| seen.insert(partition.identifier.clone()));
    partitions
}

fn collect_disk_efi_partitions(value: &Value, partitions: &mut Vec<EfiPartition>) {
    let Some(disk) = value.as_dictionary() else {
        return;
    };
    let disk_identifier = disk
        .get("DeviceIdentifier")
        .and_then(Value::as_string)
        .unwrap_or_default();
    let disk_internal = disk.get("Internal").and_then(plist_bool);
    let Some(list) = disk.get("Partitions").and_then(Value::as_array) else {
        return;
    };
    for entry in list {
        let Some(partition) = entry.as_dictionary() else {
            continue;
        };
        if !is_efi_content(partition) {
            continue;
        }
        let Some(identifier) = partition
            .get("DeviceIdentifier")
            .and_then(Value::as_string)
            .filter(|identifier| !identifier.is_empty())
        else {
            continue;
        };
        let mount_point = partition
            .get("MountPoint")
            .and_then(Value::as_string)
            .filter(|mount_point| !mount_point.is_empty())
            .map(PathBuf::from);
        partitions.push(EfiPartition {
            disk: if disk_identifier.is_empty() {
                parent_disk_identifier(identifier)
            } else {
                disk_identifier.to_string()
            },
            identifier: identifier.to_string(),
            internal: disk_internal.or_else(|| partition.get("Internal").and_then(plist_bool)),
            mount_point,
        });
    }
}

fn collect_efi_partitions_recursive(value: &Value, partitions: &mut Vec<EfiPartition>) {
    if let Some(dictionary) = value.as_dictionary() {
        if is_efi_content(dictionary) {
            if let Some(identifier) = dictionary
                .get("DeviceIdentifier")
                .and_then(Value::as_string)
                .filter(|identifier| !identifier.is_empty())
            {
                partitions.push(EfiPartition {
                    disk: parent_disk_identifier(identifier),
                    identifier: identifier.to_string(),
                    internal: dictionary.get("Internal").and_then(plist_bool),
                    mount_point: dictionary
                        .get("MountPoint")
                        .and_then(Value::as_string)
                        .filter(|mount_point| !mount_point.is_empty())
                        .map(PathBuf::from),
                });
            }
        }
        for nested in dictionary.values() {
            collect_efi_partitions_recursive(nested, partitions);
        }
    } else if let Some(array) = value.as_array() {
        for nested in array {
            collect_efi_partitions_recursive(nested, partitions);
        }
    }
}

fn is_efi_content(dictionary: &plist::Dictionary) -> bool {
    dictionary
        .get("Content")
        .and_then(Value::as_string)
        .is_some_and(|content| content.eq_ignore_ascii_case("EFI"))
}

/// `Internal` may be a plist boolean or an integer depending on the command
/// and macOS version.
fn plist_bool(value: &Value) -> Option<bool> {
    value
        .as_boolean()
        .or_else(|| value.as_signed_integer().map(|number| number != 0))
        .or_else(|| value.as_unsigned_integer().map(|number| number != 0))
}

fn find_bool_key(value: &Value, key: &str) -> Option<bool> {
    if let Some(dictionary) = value.as_dictionary() {
        if let Some(found) = dictionary.get(key).and_then(plist_bool) {
            return Some(found);
        }
        for nested in dictionary.values() {
            if let Some(found) = find_bool_key(nested, key) {
                return Some(found);
            }
        }
    } else if let Some(array) = value.as_array() {
        for nested in array {
            if let Some(found) = find_bool_key(nested, key) {
                return Some(found);
            }
        }
    }
    None
}

/// Parse `diskutil info -plist` and report whether the whole disk is internal.
pub fn parse_disk_is_internal(data: &[u8]) -> Option<bool> {
    let value = Value::from_reader(Cursor::new(data)).ok()?;
    find_bool_key(&value, "Internal")
}

/// Find the non-empty `MountPoint` in `diskutil mount/info -plist` output.
pub fn parse_mount_point(data: &[u8]) -> Option<PathBuf> {
    let value = Value::from_reader(Cursor::new(data)).ok()?;
    find_mount_point(&value)
}

fn find_mount_point(value: &Value) -> Option<PathBuf> {
    if let Some(dictionary) = value.as_dictionary() {
        if let Some(path) = dictionary
            .get("MountPoint")
            .and_then(Value::as_string)
            .filter(|path| !path.is_empty())
        {
            return Some(PathBuf::from(path));
        }
        for nested in dictionary.values() {
            if let Some(path) = find_mount_point(nested) {
                return Some(path);
            }
        }
    } else if let Some(array) = value.as_array() {
        for nested in array {
            if let Some(path) = find_mount_point(nested) {
                return Some(path);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY_PROFILER_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
<dict>
    <key>_dataType</key><string>SPBluetoothDataType</string>
    <key>_items</key>
    <array>
    <dict>
        <key>controller_properties</key>
        <dict>
            <key>controller_address</key><string>34:2E:B6:91:8B:26</string>
        </dict>
        <key>device_connected</key>
        <array>
            <dict>
                <key>Keyboard K380</key>
                <dict>
                    <key>device_address</key><string>34:88:5D:C6:B2:9C</string>
                    <key>device_minorType</key><string>Keyboard</string>
                </dict>
            </dict>
        </array>
        <key>device_not_connected</key>
        <array>
            <dict>
                <key>M585/M590</key>
                <dict>
                    <key>device_address</key><string>EB:F4:EC:26:47:0E</string>
                    <key>device_minorType</key><string>Mouse</string>
                </dict>
            </dict>
        </array>
    </dict>
    </array>
</dict>
</array>
</plist>
"#;

    const OLD_PROFILER_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<array>
<dict>
    <key>_items</key>
    <array>
    <dict>
        <key>controller_properties</key>
        <dict>
            <key>controller_address</key><string>AC:BC:32:94:DF:34</string>
        </dict>
        <key>devices_list</key>
        <array>
            <dict>
                <key>Jabra Elite 65t</key>
                <dict>
                    <key>device_address</key><string>70:BF:92:24:6A:C0</string>
                </dict>
            </dict>
            <dict>
                <key>device_name</key><string>Flat Device</string>
                <key>device_address</key><string>F0:A9:68:10:5B:71</string>
            </dict>
            <dict>
                <key>Nameless accessory</key>
                <dict>
                    <key>device_minorType</key><string>Headphones</string>
                </dict>
            </dict>
        </array>
    </dict>
    </array>
</dict>
</array>
</plist>
"#;

    #[test]
    fn product_version_parses_current_and_legacy_forms() {
        assert_eq!(parse_product_version("15.7.3\n").unwrap(), (15, 7));
        assert_eq!(parse_product_version("10.13.6\n").unwrap(), (10, 13));
        assert_eq!(parse_product_version("26\n").unwrap(), (26, 0));
        assert!(parse_product_version("not a version").is_err());
    }

    #[test]
    fn sip_status_is_parsed_from_text_only() {
        assert_eq!(
            parse_sip_status("System Integrity Protection status: enabled.\n"),
            SipStatus::Enabled
        );
        assert_eq!(
            parse_sip_status("System Integrity Protection status: disabled.\n"),
            SipStatus::Disabled
        );
        assert_eq!(
            parse_sip_status(
                "System Integrity Protection status: unknown (Custom Configuration).\n\nConfiguration:\n\tFilesystem Protections: disabled\n"
            ),
            SipStatus::Custom
        );
        assert_eq!(
            parse_sip_status("System Integrity Protection status: enabled (Custom Configuration).\n"),
            SipStatus::Custom
        );
        assert_eq!(parse_sip_status(""), SipStatus::Unknown);
        assert_eq!(
            parse_sip_status("csrutil: failed to read Custom Configuration\n"),
            SipStatus::Unknown
        );
    }

    #[test]
    fn modern_system_profiler_report_is_parsed() {
        let adapters = parse_bluetooth_report(LEGACY_PROFILER_XML.as_bytes()).unwrap();
        assert_eq!(adapters.len(), 1);
        assert_eq!(adapters[0].address.as_deref(), Some("34:2E:B6:91:8B:26"));
        assert_eq!(
            adapters[0].devices,
            vec![
                DeviceInfo {
                    name: Some("Keyboard K380".into()),
                    address: Some("34:88:5D:C6:B2:9C".into()),
                },
                DeviceInfo {
                    name: Some("M585/M590".into()),
                    address: Some("EB:F4:EC:26:47:0E".into()),
                },
            ]
        );
    }

    #[test]
    fn old_devices_list_layout_and_flat_entries_are_parsed() {
        let adapters = parse_bluetooth_report(OLD_PROFILER_XML.as_bytes()).unwrap();
        assert_eq!(adapters[0].address.as_deref(), Some("AC:BC:32:94:DF:34"));
        assert_eq!(adapters[0].devices.len(), 3);
        assert_eq!(adapters[0].devices[0].name.as_deref(), Some("Jabra Elite 65t"));
        assert_eq!(
            adapters[0].devices[0].address.as_deref(),
            Some("70:BF:92:24:6A:C0")
        );
        assert_eq!(adapters[0].devices[1].name.as_deref(), Some("Flat Device"));
        assert_eq!(
            adapters[0].devices[1].address.as_deref(),
            Some("F0:A9:68:10:5B:71")
        );
        assert_eq!(adapters[0].devices[2].address, None);
        assert_eq!(
            adapters[0].devices[2].name.as_deref(),
            Some("Nameless accessory")
        );
    }

    #[test]
    fn diskutil_efi_partitions_and_mount_point_are_parsed_from_plists() {
        // Shape of `diskutil list -plist` for an Intel Mac with an internal ESP
        // and an external Windows disk (see r3-esp.md, MountEFI uses
        // Content == "EFI" in exactly this way).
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
                    <key>VolumeName</key><string>EFI</string>
                    <key>MountPoint</key><string>/Volumes/EFI</string>
                </dict>
                <dict>
                    <key>Content</key><string>Apple_APFS</string>
                    <key>DeviceIdentifier</key><string>disk0s2</string>
                </dict>
            </array>
        </dict>
        <dict>
            <key>DeviceIdentifier</key><string>disk2</string>
            <key>Internal</key><false/>
            <key>Partitions</key>
            <array>
                <dict>
                    <key>Content</key><string>EFI</string>
                    <key>DeviceIdentifier</key><string>disk2s1</string>
                    <key>VolumeName</key><string>NO NAME</string>
                </dict>
                <dict>
                    <key>Content</key><string>Microsoft Basic Data</string>
                    <key>DeviceIdentifier</key><string>disk2s2</string>
                </dict>
            </array>
        </dict>
    </array>
</dict>
</plist>
"#;
        let value = Value::from_reader(Cursor::new(list.as_bytes())).unwrap();
        assert_eq!(
            parse_efi_partitions(&value),
            vec![
                EfiPartition {
                    disk: "disk0".into(),
                    identifier: "disk0s1".into(),
                    internal: Some(true),
                    mount_point: Some(PathBuf::from("/Volumes/EFI")),
                },
                EfiPartition {
                    disk: "disk2".into(),
                    identifier: "disk2s1".into(),
                    internal: Some(false),
                    mount_point: None,
                },
            ]
        );

        // `diskutil info -plist disk0s1` on an Intel Mac (fields quoted in
        // r3-esp.md: Partition Type EFI, MS-DOS FAT32, Mount Point).
        let info = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Content</key><string>EFI</string>
    <key>DeviceIdentifier</key><string>disk0s1</string>
    <key>DeviceNode</key><string>/dev/disk0s1</string>
    <key>FilesystemType</key><string>msdos</string>
    <key>Internal</key><true/>
    <key>MountPoint</key><string>/Volumes/EFI</string>
    <key>Mounted</key><true/>
    <key>ParentWholeDisk</key><string>disk0</string>
    <key>VolumeName</key><string>EFI</string>
</dict>
</plist>
"#;
        assert_eq!(
            parse_mount_point(info.as_bytes()),
            Some(PathBuf::from("/Volumes/EFI"))
        );
        assert_eq!(parse_disk_is_internal(info.as_bytes()), Some(true));
        assert_eq!(parse_mount_point(b"not a plist"), None);
    }

    #[test]
    fn efi_candidate_score_prefers_state_windows_boot_and_internal_disk() {
        let root = unique_temp_dir("score");
        let with_state = root.join("state");
        let with_windows = root.join("windows");
        let plain = root.join("plain");
        fs::create_dir_all(with_state.join("EFI")).unwrap();
        fs::create_dir_all(with_windows.join("EFI").join("Microsoft")).unwrap();
        fs::create_dir_all(&plain).unwrap();
        fs::write(with_state.join("bluevein.json"), b"{}").unwrap();

        let state_score = efi_candidate_score(&with_state, Some(false), true);
        let windows_score = efi_candidate_score(&with_windows, Some(false), true);
        let plain_internal = efi_candidate_score(&plain, Some(true), true);
        let plain_external = efi_candidate_score(&plain, Some(false), true);
        assert!(state_score > windows_score);
        assert!(windows_score > plain_internal);
        assert!(plain_internal > plain_external);
        // A read-only candidate loses to a writable empty internal disk.
        assert!(efi_candidate_score(&with_state, Some(true), false) < plain_external);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn resolve_efi_mount_accepts_a_directory_and_rejects_a_missing_path() {
        let root = unique_temp_dir("resolve");
        assert_eq!(
            resolve_efi_mount(Some(root.to_str().unwrap())),
            Ok(Some(root.clone()))
        );

        let image = root.join("esp.img");
        fs::write(&image, b"not really a FAT32 image").unwrap();
        assert_eq!(resolve_efi_mount(Some(image.to_str().unwrap())), Ok(None));

        let missing = root.join("missing-volume");
        let error = resolve_efi_mount(Some(missing.to_str().unwrap())).unwrap_err();
        assert!(error.contains("does not exist"), "unexpected error: {error}");
        let missing_image = root.join("missing.img");
        let error = resolve_efi_mount(Some(missing_image.to_str().unwrap())).unwrap_err();
        assert!(error.contains("does not exist"), "unexpected error: {error}");

        // A relative path is a raw FAT32 image for fat32-raw.
        assert_eq!(resolve_efi_mount(Some("relative/esp.bin")), Ok(None));
        assert!(is_disk_identifier("disk0s1"));
        assert!(is_disk_identifier("rdisk0s1"));
        assert!(is_disk_identifier("disk10"));
        assert!(!is_disk_identifier("disk-image.img"));
        assert!(!is_disk_identifier("disk"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn command_timeout_returns_output_or_kills_a_hung_helper() {
        let output = run_with_timeout("/bin/sh", &["-c", "printf hello"], Duration::from_secs(5))
            .expect("one-shot helper should finish");
        assert!(output.status.success());
        assert_eq!(output.stdout, b"hello");

        let started = Instant::now();
        let error = run_with_timeout("/bin/sh", &["-c", "exec sleep 5"], Duration::from_millis(150))
            .expect_err("a hung helper must time out");
        assert!(error.contains("timed out"), "unexpected error: {error}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn two_candidates_choose_one_and_release_only_our_probe() {
        // The VM has two ESPs (disk0s1 and disk1s1); both were unmounted, so
        // BlueVein mounted both to inspect them. Only the losing probe may be
        // unmounted, and the log keeps the identifiers apart.
        let selection = choose_efi_candidate(vec![
            MountedCandidate {
                score: 5,
                mount_point: PathBuf::from("/Volumes/EFI"),
                identifier: "disk0s1".into(),
                we_mounted: true,
            },
            MountedCandidate {
                score: 1,
                mount_point: PathBuf::from("/Volumes/EFI 1"),
                identifier: "disk1s1".into(),
                we_mounted: true,
            },
        ])
        .unwrap();
        assert_eq!(selection.chosen.identifier, "disk0s1");
        assert_eq!(selection.chosen.mount_point, PathBuf::from("/Volumes/EFI"));
        assert_eq!(selection.leftovers.len(), 1);
        assert_eq!(selection.leftovers[0].identifier, "disk1s1");

        let mut tracker = MountTracker::default();
        tracker.record("disk0s1", Path::new("/Volumes/EFI"));
        tracker.record("disk1s1", Path::new("/Volumes/EFI 1"));
        tracker.select("disk0s1", Path::new("/Volumes/EFI"));
        for leftover in &selection.leftovers {
            if leftover.we_mounted {
                tracker.forget(&leftover.identifier);
            }
        }
        assert_eq!(
            tracker.release(),
            vec![("disk0s1".to_string(), PathBuf::from("/Volumes/EFI"))]
        );
        assert!(tracker.release().is_empty());
        assert_eq!(tracker.selected(), None);
    }

    #[test]
    fn a_user_mounted_selected_volume_is_never_released() {
        // disk1s1 was already mounted by the user and wins the score; disk0s1
        // was only probed by BlueVein and must be the sole unmount candidate.
        let selection = choose_efi_candidate(vec![
            MountedCandidate {
                score: 6,
                mount_point: PathBuf::from("/Volumes/EFI"),
                identifier: "disk1s1".into(),
                we_mounted: false,
            },
            MountedCandidate {
                score: 1,
                mount_point: PathBuf::from("/Volumes/EFI 1"),
                identifier: "disk0s1".into(),
                we_mounted: true,
            },
        ])
        .unwrap();
        assert_eq!(selection.chosen.identifier, "disk1s1");

        let mut tracker = MountTracker::default();
        tracker.record("disk0s1", Path::new("/Volumes/EFI 1"));
        tracker.select("disk1s1", Path::new("/Volumes/EFI"));
        for leftover in &selection.leftovers {
            if leftover.we_mounted {
                tracker.forget(&leftover.identifier);
            }
        }
        assert!(
            tracker.release().is_empty(),
            "a volume mounted before BlueVein started must stay mounted"
        );
    }

    #[test]
    fn only_partitions_recorded_as_mounted_by_us_are_released() {
        let mut tracker = MountTracker::default();
        tracker.select("disk1s1", Path::new("/Volumes/EFI"));
        // The selected volume was pre-mounted; release has nothing to do.
        assert!(tracker.release().is_empty());

        let mut tracker = MountTracker::default();
        tracker.record("disk0s1", Path::new("/Volumes/EFI"));
        tracker.record("disk1s1", Path::new("/Volumes/EFI 1"));
        tracker.select("disk0s1", Path::new("/Volumes/EFI"));
        // Both probes were ours, so both are released (only our own mounts).
        assert_eq!(tracker.release().len(), 2);
        assert!(tracker.release().is_empty());
    }

    #[test]
    fn forgetting_a_selection_clears_it_for_the_next_resolution() {
        let mut tracker = MountTracker::default();
        tracker.select("disk0s1", Path::new("/Volumes/EFI"));
        tracker.forget("disk0s1");
        assert_eq!(tracker.selected(), None);
        tracker.select("disk1s1", Path::new("/Volumes/EFI"));
        tracker.forget("disk0s1");
        assert_eq!(
            tracker.selected(),
            Some(("disk1s1".to_string(), PathBuf::from("/Volumes/EFI")))
        );
    }

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "bluevein-macos-system-{}-{}-{}",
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
}
